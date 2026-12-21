//! The peer API's DNS proxy: Go clients that use this node as their exit node send it all their
//! DNS queries, as DNS over HTTP (RFC 8484) to `http://<node>:<peer api port>/dns-query`, and it
//! answers them with this machine's resolvers. Ported from Go's `ipnlocal/peerapi.go`
//! (`handleDNSQuery`, `dohQuery`) and `exitNodeCanProxyDNS` on the client's side.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, bail};
use base64::Engine;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, header};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::Semaphore,
    time::{Instant, sleep, timeout, timeout_at},
};

/// Go's `maxQueryLen`.
const MAX_QUERY: usize = 256 << 10;
/// Go's `arbitraryTimeout`: longer than a resolver takes, short enough for a person to notice.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for each resolver before asking the next one.
const RESOLVER_TIMEOUT: Duration = Duration::from_secs(2);
/// A DNS message's header.
const HEADER: usize = 12;
const DNS_MESSAGE: &str = "application/dns-message";

/// How much one peer, and all of them, can hold of the server: a peer that opens connections and
/// sends nothing, or sends slowly, must not keep the others from their DNS.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connections open at once; more wait to be accepted.
    pub connections: usize,
    /// Connections open at once from one address; more are closed at once.
    pub per_peer: usize,
    /// For a request's head, and again for its body.
    pub read_timeout: Duration,
    /// After this a connection is closed, once its request is answered: clients open another.
    pub lifetime: Duration,
}

impl Limits {
    pub const DEFAULT: Self = Self {
        connections: 256,
        per_peer: 16,
        read_timeout: Duration::from_secs(10),
        lifetime: Duration::from_secs(120),
    };
}

/// The connections that each address has open.
#[derive(Default)]
struct Peers(Mutex<HashMap<IpAddr, usize>>);

impl Peers {
    /// A place for one more connection from `peer`, if it has fewer than `most`.
    fn enter(self: &Arc<Self>, peer: IpAddr, most: usize) -> Option<PeerPlace> {
        let mut open = self.0.lock().expect("not poisoned");
        let count = open.entry(peer).or_default();
        if *count >= most {
            return None;
        }
        *count += 1;
        Some(PeerPlace {
            peers: self.clone(),
            peer,
        })
    }
}

/// Given back when the connection ends.
struct PeerPlace {
    peers: Arc<Peers>,
    peer: IpAddr,
}

impl Drop for PeerPlace {
    fn drop(&mut self) {
        let mut open = self.peers.0.lock().expect("not poisoned");
        if let Some(count) = open.get_mut(&self.peer) {
            *count -= 1;
            if *count == 0 {
                open.remove(&self.peer);
            }
        }
    }
}

/// Who may ask: a peer the tailnet's rules let reach the internet.
pub trait Access: Send + Sync + 'static {
    fn allows(&self, peer: IpAddr) -> impl Future<Output = bool> + Send;

    /// Whether the node may answer for `name` (lowercase, with its trailing dot): control
    /// filters some names, such as the tailnet's own (Go's `ExitNodeFilteredSet`).
    fn allows_name(&self, name: &str) -> impl Future<Output = bool> + Send;
}

/// Go's probe for "the internet" (`offersExitNodeOrAppConnectorAndPeerHasAutogroupInternet`):
/// whether the rules would let the peer reach `0.0.0.0`, or `2000::` for IPv6, on port 53.
pub fn internet(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0).into(),
    }
}

/// The name servers in a `resolv.conf`, on port 53.
pub fn resolvers_in(path: &Path) -> anyhow::Result<Vec<SocketAddr>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let resolvers: Vec<SocketAddr> = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        // A zone (`fe80::1%eth0`) can't be written as a `SocketAddr` without its index.
        .filter_map(|rest| rest.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if resolvers.is_empty() {
        bail!("{} names no name server", path.display());
    }
    Ok(resolvers)
}

/// Answers DNS queries on `listener`. Ends only if it can no longer wait for connections.
pub async fn serve<A: Access>(
    listener: TcpListener,
    resolvers: Arc<[SocketAddr]>,
    access: Arc<A>,
    limits: Limits,
) -> anyhow::Result<()> {
    let places = Arc::new(Semaphore::new(limits.connections));
    let peers = Arc::new(Peers::default());
    loop {
        let place = places.clone().acquire_owned().await?;
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            // As when the client has already gone, or there are too many open files: the next
            // one may well work.
            Err(e) => {
                tracing::warn!(error = %e, "accepting a peer api connection");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Some(peer_place) = peers.enter(peer.ip(), limits.per_peer) else {
            tracing::debug!(%peer, "too many peer api connections from it");
            continue;
        };
        let (resolvers, access) = (resolvers.clone(), access.clone());
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |request| {
                let (resolvers, access) = (resolvers.clone(), access.clone());
                async move {
                    let answer = answer(request, peer.ip(), &resolvers, &*access, limits);
                    Ok::<_, Infallible>(answer.await)
                }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(limits.read_timeout);
            let connection =
                builder.serve_connection(hyper_util::rt::TokioIo::new(stream), service);
            let mut connection = std::pin::pin!(connection);
            let result = tokio::select! {
                result = connection.as_mut() => result,
                () = sleep(limits.lifetime) => {
                    connection.as_mut().graceful_shutdown();
                    // A request still being answered has its own timeouts.
                    match timeout(QUERY_TIMEOUT + limits.read_timeout, connection).await {
                        Ok(result) => result,
                        Err(_) => {
                            tracing::debug!(%peer, "closed a peer api connection that did not end");
                            Ok(())
                        }
                    }
                }
            };
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "peer api connection");
            }
            drop((place, peer_place));
        });
    }
}

async fn answer<A: Access>(
    request: Request<Incoming>,
    peer: IpAddr,
    resolvers: &[SocketAddr],
    access: &A,
    limits: Limits,
) -> Response<Full<Bytes>> {
    if !request.uri().path().starts_with("/dns-query") {
        return reply(StatusCode::NOT_FOUND, "not found");
    }
    if !access.allows(peer).await {
        return reply(StatusCode::FORBIDDEN, "DNS access denied");
    }
    let query = match timeout(limits.read_timeout, query_of(request)).await {
        Ok(Ok(query)) => query,
        Ok(Err(public)) => return reply(StatusCode::BAD_REQUEST, public),
        Err(_) => return reply(StatusCode::REQUEST_TIMEOUT, "the query came too slowly"),
    };
    let Some(name) = question_name(&query) else {
        return reply(StatusCode::BAD_REQUEST, "bad query");
    };
    if !access.allows_name(&name).await {
        tracing::debug!(%peer, %name, "refused: control filters the name");
        return dns_message(refused(&query));
    }
    match timeout(QUERY_TIMEOUT, resolve(&query, resolvers)).await {
        Ok(Ok(answer)) => dns_message(answer),
        Ok(Err(e)) => {
            tracing::debug!(%peer, error = format!("{e:#}"), "DNS forwarding");
            reply(StatusCode::INTERNAL_SERVER_ERROR, "DNS forwarding error")
        }
        Err(_) => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "context deadline exceeded",
        ),
    }
}

fn dns_message(message: Vec<u8>) -> Response<Full<Bytes>> {
    Response::builder()
        .header(header::CONTENT_TYPE, DNS_MESSAGE)
        .body(Full::new(message.into()))
        .expect("a valid response")
}

/// The end of the first question, after its name, type and class.
fn question_end(query: &[u8]) -> Option<usize> {
    let mut at = HEADER;
    loop {
        let len = usize::from(*query.get(at)?);
        if len == 0 {
            let end = at + 1 + 4;
            return (end <= query.len()).then_some(end);
        }
        // A question's name is never compressed; a pointer here is not a query.
        if len > 63 {
            return None;
        }
        at += 1 + len;
    }
}

/// The name of the first question, lowercase with a trailing dot, as Go has it.
fn question_name(query: &[u8]) -> Option<String> {
    if u16::from_be_bytes([query[4], query[5]]) == 0 {
        return None;
    }
    let end = question_end(query)?;
    let mut name = String::new();
    let mut at = HEADER;
    while at < end - 5 {
        let len = usize::from(query[at]);
        name.push_str(&String::from_utf8_lossy(&query[at + 1..at + 1 + len]).to_lowercase());
        name.push('.');
        at += 1 + len;
    }
    if name.is_empty() {
        name.push('.');
    }
    Some(name)
}

/// The answer Go gives for a filtered name: the question, `REFUSED`, nothing else.
fn refused(query: &[u8]) -> Vec<u8> {
    let end = question_end(query).unwrap_or(HEADER);
    // QR, the query's opcode and RD, RA, and rcode 5.
    let flags = 0x8000 | (u16::from_be_bytes([query[2], query[3]]) & 0x7900) | 0x0080 | 5;
    let mut answer = query[..2].to_vec();
    answer.extend(flags.to_be_bytes());
    answer.extend([0, 1, 0, 0, 0, 0, 0, 0]);
    answer.extend(&query[HEADER..end]);
    answer
}

fn reply(status: StatusCode, text: &'static str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from_static(text.as_bytes())))
        .expect("a valid response")
}

/// The DNS query of a request, as Go's `dohQuery`: `GET ?dns=<base64url>` or a `POST` of
/// `application/dns-message`. The error is for the client.
async fn query_of(request: Request<Incoming>) -> Result<Vec<u8>, &'static str> {
    let query = match *request.method() {
        Method::GET => {
            let encoded = request
                .uri()
                .query()
                .into_iter()
                .flat_map(|query| query.split('&'))
                .find_map(|pair| pair.strip_prefix("dns="))
                .filter(|value| !value.is_empty())
                .ok_or("missing ‘dns’ parameter; try '?dns=' (DoH standard)")?;
            if encoded.len() / 4 * 3 > MAX_QUERY {
                return Err("query too large");
            }
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| "invalid 'dns' base64 encoding")?
        }
        Method::POST => {
            let content_type = request.headers().get(header::CONTENT_TYPE);
            if content_type.is_none_or(|value| value != DNS_MESSAGE) {
                return Err("unexpected Content-Type");
            }
            let body = Limited::new(request.into_body(), MAX_QUERY)
                .collect()
                .await
                .map_err(|_| "query too large")?;
            body.to_bytes().to_vec()
        }
        _ => return Err("bad HTTP method"),
    };
    if query.len() < HEADER {
        return Err("not a DNS query");
    }
    Ok(query)
}

/// Asks the resolvers in turn, over UDP, and again over TCP if the answer was cut short.
pub async fn resolve(query: &[u8], resolvers: &[SocketAddr]) -> anyhow::Result<Vec<u8>> {
    let mut last = None;
    for &resolver in resolvers {
        let deadline = Instant::now() + RESOLVER_TIMEOUT;
        let result = match timeout_at(deadline, over_udp(query, resolver)).await {
            Ok(Ok(answer)) if truncated(&answer) => {
                timeout_at(Instant::now() + RESOLVER_TIMEOUT, over_tcp(query, resolver))
                    .await
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out over TCP")))
            }
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!("timed out")),
        };
        match result {
            Ok(answer) => return Ok(answer),
            Err(e) => last = Some(e.context(resolver)),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no resolvers")))
}

/// The TC bit: the answer did not fit in a datagram.
fn truncated(answer: &[u8]) -> bool {
    answer.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

async fn over_udp(query: &[u8], resolver: SocketAddr) -> anyhow::Result<Vec<u8>> {
    let any: SocketAddr = match resolver {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(any).await?;
    socket.connect(resolver).await?;
    socket.send(query).await?;
    let mut buf = vec![0; 65535];
    loop {
        let len = socket.recv(&mut buf).await?;
        // Only the answer to this query: the same ID.
        if len >= HEADER && buf[..2] == query[..2] {
            buf.truncate(len);
            return Ok(buf);
        }
    }
}

async fn over_tcp(query: &[u8], resolver: SocketAddr) -> anyhow::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(resolver).await?;
    let len = u16::try_from(query.len()).context("query too large for TCP")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(query).await?;
    let len = stream.read_u16().await?;
    let mut answer = vec![0; usize::from(len)];
    stream.read_exact(&mut answer).await?;
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `example.com` A, with ID 0x1234.
    fn query() -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in ["example", "com"] {
            query.push(label.len() as u8);
            query.extend(label.as_bytes());
        }
        query.extend([0, 0, 1, 0, 1]);
        query
    }

    /// A resolver that answers each query with itself, marked as an answer, and `tc` set over
    /// UDP. Over TCP, it answers in full.
    async fn resolver(tc: bool) -> SocketAddr {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0; 512];
            while let Ok((len, from)) = udp.recv_from(&mut buf).await {
                // Something else first, which must be ignored.
                udp.send_to(&[0xde, 0xad, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0], from)
                    .await
                    .unwrap();
                let mut answer = buf[..len].to_vec();
                answer[2] |= 0x80 | if tc { 0x02 } else { 0 };
                udp.send_to(&answer, from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let len = stream.read_u16().await.unwrap();
                let mut answer = vec![0; usize::from(len)];
                stream.read_exact(&mut answer).await.unwrap();
                answer[2] |= 0x80;
                answer.extend(b"full");
                let len = u16::try_from(answer.len()).unwrap();
                stream.write_all(&len.to_be_bytes()).await.unwrap();
                stream.write_all(&answer).await.unwrap();
            }
        });
        addr
    }

    /// A resolver that never answers.
    async fn silent() -> (UdpSocket, SocketAddr) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        (socket, addr)
    }

    #[tokio::test]
    async fn the_next_resolver_answers_when_one_is_silent() {
        let (_silent, silent) = silent().await;
        let good = resolver(false).await;
        let answer = resolve(&query(), &[silent, good]).await.unwrap();
        assert_eq!(answer[..2], query()[..2]);
        assert_eq!(answer[2] & 0x80, 0x80);
        assert_eq!(answer.len(), query().len());
    }

    #[tokio::test]
    async fn a_cut_answer_is_asked_again_over_tcp() {
        let answer = resolve(&query(), &[resolver(true).await]).await.unwrap();
        assert!(answer.ends_with(b"full"));
    }

    struct Allow(bool);

    impl Access for Allow {
        async fn allows(&self, _: IpAddr) -> bool {
            self.0
        }

        async fn allows_name(&self, name: &str) -> bool {
            !name.ends_with(".ts.net.")
        }
    }

    fn query_for(name: &str) -> Vec<u8> {
        let mut query = vec![0x56, 0x78, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend(label.as_bytes());
        }
        query.extend([0, 0, 1, 0, 1]);
        query
    }

    #[test]
    fn names_are_read_as_go_does() {
        assert_eq!(question_name(&query()).as_deref(), Some("example.com."));
        assert_eq!(
            question_name(&query_for("Node.TS.net")).as_deref(),
            Some("node.ts.net.")
        );
        let mut cut = query();
        cut.truncate(cut.len() - 2);
        assert_eq!(question_name(&cut), None);
        let mut pointer = query()[..HEADER].to_vec();
        pointer.extend([0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(question_name(&pointer), None);
    }

    #[tokio::test]
    async fn filtered_names_are_refused() {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(query_for("node.tailnet.ts.net"));
        let response = http(true, get(&format!("/dns-query?dns={encoded}"))).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let body = &response[response.len() - query_for("node.tailnet.ts.net").len()..];
        // Same ID, an answer, REFUSED, the question and no records.
        assert_eq!(body[..2], [0x56, 0x78]);
        assert_eq!(body[2] & 0x80, 0x80);
        assert_eq!(body[3] & 0x0f, 5);
        assert_eq!(body[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(body[12..], query_for("node.tailnet.ts.net")[12..]);
    }

    /// Sends one HTTP/1.1 request to a server for `access`, and returns the response.
    async fn http(access: bool, request: Vec<u8>) -> Vec<u8> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let resolvers: Arc<[SocketAddr]> = [resolver(false).await].into();
        tokio::spawn(serve(
            listener,
            resolvers,
            Arc::new(Allow(access)),
            Limits::DEFAULT,
        ));
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        response
    }

    /// A server for anybody, with `limits`.
    async fn server(limits: Limits) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let resolvers: Arc<[SocketAddr]> = [resolver(false).await].into();
        tokio::spawn(serve(listener, resolvers, Arc::new(Allow(true)), limits));
        addr
    }

    /// Whether the server closes `stream` within `within`.
    async fn closed(stream: &mut TcpStream, within: Duration) -> bool {
        let mut rest = Vec::new();
        timeout(within, stream.read_to_end(&mut rest)).await.is_ok()
    }

    const SHORT: Limits = Limits {
        connections: 8,
        per_peer: 2,
        read_timeout: Duration::from_millis(300),
        lifetime: Duration::from_secs(60),
    };

    #[tokio::test]
    async fn one_peer_can_hold_only_a_few_connections() {
        let addr = server(Limits {
            read_timeout: Duration::from_secs(60),
            ..SHORT
        })
        .await;
        let mut first = TcpStream::connect(addr).await.unwrap();
        let mut second = TcpStream::connect(addr).await.unwrap();
        let mut third = TcpStream::connect(addr).await.unwrap();
        assert!(closed(&mut third, Duration::from_secs(2)).await);
        assert!(!closed(&mut second, Duration::from_millis(300)).await);
        // Once one has gone, there is room again.
        drop(second);
        sleep(Duration::from_millis(100)).await;
        let mut fourth = TcpStream::connect(addr).await.unwrap();
        fourth.write_all(&get("/v0/other")).await.unwrap();
        let mut response = Vec::new();
        fourth.read_to_end(&mut response).await.unwrap();
        assert!(response.starts_with(b"HTTP/1.1 404"));
        assert!(!closed(&mut first, Duration::from_millis(100)).await);
    }

    #[tokio::test]
    async fn slow_requests_are_cut_off() {
        let addr = server(SHORT).await;
        // A head that never ends.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /dns-query HTTP/1.1\r\n")
            .await
            .unwrap();
        assert!(closed(&mut stream, Duration::from_secs(3)).await);
        // A body that never comes.
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let post = "POST /dns-query HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\
                    Content-Type: application/dns-message\r\nContent-Length: 40\r\n\r\n";
        stream.write_all(post.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let read = timeout(Duration::from_secs(3), stream.read_to_end(&mut response));
        read.await.expect("answered in time").unwrap();
        assert!(response.starts_with(b"HTTP/1.1 408"), "{response:?}");
    }

    #[tokio::test]
    async fn connections_do_not_last_for_ever() {
        let addr = server(Limits {
            lifetime: Duration::from_millis(300),
            read_timeout: Duration::from_secs(60),
            ..SHORT
        })
        .await;
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /v0/other HTTP/1.1\r\nHost: peer\r\n\r\n")
            .await
            .unwrap();
        assert!(closed(&mut stream, Duration::from_secs(3)).await);
    }

    /// Lets this process open only a few files more, fills them, and sees the server live through
    /// the accept that fails. Run by `the_server_outlives_failed_accepts`, in a process of its own.
    #[tokio::test]
    #[ignore = "lowers the process's limit of open files: run by the_server_outlives_failed_accepts"]
    async fn accept_errors_in_this_process() {
        if std::env::var_os(OWN_PROCESS).is_none() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let task_addr = listener.local_addr().unwrap();
        let resolvers: Arc<[SocketAddr]> = [resolver(false).await].into();
        let limits = Limits {
            read_timeout: Duration::from_secs(60),
            ..SHORT
        };
        let task = tokio::spawn(serve(listener, resolvers, Arc::new(Allow(true)), limits));
        sleep(Duration::from_millis(100)).await;

        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: both read or write one `rlimit`, which lives through the calls.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
            0
        );
        let mut lower = limit;
        lower.rlim_cur = 256.min(limit.rlim_cur);
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &lower) }, 0);
        // Fill the table, then make room for the client's end alone.
        let mut fillers = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            fillers.push(file);
        }
        fillers.pop();
        let refused = TcpStream::connect(task_addr).await.unwrap();
        // The server can't take it: accept fails for a while.
        sleep(Duration::from_millis(500)).await;
        assert!(!task.is_finished(), "{:?}", task.await);
        drop(fillers);
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);
        // macOS resets the connection that it could not hand over; Linux hands it over later.
        drop(refused);
        let mut stream = TcpStream::connect(task_addr).await.unwrap();
        stream.write_all(&get("/v0/other")).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
            .await
            .expect("answered once there is room")
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 404"), "{response:?}");
    }

    const OWN_PROCESS: &str = "TAILLIGHTD_TEST_OWN_PROCESS";

    #[test]
    fn the_server_outlives_failed_accepts() {
        let test = "doh::tests::accept_errors_in_this_process";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--exact", "--ignored", "--nocapture"])
            .env(OWN_PROCESS, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{text}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains("1 passed"), "{text}");
    }

    fn get(path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n").into_bytes()
    }

    #[tokio::test]
    async fn get_and_post_are_answered() {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query());
        let response = http(true, get(&format!("/dns-query?dns={encoded}"))).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        assert!(response.ends_with(&query()[3..]));

        let mut post = format!(
            "POST /dns-query HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\
             Content-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            query().len()
        )
        .into_bytes();
        post.extend(query());
        let response = http(true, post).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let text = String::from_utf8_lossy(&response).to_lowercase();
        assert!(text.contains("content-type: application/dns-message"));
    }

    #[tokio::test]
    async fn mistakes_and_strangers_are_refused() {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query());
        let denied = http(false, get(&format!("/dns-query?dns={encoded}"))).await;
        assert!(denied.starts_with(b"HTTP/1.1 403"));
        assert!(
            http(true, get("/dns-query"))
                .await
                .starts_with(b"HTTP/1.1 400")
        );
        assert!(
            http(true, get("/dns-query?dns=!!"))
                .await
                .starts_with(b"HTTP/1.1 400")
        );
        assert!(
            http(true, get("/dns-query?dns=AAAA"))
                .await
                .starts_with(b"HTTP/1.1 400")
        );
        assert!(
            http(true, get("/v0/other"))
                .await
                .starts_with(b"HTTP/1.1 404")
        );
    }

    #[test]
    fn name_servers_come_from_resolv_conf() {
        let dir = std::env::temp_dir().join(format!("taillightd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        std::fs::write(
            &path,
            "# a comment\nsearch example.com\nnameserver 192.0.2.53\n\
             nameserver 2001:db8::53\nnameserver fe80::1%eth0\noptions edns0\n",
        )
        .unwrap();
        let resolvers = resolvers_in(&path).unwrap();
        std::fs::write(&path, "search example.com\n").unwrap();
        assert!(resolvers_in(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            resolvers,
            ["192.0.2.53:53", "[2001:db8::53]:53"].map(|addr| addr.parse::<SocketAddr>().unwrap())
        );
    }
}
