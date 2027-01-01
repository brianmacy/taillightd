//! The peer API's DNS proxy: Go clients that use this node as their exit node send it all their
//! DNS queries, as DNS over HTTP (RFC 8484) to `http://<node>:<peer api port>/dns-query`, and it
//! answers them with this machine's resolvers. Ported from Go's `ipnlocal/peerapi.go`
//! (`handleDNSQuery`, `dohQuery`) and `exitNodeCanProxyDNS` on the client's side.

use std::{
    collections::HashMap,
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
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
    net::{TcpListener, UdpSocket},
    sync::Semaphore,
    time::{sleep, timeout},
};

use crate::peers::Peers;

/// Go's `maxQueryLen`.
const MAX_QUERY: usize = 256 << 10;
/// Go's `arbitraryTimeout`: longer than a resolver takes, short enough for a person to notice.
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for each resolver before asking the next one.
const RESOLVER_TIMEOUT: Duration = Duration::from_secs(2);
/// How long a resolver has before the next one is asked as well: well above a resolver's usual
/// answer, well below what a person notices.
const STAGGER: Duration = Duration::from_millis(200);
/// How long a resolver that didn't answer in time is asked last.
const SET_BACK: Duration = Duration::from_secs(30);
/// How many name servers of `resolv.conf` are asked: glibc's `MAXNS`.
const MAX_NS: usize = 3;
/// How many resolvers can be being asked at once: each query in each connection asks each of them
/// at most once.
const ASKING: usize = Limits::DEFAULT.connections * MAX_NS;
/// How often at most `resolv.conf` is looked at for a change: once a second, and only when asked.
const LOOK_EVERY: Duration = Duration::from_secs(1);
/// The longest answer taken over UDP, as Go's `maxResponseBytes`: a longer one is asked for again
/// over TCP, so a query reads into a small buffer.
const UDP_ANSWER: usize = 4095;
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

/// The name servers in a `resolv.conf`, on `port` (53): the first `MAX_NS`, as glibc takes.
pub fn resolvers_in(path: &Path, port: u16) -> anyhow::Result<Vec<SocketAddr>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let resolvers: Vec<SocketAddr> = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        // A zone (`fe80::1%eth0`) can't be written as a `SocketAddr` without its index.
        .filter_map(|rest| rest.trim().parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, port))
        .take(MAX_NS)
        .collect();
    if resolvers.is_empty() {
        bail!("{} names no name server", path.display());
    }
    Ok(resolvers)
}

/// The host's resolvers, as its `resolv.conf` names them now (DHCP or another network changes it),
/// those that answer first.
pub struct Resolvers {
    path: PathBuf,
    port: u16,
    state: Mutex<State>,
    /// Places for resolvers being asked, by queries or after them: bounded however many queries
    /// come while a resolver is silent.
    asking: Arc<Semaphore>,
    /// Told what keeps clients from DNS, or that nothing does, when that changes.
    report: Box<dyn Fn(Option<String>) + Send + Sync>,
}

struct State {
    named: Vec<SocketAddr>,
    /// The file as it was last read: when it was changed, its length, its inode.
    file: Option<(std::time::SystemTime, u64, u64)>,
    looked: std::time::Instant,
    /// Until when each resolver that didn't answer in time is asked last.
    set_back: HashMap<SocketAddr, std::time::Instant>,
    /// Why the file can't be read, if it can't: the last resolvers it named are asked meanwhile.
    unreadable: Option<String>,
    /// Why no resolver answered the last query at all, if none did.
    unanswered: Option<String>,
    reported: Option<String>,
}

impl Resolvers {
    /// The resolvers that `path` names on `port` (53). Fails if it names none.
    pub fn new(
        path: &Path,
        port: u16,
        report: impl Fn(Option<String>) + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let named = resolvers_in(path, port)?;
        Ok(Self::of(path, port, named, report))
    }

    /// Only `resolver`, for tests: `path` need not name it.
    #[cfg(test)]
    pub fn with(path: &Path, resolver: SocketAddr) -> Self {
        Self::of(path, resolver.port(), vec![resolver], |_| {})
    }

    fn of(
        path: &Path,
        port: u16,
        named: Vec<SocketAddr>,
        report: impl Fn(Option<String>) + Send + Sync + 'static,
    ) -> Self {
        Self {
            path: path.to_owned(),
            port,
            state: Mutex::new(State {
                named,
                file: file_of(path),
                looked: std::time::Instant::now(),
                set_back: HashMap::new(),
                unreadable: None,
                unanswered: None,
                reported: None,
            }),
            asking: Arc::new(Semaphore::new(ASKING)),
            report: Box::new(report),
        }
    }

    /// Asks `resolver`, the `i`th of a query's, in a task of its own that tells `tx` what it said
    /// and goes on to its own timeout even when the query no longer waits for it.
    async fn ask(
        self: &Arc<Self>,
        i: usize,
        resolver: SocketAddr,
        query: &Arc<[u8]>,
        tx: &tokio::sync::mpsc::Sender<(usize, Said)>,
    ) -> anyhow::Result<()> {
        let place = self.asking.clone().acquire_owned().await?;
        let (resolvers, query, tx) = (self.clone(), query.clone(), tx.clone());
        tokio::spawn(async move {
            let result = ask(&query, resolver).await;
            match &result {
                Ok(_) => resolvers.answered(resolver),
                Err(_) => resolvers.set_back(resolver),
            }
            drop(place);
            // There is room for every resolver's answer. Once the query has been answered nobody
            // waits for this one any more, and that is all a failed send means.
            let _ = tx.try_send((i, Said::of(result)));
        });
        Ok(())
    }

    pub fn named(&self) -> Vec<SocketAddr> {
        self.lock().named.clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The resolvers to ask, in order: those that answer as the file has them, then those set back.
    fn in_order(&self) -> Vec<SocketAddr> {
        let mut state = self.lock();
        let now = std::time::Instant::now();
        if now.duration_since(state.looked) >= LOOK_EVERY {
            state.looked = now;
            let file = file_of(&self.path);
            if file != state.file || state.unreadable.is_some() {
                match resolvers_in(&self.path, self.port) {
                    Ok(named) => {
                        if named != state.named {
                            tracing::info!(resolvers = ?named, "the host's resolvers changed");
                        }
                        state.file = file;
                        state.named = named;
                        state.unreadable = None;
                    }
                    Err(e) => {
                        if state.unreadable.is_none() {
                            tracing::warn!(
                                error = format!("{e:#}"),
                                resolvers = ?state.named,
                                "asking the resolvers it named before"
                            );
                        }
                        state.unreadable = Some(format!("{e:#}"));
                    }
                }
                self.report_changes(&mut state);
            }
        }
        state.set_back.retain(|_, until| *until > now);
        let (mut first, mut last): (Vec<_>, Vec<_>) = state
            .named
            .iter()
            .partition(|resolver| !state.set_back.contains_key(resolver));
        last.sort_by_key(|resolver| state.set_back[resolver]);
        first.append(&mut last);
        first
    }

    /// `resolver` gave no answer, in time or at all: it is asked last for a while.
    fn set_back(&self, resolver: SocketAddr) {
        let until = std::time::Instant::now() + SET_BACK;
        self.lock().set_back.insert(resolver, until);
    }

    /// `resolver` answered, if only that it failed.
    fn answered(&self, resolver: SocketAddr) {
        let mut state = self.lock();
        state.set_back.remove(&resolver);
        state.unanswered = None;
        self.report_changes(&mut state);
    }

    fn unanswered(&self, why: String) {
        let mut state = self.lock();
        state.unanswered = Some(why);
        self.report_changes(&mut state);
    }

    fn report_changes(&self, state: &mut State) {
        let problem = match (&state.unreadable, &state.unanswered) {
            (None, None) => None,
            (Some(file), None) => Some(format!("{}: {file}", self.path.display())),
            (None, Some(none)) => Some(format!("no resolver answers: {none}")),
            (Some(file), Some(none)) => Some(format!(
                "no resolver answers: {none}; {}: {file}",
                self.path.display()
            )),
        };
        if problem != state.reported {
            state.reported.clone_from(&problem);
            (self.report)(problem);
        }
    }
}

/// What tells a change of a file: when it was changed, its length and its inode.
fn file_of(path: &Path) -> Option<(std::time::SystemTime, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len(), meta.ino()))
}

/// Answers DNS queries on `listener`. Ends only if it can no longer wait for connections.
pub async fn serve<A: Access>(
    listener: TcpListener,
    resolvers: Arc<Resolvers>,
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
    resolvers: &Arc<Resolvers>,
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

/// What a resolver said to one query.
enum Said {
    /// Records for the name.
    Found(Vec<u8>),
    /// That the name, or the type for it, has none (`NXDOMAIN`, or `NOERROR` without answers).
    Nothing(Vec<u8>),
    /// That it couldn't or wouldn't answer (`FORMERR`, `SERVFAIL`, `NOTIMP`, `REFUSED`): another
    /// may.
    Failed(Vec<u8>),
    /// No answer at all: an error or a timeout.
    Error(anyhow::Error),
}

impl Said {
    fn of(result: anyhow::Result<Vec<u8>>) -> Self {
        let Ok(answer) = result else {
            return Self::Error(result.unwrap_err());
        };
        let rcode = answer.get(3).map(|flags| flags & 0x0f);
        let answers = answer
            .get(6..8)
            .map(|count| u16::from_be_bytes([count[0], count[1]]));
        match (rcode, answers) {
            (Some(1 | 2 | 4 | 5), _) => Self::Failed(answer),
            (Some(0), Some(1..)) => Self::Found(answer),
            _ => Self::Nothing(answer),
        }
    }
}

/// Asks the resolvers in order, the next one too each time one hasn't answered within `STAGGER`
/// (at once when one fails). Records are taken from whichever resolver gives them first; that a
/// name has none is taken only once every resolver before it in the order has failed, as a
/// resolver later in `resolv.conf` may not know names that an earlier one does (an internal one
/// first, a public one second). An answer that says the resolver failed is given only if no other
/// comes.
///
/// A resolver still being asked when the answer is given goes on to its own `RESOLVER_TIMEOUT`,
/// apart from the query: an answer however late leaves it where it is in the order, and only an
/// error or a timeout sets it back.
pub async fn resolve(query: &[u8], resolvers: &Arc<Resolvers>) -> anyhow::Result<Vec<u8>> {
    let query: Arc<[u8]> = query.into();
    let order = resolvers.in_order();
    let (tx, mut rx) = tokio::sync::mpsc::channel(order.len().max(1));
    let mut said: Vec<Option<Said>> = order.iter().map(|_| None).collect();
    let mut asked = 0;
    loop {
        if let Some(found) = decided(&said, &order) {
            if let Err(e) = &found {
                resolvers.unanswered(format!("{e:#}"));
            }
            return found;
        }
        let failed = asked > 0 && said[..asked].iter().all(Option::is_some);
        if asked < order.len() && (asked == 0 || failed) {
            resolvers.ask(asked, order[asked], &query, &tx).await?;
            asked += 1;
            continue;
        }
        tokio::select! {
            got = rx.recv() => {
                // `tx` is held here, so the channel stays open.
                let (i, what) = got.context("a resolver's answer")?;
                said[i] = Some(what);
            }
            () = sleep(STAGGER), if asked < order.len() => {
                resolvers.ask(asked, order[asked], &query, &tx).await?;
                asked += 1;
            }
        }
    }
}

/// The answer to give, once there is one: the first records found; else, once every resolver has
/// said something, the first that said the name has none, the first failure, or the last error.
fn decided(said: &[Option<Said>], order: &[SocketAddr]) -> Option<anyhow::Result<Vec<u8>>> {
    for (i, what) in said.iter().enumerate() {
        match what {
            // Records from one asked after it needn't wait for this one.
            None => {
                return said[i + 1..].iter().find_map(|what| match what {
                    Some(Said::Found(answer)) => Some(Ok(answer.clone())),
                    _ => None,
                });
            }
            Some(Said::Found(answer) | Said::Nothing(answer)) => return Some(Ok(answer.clone())),
            Some(Said::Failed(_) | Said::Error(_)) => {}
        }
    }
    let failure = said.iter().find_map(|what| match what {
        Some(Said::Failed(answer)) => Some(answer.clone()),
        _ => None,
    });
    if let Some(answer) = failure {
        return Some(Ok(answer));
    }
    let error = said
        .iter()
        .zip(order)
        .rev()
        .find_map(|(what, resolver)| match what {
            Some(Said::Error(e)) => Some(anyhow::anyhow!("{resolver}: {e:#}")),
            _ => None,
        });
    Some(Err(error.unwrap_or_else(|| anyhow::anyhow!("no resolvers"))))
}

/// One resolver, over UDP, and again over TCP if the answer was cut short.
async fn ask(query: &[u8], resolver: SocketAddr) -> anyhow::Result<Vec<u8>> {
    match timeout(RESOLVER_TIMEOUT, over_udp(query, resolver)).await {
        Ok(Ok(answer)) if truncated(&answer) || answer.len() > UDP_ANSWER => {
            timeout(RESOLVER_TIMEOUT, over_tcp(query, resolver))
                .await
                .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out over TCP")))
        }
        Ok(result) => result,
        Err(_) => Err(anyhow::anyhow!("timed out")),
    }
}

/// The TC bit: the answer did not fit in a datagram.
fn truncated(answer: &[u8]) -> bool {
    answer.get(2).is_some_and(|flags| flags & 0x02 != 0)
}

/// Over UDP with an ID of its own, as DNS over HTTPS clients send 0: one who can send as the
/// resolver would otherwise only have to hit the port (#49). The answer gets the client's ID back.
async fn over_udp(query: &[u8], resolver: SocketAddr) -> anyhow::Result<Vec<u8>> {
    let any: SocketAddr = match resolver {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(any).await?;
    crate::exit_use::own(&socket)?;
    socket.connect(resolver).await?;
    let mut sent = query.to_vec();
    sent[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
    socket.send(&sent).await?;
    // One byte more, to tell an answer that didn't fit.
    let mut buf = vec![0; UDP_ANSWER + 1];
    loop {
        let len = socket.recv(&mut buf).await?;
        if answers(&sent, &buf[..len]) {
            buf.truncate(len);
            buf[..2].copy_from_slice(&query[..2]);
            return Ok(buf);
        }
    }
}

/// Whether `answer` is the answer to `query`: the same ID, and the same question, its name in
/// any ASCII case, as some resolvers change it (#49). A query that has more than one question, or
/// none, matches on its ID and count only. An error without the question (`FORMERR`, `SERVFAIL`,
/// `NOTIMP`, `REFUSED`, as some resolvers send them) counts too: [`Said::of`] takes it as a failure, which
/// only sends the query on to the next resolver, and is given only when none answers, where a
/// timeout would have given an error.
fn answers(query: &[u8], answer: &[u8]) -> bool {
    if answer.len() < HEADER || query.len() < HEADER || answer[..2] != query[..2] {
        return false;
    }
    if answer[4..6] == [0, 0] && matches!(answer[3] & 0x0f, 1 | 2 | 4 | 5) {
        return true;
    }
    if answer[4..6] != query[4..6] {
        return false;
    }
    match (query[4..6] == [0, 1])
        .then(|| question_end(query))
        .flatten()
    {
        Some(end) => answer.get(HEADER..end).is_some_and(|asked| {
            let name = end - 4;
            asked[..name - HEADER].eq_ignore_ascii_case(&query[HEADER..name])
                && asked[name - HEADER..] == query[name..end]
        }),
        None => true,
    }
}

async fn over_tcp(query: &[u8], resolver: SocketAddr) -> anyhow::Result<Vec<u8>> {
    let socket = match resolver {
        SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
        SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
    };
    crate::exit_use::own(&socket)?;
    let mut stream = socket.connect(resolver).await?;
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
    use tokio::net::TcpStream;

    use super::*;

    /// An answer counts only with the ID that was sent upstream and the same question, and the
    /// client gets its own ID back (#49).
    #[test]
    fn answers_are_matched_on_id_and_question() {
        let asked = query();
        let mut answer = asked.clone();
        answer[2] |= 0x80;
        assert!(answers(&asked, &answer));
        let mut other_id = answer.clone();
        other_id[1] ^= 1;
        assert!(!answers(&asked, &other_id));
        let mut other_name = answer.clone();
        other_name[HEADER + 1] = b'x';
        assert!(!answers(&asked, &other_name));
        let mut other_type = answer.clone();
        let end = question_end(&asked).unwrap();
        other_type[end - 3] = 28;
        assert!(!answers(&asked, &other_type));
        assert!(!answers(&asked, &answer[..HEADER]));
        // Some resolvers give the name in another case.
        let mut other_case = answer.clone();
        other_case[HEADER..end - 4].make_ascii_uppercase();
        assert_ne!(other_case, answer);
        assert!(answers(&asked, &other_case));
        let mut other_class = answer.clone();
        other_class[end - 1] ^= 0x20;
        assert!(!answers(&asked, &other_class));
        // An error without the question, as FORMERR, SERVFAIL, NOTIMP and REFUSED may come,
        // counts; it is taken as a failure, so it can only send us on to the next resolver.
        for rcode in [1, 2, 4, 5] {
            let mut error = answer[..HEADER].to_vec();
            error[3] = (error[3] & 0xf0) | rcode;
            error[4..6].copy_from_slice(&[0, 0]);
            assert!(answers(&asked, &error), "{rcode}");
            assert!(
                matches!(Said::of(Ok(error.clone())), Said::Failed(_)),
                "{rcode}"
            );
            // Only with the query's ID.
            error[1] ^= 1;
            assert!(!answers(&asked, &error), "{rcode}");
        }
        // Not so without an error.
        let mut empty = answer[..HEADER].to_vec();
        empty[4..6].copy_from_slice(&[0, 0]);
        assert!(!answers(&asked, &empty));
    }

    /// A forged answer with the client's ID, sent before the real one, is passed over.
    #[tokio::test]
    async fn the_upstream_id_is_its_own() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0; 512];
            let (len, from) = socket.recv_from(&mut buf).await.unwrap();
            let mut answer = buf[..len].to_vec();
            answer[2] |= 0x80;
            let mut forged = answer.clone();
            forged[..2].copy_from_slice(&[0x12, 0x34]);
            forged.extend([0xde, 0xad]);
            // The upstream ID is random: one in 65536 is the client's own.
            if buf[..2] != [0x12, 0x34] {
                socket.send_to(&forged, from).await.unwrap();
            }
            socket.send_to(&answer, from).await.unwrap();
        });
        let got = over_udp(&query(), resolver).await.unwrap();
        assert_eq!(got[..2], [0x12, 0x34]);
        assert_eq!(got.len(), query().len(), "not the forged answer");
    }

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
        resolver_padded(tc, 0).await
    }

    /// As [`resolver`], with `pad` bytes more in each answer over UDP.
    async fn resolver_padded(tc: bool, pad: usize) -> SocketAddr {
        // Both on one port: the port that TCP gets may be taken for UDP, so try again then.
        let (udp, tcp, addr) = 'bound: {
            for _ in 0..100 {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = tcp.local_addr().unwrap();
                if let Ok(udp) = UdpSocket::bind(addr).await {
                    break 'bound (udp, tcp, addr);
                }
            }
            panic!("no port free for both UDP and TCP");
        };
        tokio::spawn(async move {
            let mut buf = vec![0; 512];
            while let Ok((len, from)) = udp.recv_from(&mut buf).await {
                // Something else first, which must be ignored.
                udp.send_to(&[0xde, 0xad, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0], from)
                    .await
                    .unwrap();
                let mut answer = buf[..len].to_vec();
                answer[2] |= 0x80 | if tc { 0x02 } else { 0 };
                // An answer, as far as the header says.
                answer[7] = 1;
                answer.resize(answer.len() + pad, 0);
                udp.send_to(&answer, from).await.unwrap();
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let len = stream.read_u16().await.unwrap();
                let mut answer = vec![0; usize::from(len)];
                stream.read_exact(&mut answer).await.unwrap();
                answer[2] |= 0x80;
                answer[7] = 1;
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
        let resolvers = fixed(&[silent, good]);
        let asked = std::time::Instant::now();
        let answer = resolve(&query(), &resolvers).await.unwrap();
        assert_eq!(answer[..2], query()[..2]);
        assert_eq!(answer[2] & 0x80, 0x80);
        assert_eq!(answer.len(), query().len());
        // Without waiting out the silent one's 2 s.
        assert!(
            asked.elapsed() < Duration::from_millis(600),
            "{:?}",
            asked.elapsed()
        );
        // It may just be slow: until its own time is up it stays first.
        assert_eq!(resolvers.in_order(), [silent, good]);
        sleep(RESOLVER_TIMEOUT + Duration::from_millis(100)).await;
        // Then it is asked last, so the next query doesn't wait for it at all.
        assert_eq!(resolvers.in_order(), [good, silent]);
        let asked = std::time::Instant::now();
        resolve(&query(), &resolvers).await.unwrap();
        assert!(asked.elapsed() < STAGGER, "{:?}", asked.elapsed());
    }

    #[tokio::test]
    async fn a_slow_resolver_stays_first() {
        let slow = answering(Duration::from_millis(300), 0, 1).await;
        let resolvers = fixed(&[slow, resolver(false).await]);
        resolve(&query(), &resolvers).await.unwrap();
        sleep(Duration::from_millis(300)).await;
        assert_eq!(resolvers.in_order()[0], slow);
    }

    #[tokio::test]
    async fn that_a_name_has_nothing_waits_for_the_resolvers_before() {
        const NXDOMAIN: u8 = 3;
        let slow = answering(Duration::from_millis(300), 0, 1).await;
        let public = answering(Duration::ZERO, NXDOMAIN, 0).await;
        let asked = std::time::Instant::now();
        let answer = resolve(&query(), &fixed(&[slow, public])).await.unwrap();
        assert_eq!(answer[3] & 0x0f, 0);
        assert!(asked.elapsed() >= Duration::from_millis(300));

        // Once the one before has given up, it is the answer.
        let (_silent, silent) = silent().await;
        let asked = std::time::Instant::now();
        let answer = resolve(&query(), &fixed(&[silent, public])).await.unwrap();
        assert_eq!(answer[3] & 0x0f, NXDOMAIN);
        assert!(asked.elapsed() >= RESOLVER_TIMEOUT);
    }

    #[tokio::test]
    async fn queries_to_a_silent_resolver_ask_it_a_bounded_number_of_times() {
        let (silent, addr) = silent().await;
        let mut resolvers = Resolvers::of(
            Path::new("/nonexistent/resolv.conf"),
            53,
            vec![addr],
            |_| {},
        );
        resolvers.asking = Arc::new(Semaphore::new(4));
        let resolvers = Arc::new(resolvers);
        for _ in 0..20 {
            let resolvers = resolvers.clone();
            // As a query in `answer`, which gives up in time: these give up sooner.
            tokio::spawn(async move {
                timeout(Duration::from_millis(300), resolve(&query(), &resolvers)).await
            });
        }
        let mut asked = 0;
        let mut buf = [0; 512];
        while timeout(Duration::from_millis(500), silent.recv(&mut buf))
            .await
            .is_ok()
        {
            asked += 1;
        }
        assert_eq!(asked, 4);
        assert_eq!(resolvers.asking.available_permits(), 0);
        // The queries have given up; once the resolver's own time is up, the places are free again.
        sleep(RESOLVER_TIMEOUT).await;
        assert_eq!(resolvers.asking.available_permits(), 4);
        assert!(
            timeout(Duration::from_millis(100), silent.recv(&mut buf))
                .await
                .is_err()
        );
    }

    /// Resolvers that `resolv.conf` doesn't name, which follow no file.
    fn fixed(named: &[SocketAddr]) -> Arc<Resolvers> {
        Arc::new(Resolvers::of(
            Path::new("/nonexistent/resolv.conf"),
            53,
            named.to_vec(),
            |_| {},
        ))
    }

    /// A resolver that answers every query after `after`, with `rcode` and `answers` records as far
    /// as the header says.
    async fn answering(after: Duration, rcode: u8, answers: u8) -> SocketAddr {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0; 512];
            while let Ok((len, from)) = socket.recv_from(&mut buf).await {
                let mut answer = buf[..len].to_vec();
                answer[2] |= 0x80;
                answer[3] = (answer[3] & 0xf0) | rcode;
                answer[7] = answers;
                let socket = socket.clone();
                tokio::spawn(async move {
                    sleep(after).await;
                    socket.send_to(&answer, from).await.unwrap();
                });
            }
        });
        addr
    }

    /// A resolver that answers every query with `SERVFAIL`.
    async fn failing() -> SocketAddr {
        answering(Duration::ZERO, 2, 0).await
    }

    /// A port that nobody listens on: a query there fails at once.
    async fn refusing() -> SocketAddr {
        UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
    }

    #[tokio::test]
    async fn an_answer_that_says_the_resolver_failed_gives_way_to_another() {
        let answer = resolve(&query(), &fixed(&[failing().await, resolver(false).await]))
            .await
            .unwrap();
        assert_eq!(answer[3] & 0x0f, 0);
        // When it is the only answer, it is given.
        let answer = resolve(&query(), &fixed(&[failing().await, refusing().await]))
            .await
            .unwrap();
        assert_eq!(answer[3] & 0x0f, 2);
    }

    #[tokio::test]
    async fn no_resolver_answering_is_reported_until_one_does() {
        let reports = Arc::new(Mutex::new(Vec::new()));
        let dead = refusing().await;
        let path = std::env::temp_dir().join(format!("taillightd-report-{}", std::process::id()));
        let told = reports.clone();
        let resolvers = Arc::new(Resolvers::of(&path, 53, vec![dead], move |problem| {
            told.lock().unwrap().push(problem);
        }));
        assert!(resolve(&query(), &resolvers).await.is_err());
        assert!(resolve(&query(), &resolvers).await.is_err());
        // A resolver that says it failed did answer.
        resolvers.lock().named = vec![dead, failing().await];
        let answer = resolve(&query(), &resolvers).await.unwrap();
        assert_eq!(answer[3] & 0x0f, 2);
        let reports = reports.lock().unwrap();
        assert_eq!(reports.len(), 2, "{reports:?}");
        assert!(
            reports[0]
                .as_deref()
                .is_some_and(|problem| problem.starts_with("no resolver answers")),
            "{reports:?}"
        );
        assert_eq!(reports[1], None);
    }

    #[tokio::test]
    async fn a_changed_resolv_conf_is_followed() {
        let good = resolver(false).await;
        let dir = std::env::temp_dir().join(format!("taillightd-follow-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        // Documentation's address: nothing answers there.
        std::fs::write(&path, "nameserver 192.0.2.1\n").unwrap();
        let resolvers = Arc::new(Resolvers::new(&path, good.port(), |_| {}).unwrap());
        std::fs::write(&path, "nameserver 127.0.0.1\nnameserver 192.0.2.1\n").unwrap();
        sleep(LOOK_EVERY).await;
        let asked = std::time::Instant::now();
        resolve(&query(), &resolvers).await.unwrap();
        assert!(asked.elapsed() < STAGGER, "{:?}", asked.elapsed());
        assert_eq!(resolvers.named()[0], good);

        // A file that can't be read leaves the resolvers it named last.
        std::fs::remove_file(&path).unwrap();
        sleep(LOOK_EVERY).await;
        resolve(&query(), &resolvers).await.unwrap();
        assert_eq!(resolvers.named()[0], good);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn an_answer_too_long_for_the_buffer_is_asked_again_over_tcp() {
        let resolver = resolver_padded(false, UDP_ANSWER).await;
        let answer = resolve(&query(), &fixed(&[resolver])).await.unwrap();
        assert!(answer.ends_with(b"full"));
    }

    #[tokio::test]
    async fn a_cut_answer_is_asked_again_over_tcp() {
        let answer = resolve(&query(), &fixed(&[resolver(true).await]))
            .await
            .unwrap();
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
        let resolvers = fixed(&[resolver(false).await]);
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
        let resolvers = fixed(&[resolver(false).await]);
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
        if !crate::testing::own_process() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let task_addr = listener.local_addr().unwrap();
        let resolvers = fixed(&[resolver(false).await]);
        let limits = Limits {
            read_timeout: Duration::from_secs(60),
            ..SHORT
        };
        let task = tokio::spawn(serve(listener, resolvers, Arc::new(Allow(true)), limits));
        sleep(Duration::from_millis(100)).await;

        let full = crate::testing::FilesFull::new();
        let refused = TcpStream::connect(task_addr).await.unwrap();
        // The server can't take it: accept fails for a while.
        sleep(Duration::from_millis(500)).await;
        assert!(!task.is_finished(), "{:?}", task.await);
        drop(full);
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

    #[test]
    fn the_server_outlives_failed_accepts() {
        crate::testing::in_own_process("doh::tests::accept_errors_in_this_process");
    }

    fn get(path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: peer\r\nConnection: close\r\n\r\n").into_bytes()
    }

    #[tokio::test]
    async fn get_and_post_are_answered() {
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query());
        let response = http(true, get(&format!("/dns-query?dns={encoded}"))).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        // The fake resolver's answer: the question, with one record as far as the header says.
        assert!(response.ends_with(&query()[8..]));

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
        let resolvers = resolvers_in(&path, 53).unwrap();
        std::fs::write(&path, "search example.com\n").unwrap();
        assert!(resolvers_in(&path, 53).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            resolvers,
            ["192.0.2.53:53", "[2001:db8::53]:53"].map(|addr| addr.parse::<SocketAddr>().unwrap())
        );
    }
}
