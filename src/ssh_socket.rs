//! The sockets that an SSH client's port forwarding asks for, opened as the local user that it
//! logged in as, as Go's forwarding children do: a process of this program is started for each,
//! drops to the user's uid, gid and groups before it does anything else, connects or binds, and
//! hands the socket back over a socket pair. So the kernel checks the user's rights, not
//! root's: a port below 1024 can't be bound by an ordinary user, and names are looked up as
//! the user.
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    net::{TcpListener, TcpStream, ToSocketAddrs},
    os::{
        fd::{AsFd, BorrowedFd, OwnedFd},
        unix::net::UnixStream,
    },
    process::Stdio,
    time::Duration,
};

use anyhow::{Context, bail};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};

/// The subcommand that the child is started with.
pub const SUBCOMMAND: &str = "ssh-socket";
/// What the child is to do, in its environment: `UID GID GROUPS dial|listen HOST PORT`.
pub const WORK: &str = "TAILLIGHTD_SSH_SOCKET";

/// How long the child may take: a connection that isn't made by then is given up.
const LIMIT: Duration = Duration::from_secs(15);

/// A local user, as the child becomes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

/// What the child does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Connects to a host and port: `ssh -L`.
    Dial { host: String, port: u16 },
    /// Listens on an address and port, 0 for any: `ssh -R`.
    Listen { address: String, port: u16 },
}

/// Opens `op`'s socket as `user`, in a child of its own. Returns the socket, and the address
/// that it is bound to here.
pub async fn open_as(user: &User, op: &Op) -> anyhow::Result<(OwnedFd, String)> {
    let (here, there) = UnixStream::pair()?;
    let groups: Vec<String> = user.groups.iter().map(u32::to_string).collect();
    let (kind, host, port) = match op {
        Op::Dial { host, port } => ("dial", host, port),
        Op::Listen { address, port } => ("listen", address, port),
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        bail!("no such host {host:?}");
    }
    let work = format!(
        "{} {} {} {kind} {host} {port}",
        user.uid,
        user.gid,
        groups.join(",")
    );
    // On Linux, the running program itself: after an upgrade, `current_exe` names a file that
    // is gone, or another one, until the service starts again.
    #[cfg(target_os = "linux")]
    let program = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let program = std::env::current_exe().context("finding this program")?;
    let mut command = tokio::process::Command::new(program);
    // Tests have no subcommands: the test below is the child there.
    #[cfg(not(test))]
    command.arg(SUBCOMMAND);
    #[cfg(test)]
    command.args(["--exact", "ssh_socket::tests::a_child", "--ignored", "-q"]);
    command
        .env_clear()
        .env(WORK, work)
        .current_dir("/")
        .stdin(Stdio::from(OwnedFd::from(there)))
        .stdout(Stdio::null())
        .stderr(if cfg!(test) {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .kill_on_drop(true);
    let spawned = command.spawn();
    // Its end of the pair goes with it, so that a child that ends without an answer is seen to.
    drop(command);
    let mut child = spawned.context("starting the child that opens the socket")?;
    // Waited for without a thread of its own, so that many at once take nothing from the
    // blocking pool, and a connection that ends drops the wait, and the child with it.
    here.set_nonblocking(true)?;
    let here = tokio::net::UnixStream::from_std(here)?;
    let answer = tokio::time::timeout(LIMIT, async {
        loop {
            here.readable().await?;
            match here.try_io(tokio::io::Interest::READABLE, || {
                received(here.as_fd()).map_err(std::io::Error::from)
            }) {
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                got => return got,
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("the child that opens the socket took longer than {LIMIT:?}"))?
    .context("waiting for the child that opens the socket")?;
    // It ends as soon as it has sent the socket.
    let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    answered(answer)
}

/// What the child sent: its line, and the socket if one came with it.
struct Received {
    line: String,
    empty: bool,
    fd: Option<OwnedFd>,
}

fn received(from: BorrowedFd<'_>) -> rustix::io::Result<Received> {
    let mut text = [0u8; 512];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = RecvAncillaryBuffer::new(&mut space);
    // Not for the programs that sessions start, which other tasks may start meanwhile: on Linux
    // the socket arrives with close-on-exec set.
    #[cfg(target_os = "linux")]
    let flags = RecvFlags::CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let flags = RecvFlags::empty();
    let got = rustix::net::recvmsg(from, &mut [IoSliceMut::new(&mut text)], &mut control, flags)?;
    let line = String::from_utf8_lossy(&text[..got.bytes])
        .trim_end()
        .to_owned();
    let mut fds = control.drain().filter_map(|message| match message {
        RecvAncillaryMessage::ScmRights(fds) => Some(fds),
        _ => None,
    });
    let fd = fds.next().and_then(|mut fds| fds.next());
    // macOS has no `CMSG_CLOEXEC`: there a session started between the two calls could get it.
    #[cfg(not(target_os = "linux"))]
    if let Some(fd) = &fd {
        rustix::io::fcntl_setfd(fd, rustix::io::FdFlags::CLOEXEC)?;
    }
    Ok(Received {
        line,
        empty: got.bytes == 0,
        fd,
    })
}

/// The child's answer: a line, and the socket if it says `ok`.
fn answered(Received { line, empty, fd }: Received) -> anyhow::Result<(OwnedFd, String)> {
    match (line.split_once(' '), fd) {
        (Some(("ok", address)), Some(fd)) => Ok((fd, address.to_owned())),
        (Some(("err", reason)), _) => bail!("{reason}"),
        _ if empty => bail!("the child that opens the socket ended without an answer"),
        _ => bail!("the child that opens the socket answered {line:?}"),
    }
}

/// The child, with `work` from [`WORK`] and the socket pair as its standard input. Becomes the
/// user first, while it is the only thread. Whatever fails, the reason goes back to the parent.
pub fn child(work: &str) -> anyhow::Result<()> {
    let to = std::io::stdin();
    match open(work) {
        Ok((fd, address)) => send(to.as_fd(), &format!("ok {address}\n"), Some(fd.as_fd())),
        Err(e) => send(to.as_fd(), &format!("err {e:#}\n"), None),
    }
}

fn open(work: &str) -> anyhow::Result<(OwnedFd, String)> {
    let words: Vec<&str> = work.split(' ').collect();
    let [uid, gid, groups, kind, host, port] = words[..] else {
        bail!("{WORK} is to be UID GID GROUPS dial|listen HOST PORT");
    };
    let user = User {
        uid: uid.parse()?,
        gid: gid.parse()?,
        groups: groups
            .split(',')
            .filter(|g| !g.is_empty())
            .map(str::parse)
            .collect::<Result<_, _>>()?,
    };
    let port: u16 = port.parse()?;
    become_user(&user)?;
    match kind {
        "dial" => dial(host, port),
        "listen" => listen(host, port),
        _ => bail!("no such operation {kind:?}"),
    }
}

fn dial(host: &str, port: u16) -> anyhow::Result<(OwnedFd, String)> {
    let mut last = None;
    for address in (host, port)
        .to_socket_addrs()
        .with_context(|| format!("looking up {host}"))?
    {
        match TcpStream::connect_timeout(&address, LIMIT) {
            Ok(stream) => {
                let here = stream.local_addr()?.to_string();
                return Ok((OwnedFd::from(stream), here));
            }
            Err(e) => last = Some(e),
        }
    }
    match last {
        Some(e) => Err(e).with_context(|| format!("connecting to {host} port {port}")),
        None => bail!("{host} has no address"),
    }
}

fn listen(address: &str, port: u16) -> anyhow::Result<(OwnedFd, String)> {
    let listener = TcpListener::bind((address, port))
        .with_context(|| format!("listening on {address} port {port}"))?;
    let here = listener.local_addr()?.to_string();
    Ok((OwnedFd::from(listener), here))
}

fn send(to: BorrowedFd<'_>, line: &str, fd: Option<BorrowedFd<'_>>) -> anyhow::Result<()> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    let fds = fd.as_slice();
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        bail!("no room for the socket");
    }
    rustix::net::sendmsg(
        to,
        &[IoSlice::new(line.as_bytes())],
        &mut control,
        SendFlags::empty(),
    )?;
    Ok(())
}

/// Takes the user's groups, group and uid, in that order (the uid last, as it takes the right to
/// change the others), and checks that no way back to root is left. A child that isn't root
/// (in tests) has to be the user already.
fn become_user(user: &User) -> anyhow::Result<()> {
    if rustix::process::geteuid().as_raw() != 0 {
        let is = rustix::process::getuid().as_raw() == user.uid
            && rustix::process::getgid().as_raw() == user.gid;
        return match is {
            true => Ok(()),
            false => bail!("only root can become another user"),
        };
    }
    let groups: Vec<libc::gid_t> = user.groups.clone();
    // SAFETY: setgroups reads `groups.len()` entries of `groups`, which lives through the call.
    if unsafe { libc::setgroups(groups.len() as _, groups.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setgroups");
    }
    // SAFETY: plain system calls that take numbers.
    if unsafe { libc::setgid(user.gid) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setgid");
    }
    // SAFETY: as above.
    if unsafe { libc::setuid(user.uid) } != 0 {
        return Err(std::io::Error::last_os_error()).context("setuid");
    }
    let is = rustix::process::getuid().as_raw() == user.uid
        && rustix::process::geteuid().as_raw() == user.uid
        && rustix::process::getgid().as_raw() == user.gid
        && rustix::process::getegid().as_raw() == user.gid;
    // SAFETY: as above. It must fail for anyone but root.
    let back = user.uid != 0 && unsafe { libc::setuid(0) } == 0;
    if !is || back {
        bail!("not the user {} after changing to it", user.uid);
    }
    Ok(())
}

/// Whether `ssh -R` may listen on `address`, as Go allows: loopback only. No address means
/// 127.0.0.1, which is returned in its place.
pub fn loopback(address: &str) -> Option<&str> {
    match address {
        "" => Some("127.0.0.1"),
        "localhost" => Some(address),
        _ => address
            .parse::<std::net::IpAddr>()
            .ok()
            .filter(std::net::IpAddr::is_loopback)
            .map(|_| address),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The child, when a test started it.
    #[test]
    #[ignore = "the child of open_as in tests"]
    fn a_child() {
        if let Ok(work) = std::env::var(WORK) {
            let done = child(&work);
            if let Err(e) = &done {
                eprintln!("the child: {e:#}");
            }
            std::process::exit(i32::from(done.is_err()));
        }
    }

    fn me() -> User {
        User {
            uid: rustix::process::getuid().as_raw(),
            gid: rustix::process::getgid().as_raw(),
            groups: Vec::new(),
        }
    }

    /// A child connects and listens, and hands the sockets back; what it can't do comes back as
    /// its reason.
    #[tokio::test]
    async fn a_child_opens_sockets_and_says_why_not() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = target.local_addr().unwrap().port();
        let dial = Op::Dial {
            host: "127.0.0.1".into(),
            port,
        };
        let (fd, here) = open_as(&me(), &dial).await.unwrap();
        let stream = TcpStream::from(fd);
        assert_eq!(stream.local_addr().unwrap().to_string(), here);
        let (_, from) = target.accept().unwrap();
        assert_eq!(from, stream.local_addr().unwrap());

        let listen = Op::Listen {
            address: "127.0.0.1".into(),
            port: 0,
        };
        let (fd, here) = open_as(&me(), &listen).await.unwrap();
        let listener = TcpListener::from(fd);
        let _client = TcpStream::connect(&here).unwrap();
        listener.accept().unwrap();

        // Taken already.
        let taken = Op::Listen {
            address: "127.0.0.1".into(),
            port,
        };
        let e = open_as(&me(), &taken).await.unwrap_err();
        assert!(format!("{e:#}").contains("listening on 127.0.0.1"), "{e:#}");
        let other = User {
            uid: me().uid + 1,
            ..me()
        };
        if other.uid != 1 {
            let e = open_as(&other, &dial).await.unwrap_err();
            assert!(format!("{e:#}").contains("only root"), "{e:#}");
        }
        let bad = Op::Dial {
            host: "a b".into(),
            port: 1,
        };
        assert!(open_as(&me(), &bad).await.is_err());
    }

    #[test]
    fn only_loopback_may_be_listened_on() {
        for (asked, allowed) in [
            ("", Some("127.0.0.1")),
            ("localhost", Some("localhost")),
            ("127.0.0.1", Some("127.0.0.1")),
            ("127.1.2.3", Some("127.1.2.3")),
            ("::1", Some("::1")),
            ("0.0.0.0", None),
            ("::", None),
            ("*", None),
            ("100.64.0.9", None),
            ("example.com", None),
        ] {
            assert_eq!(loopback(asked), allowed, "{asked:?}");
        }
    }

    fn receive(from: BorrowedFd<'_>) -> anyhow::Result<(OwnedFd, String)> {
        answered(received(from)?)
    }

    /// A socket goes from one end to the other with its line, as between child and parent, and
    /// arrives closed on exec, so that no session's program gets it.
    #[test]
    fn a_socket_and_its_line_cross_the_pair() {
        let (here, there) = UnixStream::pair().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let fd = OwnedFd::from(listener);
        send(there.as_fd(), &format!("ok {address}\n"), Some(fd.as_fd())).unwrap();
        let (got, said) = receive(here.as_fd()).unwrap();
        assert_eq!(said, address.to_string());
        let flags = rustix::io::fcntl_getfd(&got).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
        let listener = TcpListener::from(got);
        assert_eq!(listener.local_addr().unwrap(), address);
        let _client = TcpStream::connect(address).unwrap();
        listener.accept().unwrap();

        send(there.as_fd(), "err no way\n", None).unwrap();
        let e = receive(here.as_fd()).unwrap_err();
        assert_eq!(format!("{e:#}"), "no way");
        drop(there);
        assert!(receive(here.as_fd()).is_err());
    }
}
