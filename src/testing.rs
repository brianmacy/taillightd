//! What several modules' tests share.

/// Set for a test that `in_own_process` runs; without it, that test does nothing.
pub const OWN_PROCESS: &str = "TAILLIGHTD_TEST_OWN_PROCESS";

/// Runs the ignored test `test` in a process of its own, as one that changes the whole process must
/// be, and checks that it passed.
pub fn in_own_process(test: &str) {
    let mut command = std::process::Command::new(std::env::current_exe().unwrap());
    command
        .args([test, "--exact", "--ignored", "--nocapture"])
        .env(OWN_PROCESS, "1");
    let out = within_limit(command, test);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("1 passed"), "{text}");
}

/// As `in_own_process`, in a network namespace of its own, where its rules, sysctls and interfaces
/// change nothing else of the machine and nothing else of the machine is in the way. Needs root.
pub fn in_own_namespace(test: &str) {
    in_own_namespace_with(test, &[]);
}

/// As `in_own_namespace`, with these environment variables.
pub fn in_own_namespace_with(test: &str, env: &[(&str, &str)]) {
    let ns = "tltest";
    let sh = |args: &[&str]| {
        let mut ip = std::process::Command::new("ip");
        ip.args(args).stderr(std::process::Stdio::null()).status()
    };
    _ = sh(&["netns", "del", ns]);
    assert!(sh(&["netns", "add", ns]).unwrap().success());
    assert!(
        sh(&["-n", ns, "link", "set", "lo", "up"])
            .unwrap()
            .success()
    );
    let mut command = std::process::Command::new("ip");
    command
        .args(["netns", "exec", ns])
        .arg(std::env::current_exe().unwrap())
        .args([test, "--exact", "--ignored", "--nocapture"])
        .env(OWN_PROCESS, "1")
        .envs(env.iter().copied());
    let out = within_limit(command, test);
    _ = sh(&["netns", "del", ns]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("1 passed"), "{text}");
}

/// How long a test in a process of its own may take.
const LIMIT: std::time::Duration = std::time::Duration::from_secs(240);

/// Runs `command` in a process group of its own and returns its output. Past `LIMIT`, or once it
/// has ended, all that is left of the group is killed: so a helper that the test started and
/// left running can't hold its output open, and the wait always ends.
fn within_limit(mut command: std::process::Command, test: &str) -> std::process::Output {
    use std::{io::Read, os::unix::process::CommandExt, process::Stdio};
    command
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let read = |mut from: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut all = Vec::new();
            _ = from.read_to_end(&mut all);
            all
        })
    };
    let stdout = read(Box::new(child.stdout.take().unwrap()));
    let stderr = read(Box::new(child.stderr.take().unwrap()));
    let group = child.id() as libc::pid_t;
    let end = std::time::Instant::now() + LIMIT;
    let (status, late) = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break (status, false);
        }
        if std::time::Instant::now() > end {
            // SAFETY: a plain kill(2) of the group this function made.
            unsafe { libc::killpg(group, libc::SIGKILL) };
            break (child.wait().unwrap(), true);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    // SAFETY: as above; the group may be gone already, which is all right.
    unsafe { libc::killpg(group, libc::SIGKILL) };
    let out = std::process::Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    };
    assert!(
        !late,
        "{test} took more than {LIMIT:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Whether this is the process that `in_own_process` started.
pub fn own_process() -> bool {
    std::env::var_os(OWN_PROCESS).is_some()
}

/// This process with its table of open files full but for one place, for the other end of a
/// connection: so a server's `accept` fails. Room again when dropped.
pub struct FilesFull {
    limit: libc::rlimit,
    fillers: Vec<std::fs::File>,
}

impl FilesFull {
    pub fn new() -> Self {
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
        let mut fillers = Vec::new();
        while let Ok(file) = std::fs::File::open("/dev/null") {
            fillers.push(file);
        }
        fillers.pop();
        Self { limit, fillers }
    }
}

impl Drop for FilesFull {
    fn drop(&mut self) {
        self.fillers.clear();
        // SAFETY: as in `new`.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &self.limit) },
            0
        );
    }
}

/// The allocator of the tests: the system's, counting each thread's allocations so
/// that a test can show that code allocates nothing.
#[global_allocator]
static ALLOCATOR: Counting = Counting;

struct Counting;

thread_local! {
    static ALLOCATIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn counted() {
    // Not while the thread's storage is gone, at its end.
    _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
}

// SAFETY: every call goes to the system allocator unchanged; counting allocates nothing.
unsafe impl std::alloc::GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        counted();
        // SAFETY: as the caller promised for this call.
        unsafe { std::alloc::System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        counted();
        // SAFETY: as the caller promised for this call.
        unsafe { std::alloc::System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
        counted();
        // SAFETY: as the caller promised for this call.
        unsafe { std::alloc::System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        // SAFETY: as the caller promised for this call.
        unsafe { std::alloc::System.dealloc(ptr, layout) }
    }
}

/// How many allocations (and reallocations) `f` made on this thread.
pub fn allocations_in(f: impl FnOnce()) -> u64 {
    let before = ALLOCATIONS.with(|n| n.get());
    f();
    ALLOCATIONS.with(|n| n.get()) - before
}

#[test]
fn allocations_are_counted() {
    assert_eq!(
        allocations_in(|| drop(std::hint::black_box(vec![1u8; 10]))),
        1
    );
    assert_eq!(allocations_in(|| ()), 0);
}

/// New buffers for packets, as a program without the tunnel's would make.
pub struct Fresh;

impl crate::offload::Buffers for Fresh {
    type Packet = Vec<u8>;

    fn get(&mut self, len: usize) -> Vec<u8> {
        Vec::with_capacity(len)
    }
}
