//! What several modules' tests share.

/// Set for a test that `in_own_process` runs; without it, that test does nothing.
pub const OWN_PROCESS: &str = "TAILLIGHTD_TEST_OWN_PROCESS";

/// Runs the ignored test `test` in a process of its own, as one that changes the whole process must
/// be, and checks that it passed.
pub fn in_own_process(test: &str) {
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
