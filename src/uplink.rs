//! Whether this machine can reach the internet: an exit node that cannot should not be offered.

use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use tokio::{
    net::{TcpSocket, TcpStream},
    task::JoinSet,
    time::timeout,
};

/// Whether any of `targets` accepts a TCP connection within `wait`. With no targets, the uplink
/// is taken to work.
pub async fn reachable(targets: &[SocketAddr], wait: Duration) -> bool {
    if targets.is_empty() {
        return true;
    }
    let mut attempts = JoinSet::new();
    for &target in targets {
        attempts.spawn(async move {
            match timeout(wait, connect(target)).await {
                Ok(Ok(_)) => true,
                Ok(Err(e)) => {
                    tracing::debug!(%target, error = %e, "uplink check");
                    false
                }
                Err(_) => {
                    tracing::debug!(%target, "uplink check timed out");
                    false
                }
            }
        });
    }
    while let Some(result) = attempts.join_next().await {
        // A check that panicked tells nothing about the uplink: count it as failed.
        if result.unwrap_or(false) {
            return true;
        }
    }
    false
}

/// A connection to `target` from one of the daemon's own sockets, past the tunnel while it uses
/// an exit node: the uplink is what is checked.
async fn connect(target: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = match target {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    crate::exit_use::own(&socket)?;
    socket.connect(target).await
}

/// Whether the uplink counts as up, with hysteresis: it goes down only after `down_after` failed
/// rounds in a row, and up again after `up_after` good ones, so a lost packet doesn't make
/// clients change exit nodes. An uplink that fails again within `hold_down` of coming back needs
/// twice as many good rounds the next time, so that a flapping link isn't offered at every gap.
#[derive(Debug)]
pub struct Health {
    up: bool,
    streak: u32,
    down_after: u32,
    up_after: u32,
    /// Good rounds needed now to come back.
    needed: u32,
    hold_down: Duration,
    /// When the uplink last came back.
    returned: Option<Instant>,
}

/// The most good rounds a flapping uplink needs.
const MOST_NEEDED: u32 = 64;

impl Health {
    /// Starts as `up`.
    pub fn new(up: bool, down_after: u32, up_after: u32, hold_down: Duration) -> Self {
        Self {
            up,
            streak: 0,
            down_after,
            up_after,
            needed: up_after,
            hold_down,
            returned: None,
        }
    }

    /// Whether a round has failed and the next one is due soon: while the uplink is suspect, so
    /// that the routes are withdrawn on a fresh failure, and while it is down, so that they are
    /// offered again soon after it works.
    pub fn hurried(&self) -> bool {
        !self.up || self.streak > 0
    }

    /// Counts one round, done at `now`. Returns the new state when it changes.
    pub fn observe(&mut self, ok: bool, now: Instant) -> Option<bool> {
        let recent = self
            .returned
            .is_some_and(|at| now.duration_since(at) < self.hold_down);
        if ok == self.up {
            self.streak = 0;
            if ok && !recent {
                self.needed = self.up_after;
            }
            return None;
        }
        self.streak += 1;
        let needed = if self.up {
            self.down_after
        } else {
            self.needed
        };
        if self.streak < needed {
            return None;
        }
        self.up = ok;
        self.streak = 0;
        if ok {
            self.returned = Some(now);
        } else if recent {
            self.needed = self.needed.saturating_mul(2).min(MOST_NEEDED);
        }
        Some(ok)
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    const HOLD_DOWN: Duration = Duration::from_secs(60);

    #[test]
    fn health_needs_rounds_in_a_row() {
        let now = Instant::now();
        let mut health = Health::new(true, 2, 3, HOLD_DOWN);
        assert!(!health.hurried());
        assert_eq!(health.observe(false, now), None);
        assert!(health.hurried());
        // One good round in between starts the count again.
        assert_eq!(health.observe(true, now), None);
        assert!(!health.hurried());
        assert_eq!(health.observe(false, now), None);
        assert_eq!(health.observe(false, now), Some(false));
        assert!(health.hurried());
        assert_eq!(health.observe(false, now), None);
        assert_eq!(health.observe(true, now), None);
        assert_eq!(health.observe(true, now), None);
        assert_eq!(health.observe(true, now), Some(true));
        assert!(!health.hurried());
    }

    #[test]
    fn a_flapping_uplink_is_held_back_longer() {
        let mut now = Instant::now();
        let mut health = Health::new(true, 1, 1, HOLD_DOWN);
        let mut tick = |health: &mut Health, ok| {
            now += Duration::from_secs(1);
            health.observe(ok, now)
        };
        // An outage: back after one good round.
        assert_eq!(tick(&mut health, false), Some(false));
        assert_eq!(tick(&mut health, true), Some(true));
        // Down again soon after: two good rounds, then four.
        for needed in [2, 4] {
            assert_eq!(tick(&mut health, false), Some(false));
            for _ in 1..needed {
                assert_eq!(tick(&mut health, true), None);
            }
            assert_eq!(tick(&mut health, true), Some(true));
        }
        // Up for longer than the hold-down: one good round is enough again.
        for _ in 0..61 {
            assert_eq!(tick(&mut health, true), None);
        }
        assert_eq!(tick(&mut health, false), Some(false));
        assert_eq!(tick(&mut health, true), Some(true));
    }

    #[tokio::test]
    async fn one_answer_is_enough() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        // A port that was just free and is closed now: refused at once.
        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let wait = Duration::from_secs(1);
        assert!(reachable(&[closed, open], wait).await);
        assert!(!reachable(&[closed], wait).await);
        assert!(reachable(&[], wait).await);
    }
}
