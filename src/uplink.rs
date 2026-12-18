//! Whether this machine can reach the internet: an exit node that cannot should not be offered.

use std::{net::SocketAddr, time::Duration};

use tokio::{net::TcpStream, task::JoinSet, time::timeout};

/// Whether any of `targets` accepts a TCP connection within `wait`. With no targets, the uplink
/// is taken to work.
pub async fn reachable(targets: &[SocketAddr], wait: Duration) -> bool {
    if targets.is_empty() {
        return true;
    }
    let mut attempts = JoinSet::new();
    for &target in targets {
        attempts.spawn(async move {
            match timeout(wait, TcpStream::connect(target)).await {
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

/// Whether the uplink counts as up, with hysteresis: it goes down only after `down_after` failed
/// rounds in a row, and up again after `up_after` good ones, so a lost packet doesn't make
/// clients change exit nodes.
#[derive(Debug)]
pub struct Health {
    up: bool,
    streak: u32,
    down_after: u32,
    up_after: u32,
}

impl Health {
    /// Starts as `up`.
    pub fn new(up: bool, down_after: u32, up_after: u32) -> Self {
        Self {
            up,
            streak: 0,
            down_after,
            up_after,
        }
    }

    /// Counts one round. Returns the new state when it changes.
    pub fn observe(&mut self, ok: bool) -> Option<bool> {
        if ok == self.up {
            self.streak = 0;
            return None;
        }
        self.streak += 1;
        let needed = if self.up {
            self.down_after
        } else {
            self.up_after
        };
        if self.streak < needed {
            return None;
        }
        self.up = ok;
        self.streak = 0;
        Some(ok)
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn health_needs_rounds_in_a_row() {
        let mut health = Health::new(true, 2, 3);
        assert_eq!(health.observe(false), None);
        // One good round in between starts the count again.
        assert_eq!(health.observe(true), None);
        assert_eq!(health.observe(false), None);
        assert_eq!(health.observe(false), Some(false));
        assert_eq!(health.observe(false), None);
        assert_eq!(health.observe(true), None);
        assert_eq!(health.observe(true), None);
        assert_eq!(health.observe(true), Some(true));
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
