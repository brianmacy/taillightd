//! How many connections each device has open, so that one can't take all the places of a service.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

/// The connections that each address has open.
#[derive(Default)]
pub struct Peers(Mutex<HashMap<IpAddr, usize>>);

impl Peers {
    /// A place for one more connection from `peer`, if it has fewer than `most`.
    pub fn enter(self: &Arc<Self>, peer: IpAddr, most: usize) -> Option<PeerPlace> {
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
pub struct PeerPlace {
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
