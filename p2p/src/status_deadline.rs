use core::time::Duration;
use std::{collections::HashMap, time::Instant};

use eth2_libp2p::PeerId;

/// Time a connected peer has to complete the `Status` handshake.
///
/// The dialer must send `Status` on connection, and the listener answers at once.
/// A peer without a handled `Status` cannot be used for sync but holds a connection slot.
/// Enough of them fill the inbound connection limit and keep honest peers out.
pub const STATUS_DEADLINE: Duration = Duration::from_secs(30);

/// When each connected peer connected, until it is known to have completed `Status`.
#[derive(Default)]
pub struct StatusDeadline {
    connected_at: HashMap<PeerId, Instant>,
}

impl StatusDeadline {
    pub fn on_connected(&mut self, peer_id: PeerId, now: Instant) {
        self.connected_at.entry(peer_id).or_insert(now);
    }

    pub fn on_disconnected(&mut self, peer_id: &PeerId) {
        self.connected_at.remove(peer_id);
    }

    /// Peers that passed `STATUS_DEADLINE` without a `Status`. They are no longer tracked.
    /// Peers that completed `Status` are no longer tracked either.
    pub fn take_expired(
        &mut self,
        now: Instant,
        has_status: impl Fn(&PeerId) -> bool,
    ) -> Vec<PeerId> {
        let mut expired = vec![];

        self.connected_at.retain(|peer_id, connected_at| {
            if has_status(peer_id) {
                return false;
            }

            if now.saturating_duration_since(*connected_at) < STATUS_DEADLINE {
                return true;
            }

            expired.push(*peer_id);

            false
        });

        expired
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_without_status_expires_after_deadline() {
        let mut deadline = StatusDeadline::default();
        let peer_id = PeerId::random();
        let start = Instant::now();

        deadline.on_connected(peer_id, start);

        assert_eq!(deadline.take_expired(start, |_| false), []);
        assert_eq!(
            deadline.take_expired(
                start + STATUS_DEADLINE.saturating_sub(Duration::from_secs(1)),
                |_| false
            ),
            [],
        );
        assert_eq!(
            deadline.take_expired(start + STATUS_DEADLINE, |_| false),
            [peer_id],
        );

        // An expired peer is reported once.
        assert_eq!(
            deadline.take_expired(start + STATUS_DEADLINE * 2, |_| false),
            [],
        );
    }

    #[test]
    fn peer_with_status_never_expires() {
        let mut deadline = StatusDeadline::default();
        let peer_id = PeerId::random();
        let start = Instant::now();

        deadline.on_connected(peer_id, start);

        assert_eq!(deadline.take_expired(start + STATUS_DEADLINE, |_| true), [],);
        assert_eq!(
            deadline.take_expired(start + STATUS_DEADLINE * 2, |_| false),
            [],
        );
    }

    #[test]
    fn disconnected_peer_is_forgotten() {
        let mut deadline = StatusDeadline::default();
        let peer_id = PeerId::random();
        let start = Instant::now();

        deadline.on_connected(peer_id, start);
        deadline.on_disconnected(&peer_id);

        assert_eq!(
            deadline.take_expired(start + STATUS_DEADLINE, |_| false),
            [],
        );
    }

    #[test]
    fn second_connection_keeps_first_connection_time() {
        let mut deadline = StatusDeadline::default();
        let peer_id = PeerId::random();
        let start = Instant::now();

        deadline.on_connected(peer_id, start);
        deadline.on_connected(peer_id, start + Duration::from_secs(20));

        assert_eq!(
            deadline.take_expired(start + STATUS_DEADLINE, |_| false),
            [peer_id],
        );
    }
}
