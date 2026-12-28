use std::collections::HashMap;

use eth2_libp2p::{GossipId, MessageId, PeerId};
use strum::IntoStaticStr;
use types::phase0::primitives::Slot;

/// Gossip blocks allowed to wait for a validation result at once.
///
/// Honest traffic is about one block per slot.
/// Blocks over the limit are ignored. They can still arrive by root or by range.
const MAX_PENDING_BLOCKS: usize = 16;

/// Gossip blocks allowed to wait for a validation result from one peer.
///
/// Keeps a single peer from taking every slot of `MAX_PENDING_BLOCKS`.
const MAX_PENDING_BLOCKS_PER_PEER: usize = 2;

/// Slots after which a pending block stops counting against the limits.
///
/// Blocks parked until their parent or payload are released when parked.
/// This catches the rest: blocks delayed until their slot, and ones dropped without a result.
const PENDING_BLOCK_SLOTS: Slot = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum LimitReached {
    Total,
    Peer,
}

/// Gossip blocks sent on for validation whose result is not reported yet.
#[derive(Default)]
pub struct GossipBlockLimit {
    pending: HashMap<MessageId, (PeerId, Slot)>,
}

impl GossipBlockLimit {
    /// Starts tracking a block if both limits allow it.
    ///
    /// `slot` is the current slot, not the block's.
    pub fn try_insert(&mut self, gossip_id: &GossipId, slot: Slot) -> Result<(), LimitReached> {
        if self.pending.len() >= MAX_PENDING_BLOCKS {
            return Err(LimitReached::Total);
        }

        let from_peer = self
            .pending
            .values()
            .filter(|(source, _)| *source == gossip_id.source)
            .count();

        if from_peer >= MAX_PENDING_BLOCKS_PER_PEER {
            return Err(LimitReached::Peer);
        }

        self.pending
            .insert(gossip_id.message_id.clone(), (gossip_id.source, slot));

        Ok(())
    }

    /// Stops tracking a message once its result is reported or it is parked.
    ///
    /// Messages that are not tracked blocks are ignored.
    pub fn remove(&mut self, message_id: &MessageId) {
        self.pending.remove(message_id);
    }

    /// Forgets blocks that have waited `PENDING_BLOCK_SLOTS` or longer.
    pub fn prune(&mut self, current_slot: Slot) {
        self.pending
            .retain(|_, (_, slot)| slot.saturating_add(PENDING_BLOCK_SLOTS) > current_slot);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gossip_id(source: PeerId, message: u8) -> GossipId {
        GossipId {
            source,
            message_id: MessageId::new(&[message]),
        }
    }

    #[test]
    fn one_peer_cannot_take_every_slot() {
        let mut limit = GossipBlockLimit::default();
        let attacker = PeerId::random();

        assert_eq!(limit.try_insert(&gossip_id(attacker, 0), 0), Ok(()));
        assert_eq!(limit.try_insert(&gossip_id(attacker, 1), 0), Ok(()));
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 2), 0),
            Err(LimitReached::Peer),
        );

        // Another peer still gets through.
        assert_eq!(limit.try_insert(&gossip_id(PeerId::random(), 3), 0), Ok(()));
    }

    #[test]
    fn total_limit_applies_across_peers() {
        let mut limit = GossipBlockLimit::default();

        for message in 0..MAX_PENDING_BLOCKS {
            let message = u8::try_from(message).expect("limit fits in u8");
            assert_eq!(
                limit.try_insert(&gossip_id(PeerId::random(), message), 0),
                Ok(())
            );
        }

        assert_eq!(
            limit.try_insert(&gossip_id(PeerId::random(), u8::MAX), 0),
            Err(LimitReached::Total),
        );
    }

    #[test]
    fn reported_result_frees_a_slot() {
        let mut limit = GossipBlockLimit::default();
        let peer = PeerId::random();

        limit
            .try_insert(&gossip_id(peer, 0), 0)
            .expect("under limit");
        limit
            .try_insert(&gossip_id(peer, 1), 0)
            .expect("under limit");
        limit.remove(&gossip_id(peer, 0).message_id);

        assert_eq!(limit.try_insert(&gossip_id(peer, 2), 0), Ok(()));
    }

    #[test]
    fn blocks_without_a_result_expire() {
        let mut limit = GossipBlockLimit::default();
        let peer = PeerId::random();

        limit
            .try_insert(&gossip_id(peer, 0), 5)
            .expect("under limit");
        limit
            .try_insert(&gossip_id(peer, 1), 6)
            .expect("under limit");

        // Slot 6 is still within `PENDING_BLOCK_SLOTS` of both.
        limit.prune(6);
        assert_eq!(
            limit.try_insert(&gossip_id(peer, 2), 6),
            Err(LimitReached::Peer),
        );

        // Slot 7 expires the block from slot 5 only.
        limit.prune(7);
        assert_eq!(limit.try_insert(&gossip_id(peer, 2), 7), Ok(()));
        assert_eq!(
            limit.try_insert(&gossip_id(peer, 3), 7),
            Err(LimitReached::Peer),
        );
    }
}
