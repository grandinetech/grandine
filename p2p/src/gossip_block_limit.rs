use std::collections::HashMap;

use eth2_libp2p::{GossipId, MessageId, PeerId};
use strum::IntoStaticStr;
use types::phase0::primitives::Slot;

/// Gossip blocks allowed to wait for a validation result at once, in each pool.
///
/// Honest traffic is about one block per slot.
/// Blocks over the limit are ignored. They can still arrive by root or by range.
const MAX_PENDING_BLOCKS: usize = 16;

/// Gossip blocks allowed to wait for a validation result from one peer, in each pool.
///
/// Keeps a single peer from taking every place of `MAX_PENDING_BLOCKS`.
const MAX_PENDING_BLOCKS_PER_PEER: usize = 2;

/// Slots after which a pending block stops counting against the limits.
///
/// Blocks parked until their parent, parent payload or slot are released when parked.
/// This catches blocks dropped without a result.
const PENDING_BLOCK_SLOTS: Slot = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr)]
#[strum(serialize_all = "snake_case")]
pub enum LimitReached {
    Total,
    Peer,
}

/// Which places a block takes.
///
/// Junk blocks can name any proposer, so they could take every place before the real block
/// arrives. The block the head state expects for the current slot gets places of its own.
/// See `gossip_block_pool` in `network.rs`.
///
/// Junk naming that proposer still takes places in that pool until fork choice rejects it.
/// Each such block fails the signature check, which penalizes the peer, unless it copies a block
/// already received. Such a copy is ignored as a duplicate without a penalty.
/// Checking the signature here would need the block root, which is the expensive part.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pool {
    ExpectedProposer,
    Other,
}

/// Gossip blocks sent on for validation whose result is not reported yet.
#[derive(Default)]
pub struct GossipBlockLimit {
    pending: HashMap<MessageId, (PeerId, Slot, Pool)>,
}

impl GossipBlockLimit {
    /// Starts tracking a block if both limits of its pool allow it.
    ///
    /// `slot` is the current slot, not the block's.
    pub fn try_insert(
        &mut self,
        gossip_id: &GossipId,
        slot: Slot,
        pool: Pool,
    ) -> Result<(), LimitReached> {
        let in_pool = || {
            self.pending
                .values()
                .filter(move |(_, _, other_pool)| *other_pool == pool)
        };

        if in_pool().count() >= MAX_PENDING_BLOCKS {
            return Err(LimitReached::Total);
        }

        let from_peer = in_pool()
            .filter(|(source, _, _)| *source == gossip_id.source)
            .count();

        if from_peer >= MAX_PENDING_BLOCKS_PER_PEER {
            return Err(LimitReached::Peer);
        }

        self.pending
            .insert(gossip_id.message_id.clone(), (gossip_id.source, slot, pool));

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
            .retain(|_, (_, slot, _)| slot.saturating_add(PENDING_BLOCK_SLOTS) > current_slot);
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

        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 0), 0, Pool::Other),
            Ok(())
        );
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 1), 0, Pool::Other),
            Ok(())
        );
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 2), 0, Pool::Other),
            Err(LimitReached::Peer),
        );

        // Another peer still gets through.
        assert_eq!(
            limit.try_insert(&gossip_id(PeerId::random(), 3), 0, Pool::Other),
            Ok(())
        );
    }

    #[test]
    fn total_limit_applies_across_peers() {
        let mut limit = GossipBlockLimit::default();

        for message in 0..MAX_PENDING_BLOCKS {
            let message = u8::try_from(message).expect("limit fits in u8");
            assert_eq!(
                limit.try_insert(&gossip_id(PeerId::random(), message), 0, Pool::Other),
                Ok(())
            );
        }

        assert_eq!(
            limit.try_insert(&gossip_id(PeerId::random(), u8::MAX), 0, Pool::Other),
            Err(LimitReached::Total),
        );
    }

    #[test]
    fn reported_result_frees_a_slot() {
        let mut limit = GossipBlockLimit::default();
        let peer = PeerId::random();

        limit
            .try_insert(&gossip_id(peer, 0), 0, Pool::Other)
            .expect("under limit");
        limit
            .try_insert(&gossip_id(peer, 1), 0, Pool::Other)
            .expect("under limit");
        limit.remove(&gossip_id(peer, 0).message_id);

        assert_eq!(
            limit.try_insert(&gossip_id(peer, 2), 0, Pool::Other),
            Ok(())
        );
    }

    #[test]
    fn blocks_without_a_result_expire() {
        let mut limit = GossipBlockLimit::default();
        let peer = PeerId::random();

        limit
            .try_insert(&gossip_id(peer, 0), 5, Pool::Other)
            .expect("under limit");
        limit
            .try_insert(&gossip_id(peer, 1), 6, Pool::Other)
            .expect("under limit");

        // Slot 6 is still within `PENDING_BLOCK_SLOTS` of both.
        limit.prune(6);
        assert_eq!(
            limit.try_insert(&gossip_id(peer, 2), 6, Pool::Other),
            Err(LimitReached::Peer),
        );

        // Slot 7 expires the block from slot 5 only.
        limit.prune(7);
        assert_eq!(
            limit.try_insert(&gossip_id(peer, 2), 7, Pool::Other),
            Ok(())
        );
        assert_eq!(
            limit.try_insert(&gossip_id(peer, 3), 7, Pool::Other),
            Err(LimitReached::Peer),
        );
    }

    #[test]
    fn junk_cannot_take_the_places_of_the_expected_proposer() {
        let mut limit = GossipBlockLimit::default();
        let attacker = PeerId::random();

        // The attacker fills its own places with junk naming other proposers.
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 0), 0, Pool::Other),
            Ok(())
        );
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 1), 0, Pool::Other),
            Ok(())
        );
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 2), 0, Pool::Other),
            Err(LimitReached::Peer),
        );

        // Other peers fill the rest of the pool.
        for message in 3..=u8::try_from(MAX_PENDING_BLOCKS).expect("limit fits in u8") {
            assert_eq!(
                limit.try_insert(&gossip_id(PeerId::random(), message), 0, Pool::Other),
                Ok(()),
            );
        }

        assert_eq!(
            limit.try_insert(&gossip_id(PeerId::random(), 100), 0, Pool::Other),
            Err(LimitReached::Total),
        );

        // The real block relayed by the attacker still gets a place.
        assert_eq!(
            limit.try_insert(&gossip_id(attacker, 101), 0, Pool::ExpectedProposer),
            Ok(()),
        );
    }
}
