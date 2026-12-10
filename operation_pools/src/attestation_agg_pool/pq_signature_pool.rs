//! The signatures of PQ single attestations, proven one aggregate per committee and attestation
//! data: all of a slot at the aggregation cutoff of its first aggregators, and a committee again at
//! the later cutoff of each own aggregator after the first.
//!
//! The largest proof of a committee's signatures, proven here or received through gossip, is kept
//! as its base, so that the next proof only proves the signatures the base lacks and extends it.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use helper_functions::{accessors, pq};
use pq_prover::ProverBackend;
use ssz::{BitList, BitVector, SszHash as _};
use typenum::Unsigned as _;
use types::{
    config::Config,
    phase0::{
        containers::{AttestationData, Checkpoint},
        primitives::{CommitteeIndex, H256, Slot, ValidatorIndex},
    },
    pq::{
        containers::{Attestation as PqAttestation, SingleAttestation as PqSingleAttestation},
        primitives::AttestationProof,
    },
    preset::Preset,
    traits::BeaconState,
};
use xmss::XmssSignature;

use crate::attestation_agg_pool::types::PqPoolAttestation;

// Signatures of older slots can no longer make it into an aggregate.
const RETAIN_SLOTS: u64 = 3;

// Bounds the attestation data per committee and slot that the pool keeps signatures for.
const MAX_DATA_PER_COMMITTEE: u64 = 4;

type Key = (Slot, H256, CommitteeIndex);

#[derive(Clone)]
pub struct CommitteeSignatures {
    data: AttestationData,
    committee_index: CommitteeIndex,
    committee_length: usize,
    // Keyed by position in the committee, so that signatures come out in committee order.
    signatures: BTreeMap<usize, (ValidatorIndex, XmssSignature)>,
    base: Option<BaseProof>,
}

// A proof of the signatures at `positions` in the committee.
#[derive(Clone)]
struct BaseProof {
    positions: BTreeSet<usize>,
    proof: Vec<u8>,
}

#[derive(Default)]
pub struct PqSignaturePool {
    signatures: BTreeMap<Key, CommitteeSignatures>,
    // Signatures of this slot and earlier ones have been handed over to the first aggregators.
    sealed_slot: Option<Slot>,
}

impl PqSignaturePool {
    pub fn insert<P: Preset>(
        &mut self,
        current_slot: Slot,
        attestation: &PqSingleAttestation,
        position: usize,
        committee_length: usize,
    ) {
        self.prune(current_slot);

        let PqSingleAttestation {
            committee_index,
            attester_index,
            data,
            ref signature,
        } = *attestation;

        let slot = data.slot;

        if slot < current_slot {
            return;
        }

        let key = key(data, committee_index);

        if !self.signatures.contains_key(&key) {
            let data_in_slot = self
                .signatures
                .range((slot, H256::zero(), 0)..)
                .take_while(|((entry_slot, _, _), _)| *entry_slot == slot)
                .count();

            let maximum = P::MaxCommitteesPerSlotPq::U64.saturating_mul(MAX_DATA_PER_COMMITTEE);

            if u64::try_from(data_in_slot).unwrap_or(u64::MAX) >= maximum {
                return;
            }
        }

        let committee_signatures =
            self.signatures
                .entry(key)
                .or_insert_with(|| CommitteeSignatures {
                    data,
                    committee_index,
                    committee_length,
                    signatures: BTreeMap::new(),
                    base: None,
                });

        if committee_signatures.committee_length == committee_length {
            committee_signatures
                .signatures
                .entry(position)
                .or_insert_with(|| (attester_index, signature.clone()));
        }
    }

    /// The signatures of `slot` collected so far, once per slot. Signatures for it that arrive
    /// later are still collected, for [`Self::committee_signatures`].
    pub fn seal(&mut self, slot: Slot) -> Vec<CommitteeSignatures> {
        self.prune(slot);

        if self.sealed_slot.is_some_and(|sealed| slot <= sealed) {
            return vec![];
        }

        self.sealed_slot = Some(slot);

        self.of_slot(slot).cloned().collect()
    }

    /// The signatures of `slot` collected so far in the committee whose base proof lacks the most of
    /// them, if its base lacks any and it has a base or `min_without_base` signatures. Does not seal
    /// the slot.
    pub fn base_candidate(
        &self,
        slot: Slot,
        min_without_base: usize,
    ) -> Option<CommitteeSignatures> {
        self.of_slot(slot)
            .map(|signatures| (signatures.unproven_signature_count(), signatures))
            .filter(|(unproven, signatures)| {
                *unproven > 0 && (signatures.has_base() || *unproven >= min_without_base)
            })
            .max_by_key(|(unproven, _)| *unproven)
            .map(|(_, signatures)| signatures.clone())
    }

    fn of_slot(&self, slot: Slot) -> impl Iterator<Item = &CommitteeSignatures> {
        self.signatures
            .range((slot, H256::zero(), 0)..(slot.saturating_add(1), H256::zero(), 0))
            .map(|(_, committee_signatures)| committee_signatures)
    }

    /// Keeps `aggregate` as the base of its committee's next proof, unless the base has as many
    /// attesters already.
    pub fn set_base<P: Preset>(&mut self, aggregate: &PqPoolAttestation<P>) {
        let Some(committee_signatures) = self
            .signatures
            .get_mut(&key(aggregate.data, aggregate.committee_index))
        else {
            return;
        };

        let positions = aggregate
            .aggregation_bits
            .iter_ones()
            .collect::<BTreeSet<_>>();

        if Some(positions.len()) <= committee_signatures.base_attesters() {
            return;
        }

        committee_signatures.base = Some(BaseProof {
            positions,
            proof: aggregate.proof.as_bytes().to_vec(),
        });
    }

    /// The signatures collected so far for `data` in the committee.
    pub fn committee_signatures(
        &self,
        data: AttestationData,
        committee_index: CommitteeIndex,
    ) -> Option<CommitteeSignatures> {
        self.signatures.get(&key(data, committee_index)).cloned()
    }

    /// The committee positions of the attesters of `data` with a collected signature or in the base.
    pub fn attester_positions(
        &self,
        data: AttestationData,
        committee_index: CommitteeIndex,
    ) -> BTreeSet<usize> {
        self.signatures
            .get(&key(data, committee_index))
            .map(|signatures| {
                signatures
                    .base
                    .iter()
                    .flat_map(|base| base.positions.iter().copied())
                    .chain(signatures.positions())
                    .collect()
            })
            .unwrap_or_default()
    }

    fn prune(&mut self, current_slot: Slot) {
        let earliest_slot = current_slot.saturating_sub(RETAIN_SLOTS - 1);

        self.signatures
            .retain(|(slot, _, _), _| earliest_slot <= *slot);
    }
}

impl CommitteeSignatures {
    #[must_use]
    pub const fn slot(&self) -> Slot {
        self.data.slot
    }

    #[must_use]
    pub const fn committee_index(&self) -> CommitteeIndex {
        self.committee_index
    }

    #[must_use]
    pub const fn committee_length(&self) -> usize {
        self.committee_length
    }

    #[must_use]
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// How many of the collected signatures the base proof lacks.
    #[must_use]
    pub fn unproven_signature_count(&self) -> usize {
        self.signatures
            .keys()
            .filter(|position| lacks(self.base.as_ref(), **position))
            .count()
    }

    /// Drops the signatures the base proof lacks after the first `limit` of them, in committee
    /// order, so that proving them takes less time.
    pub fn keep_unproven(&mut self, limit: usize) {
        let base = self.base.as_ref();
        let mut kept = 0_usize;

        self.signatures.retain(|position, _| {
            if !lacks(base, *position) {
                return true;
            }

            kept = kept.saturating_add(1);
            kept <= limit
        });
    }

    fn base_attesters(&self) -> Option<usize> {
        self.base.as_ref().map(|base| base.positions.len())
    }

    /// Whether there is a base proof to extend.
    #[must_use]
    pub const fn has_base(&self) -> bool {
        self.base.is_some()
    }

    /// The committee positions of the attesters whose signatures were collected.
    pub fn positions(&self) -> impl Iterator<Item = usize> + '_ {
        self.signatures.keys().copied()
    }

    #[must_use]
    pub const fn target(&self) -> Checkpoint {
        self.data.target
    }

    /// Takes the base proof of `latest`, the same committee's signatures collected since, if it
    /// proves more attesters than the base of these.
    pub fn take_newer_base(&mut self, latest: Self) {
        if latest.base_attesters() > self.base_attesters() {
            self.base = latest.base;
        }
    }

    /// [`get_aggregate_stark`] of the attesters whose signatures were collected. A base proof, of
    /// this node or from gossip, is extended with the signatures it lacks instead of proving them
    /// all again, and the aggregate covers its attesters as well.
    ///
    /// [`get_aggregate_stark`]: https://github.com/ethereum/consensus-specs/blob/pq/specs/_features/pq/validator.md#aggregate-stark
    pub fn prove<P: Preset>(
        self,
        config: &Config,
        state: &impl BeaconState<P>,
        backend: &dyn ProverBackend,
    ) -> Result<PqPoolAttestation<P>> {
        let Self {
            data,
            committee_index,
            committee_length,
            signatures,
            base,
        } = self;

        let committee = accessors::beacon_committee(state, data.slot, committee_index)?
            .into_iter()
            .collect::<Vec<_>>();

        ensure!(
            committee.len() == committee_length,
            "committee length changed from {committee_length} to {}",
            committee.len(),
        );

        let members = signatures
            .into_iter()
            .filter(|(position, (attester_index, _))| {
                committee.get(*position) == Some(attester_index)
            })
            .map(|(position, (_, signature))| (position, signature))
            .collect::<BTreeMap<_, _>>();

        ensure!(!members.is_empty(), "no signatures of committee members");

        let statements_of = |positions: &mut dyn Iterator<Item = usize>| {
            let (aggregation_bits, attestation) =
                attestation::<P>(data, committee_index, committee_length, positions)?;
            let statements = pq::get_attestation_statements(config, state, &attestation)?;
            Ok::<_, anyhow::Error>((aggregation_bits, statements))
        };

        let base = base.filter(|base| {
            backend.ignores_statement_order()
                && base
                    .positions
                    .iter()
                    .all(|position| *position < committee_length)
        });

        // The aggregate covers the attesters of the base too, whether or not their signatures
        // were collected here.
        let (aggregation_bits, proof) = if let Some(base) = base {
            let (late_positions, late_signatures): (Vec<_>, Vec<_>) = members
                .into_iter()
                .filter(|(position, _)| !base.positions.contains(position))
                .unzip();

            let (aggregation_bits, _) = attestation::<P>(
                data,
                committee_index,
                committee_length,
                base.positions.iter().chain(&late_positions).copied(),
            )?;

            let proof = if late_positions.is_empty() {
                base.proof
            } else {
                let (_, base_statements) = statements_of(&mut base.positions.iter().copied())?;
                let (_, late_statements) = statements_of(&mut late_positions.into_iter())?;

                pq_telemetry::backend_call(|| {
                    backend.extend(
                        (&base_statements, &base.proof),
                        &late_statements,
                        &[late_signatures],
                    )
                })?
            };

            (aggregation_bits, proof)
        } else {
            let (aggregation_bits, statements) = statements_of(&mut members.keys().copied())?;
            let signatures = members.into_values().collect();
            let proof = pq_telemetry::backend_call(|| backend.prove(&statements, &[signatures]))?;

            (aggregation_bits, proof)
        };

        Ok(PqPoolAttestation {
            aggregation_bits,
            data,
            committee_index,
            proof: AttestationProof::<P>::try_from(proof)?,
        })
    }
}

fn key(data: AttestationData, committee_index: CommitteeIndex) -> Key {
    (data.slot, data.hash_tree_root(), committee_index)
}

// Whether `base` lacks the signature at `position`.
fn lacks(base: Option<&BaseProof>, position: usize) -> bool {
    base.is_none_or(|base| !base.positions.contains(&position))
}

// The aggregate of the attesters at `positions` in the committee, and its aggregation bits.
fn attestation<P: Preset>(
    data: AttestationData,
    committee_index: CommitteeIndex,
    committee_length: usize,
    positions: impl Iterator<Item = usize>,
) -> Result<(BitList<P::MaxValidatorsPerCommittee>, PqAttestation<P>)> {
    let mut aggregation_bits = BitList::with_length(committee_length);

    for position in positions {
        aggregation_bits.set(position, true);
    }

    let mut committee_bits = BitVector::default();
    committee_bits.set(usize::try_from(committee_index)?, true);

    let committee_bits_bytes: Vec<u8> = aggregation_bits.clone().into();

    let attestation = PqAttestation::<P> {
        aggregation_bits: BitList::try_from(committee_bits_bytes)?.into(),
        data,
        committee_bits,
    };

    Ok((aggregation_bits, attestation))
}

#[cfg(test)]
mod tests {
    use types::{phase0::containers::Checkpoint, preset::Minimal};

    use super::*;

    fn attestation(slot: Slot, attester_index: ValidatorIndex, root: H256) -> PqSingleAttestation {
        PqSingleAttestation {
            committee_index: 0,
            attester_index,
            data: AttestationData {
                slot,
                index: 0,
                beacon_block_root: root,
                source: Checkpoint::default(),
                target: Checkpoint::default(),
            },
            signature: XmssSignature::default(),
        }
    }

    #[test]
    fn signatures_are_sealed_once_per_slot() {
        let mut pool = PqSignaturePool::default();
        let single = attestation(3, 123, H256::zero());

        pool.insert::<Minimal>(3, &single, 1, 2);
        pool.insert::<Minimal>(3, &single, 1, 2);

        // A different committee length means the attestation is for another shuffling.
        pool.insert::<Minimal>(3, &attestation(3, 124, H256::zero()), 0, 3);

        let [sealed] = pool
            .seal(3)
            .try_into()
            .ok()
            .expect("one committee was sealed");

        assert_eq!(sealed.signature_count(), 1);
        assert_eq!(
            sealed.signatures.get(&1).map(|(index, _)| *index),
            Some(123)
        );

        // A slot is sealed only once, but its signatures are still collected.
        pool.insert::<Minimal>(3, &attestation(3, 125, H256::zero()), 0, 2);
        assert!(pool.seal(3).is_empty());

        let later = pool
            .committee_signatures(single.data, 0)
            .expect("signatures are still collected");

        assert_eq!(later.positions().collect::<Vec<_>>(), [0, 1]);
    }

    #[test]
    fn a_base_candidate_needs_enough_signatures_and_does_not_seal_the_slot() {
        let mut pool = PqSignaturePool::default();

        pool.insert::<Minimal>(3, &attestation(3, 123, H256::zero()), 0, 2);

        assert!(pool.base_candidate(3, 2).is_none());
        assert!(pool.base_candidate(3, 1).is_some());
        assert_eq!(pool.seal(3).len(), 1);
    }

    #[test]
    fn a_base_proof_is_replaced_only_by_one_with_more_attesters() {
        let mut pool = PqSignaturePool::default();
        let single = attestation(3, 123, H256::zero());

        pool.insert::<Minimal>(3, &single, 0, 4);

        let aggregate = |positions: &[usize], proof: u8| {
            let mut aggregation_bits = BitList::with_length(4);

            for position in positions {
                aggregation_bits.set(*position, true);
            }

            PqPoolAttestation::<Minimal> {
                aggregation_bits,
                data: single.data,
                committee_index: 0,
                proof: AttestationProof::<Minimal>::try_from(vec![proof])
                    .expect("one byte fits in a proof"),
            }
        };

        let base = |pool: &PqSignaturePool| {
            pool.committee_signatures(single.data, 0)
                .and_then(|signatures| signatures.base)
                .map(|base| (base.positions.into_iter().collect::<Vec<_>>(), base.proof))
        };

        let unproven = |pool: &PqSignaturePool| {
            let signatures = pool
                .committee_signatures(single.data, 0)
                .expect("signatures were inserted");
            (signatures.has_base(), signatures.unproven_signature_count())
        };

        assert_eq!(unproven(&pool), (false, 1));

        pool.set_base(&aggregate(&[0, 2], 1));
        assert_eq!(base(&pool), Some((vec![0, 2], vec![1])));

        // The one signature collected is at position 0, which the base proves.
        assert_eq!(unproven(&pool), (true, 0));

        pool.set_base(&aggregate(&[1], 2));
        assert_eq!(base(&pool), Some((vec![0, 2], vec![1])));

        pool.set_base(&aggregate(&[0, 1, 3], 3));
        assert_eq!(base(&pool), Some((vec![0, 1, 3], vec![3])));

        // A base for a committee without signatures is not kept.
        let mut other = aggregate(&[0, 1, 2, 3], 4);
        other.committee_index = 1;
        pool.set_base(&other);
        assert!(pool.committee_signatures(single.data, 1).is_none());
    }

    #[test]
    fn a_waiting_aggregator_takes_only_a_newer_base() {
        let mut pool = PqSignaturePool::default();
        let single = attestation(3, 123, H256::zero());

        pool.insert::<Minimal>(3, &single, 0, 4);

        let aggregate = |positions: &[usize]| {
            let mut aggregation_bits = BitList::with_length(4);

            for position in positions {
                aggregation_bits.set(*position, true);
            }

            PqPoolAttestation::<Minimal> {
                aggregation_bits,
                data: single.data,
                committee_index: 0,
                proof: AttestationProof::<Minimal>::try_from(vec![0])
                    .expect("one byte fits in a proof"),
            }
        };

        let attesters = |signatures: &CommitteeSignatures| {
            signatures.base.as_ref().map(|base| base.positions.len())
        };

        pool.set_base(&aggregate(&[0]));

        let mut snapshot = pool
            .committee_signatures(single.data, 0)
            .expect("signatures were inserted");

        pool.set_base(&aggregate(&[0, 1, 2]));

        let latest = || {
            pool.committee_signatures(single.data, 0)
                .expect("signatures were inserted")
        };

        snapshot.take_newer_base(latest());
        assert_eq!(attesters(&snapshot), Some(3));

        let mut newer = latest();
        let mut older = snapshot.clone();
        older.base = None;
        newer.take_newer_base(older);
        assert_eq!(attesters(&newer), Some(3));
    }

    #[test]
    fn only_the_first_unproven_signatures_are_kept() {
        let mut pool = PqSignaturePool::default();

        for position in 0..6_usize {
            let attester_index = 100 + u64::try_from(position).expect("small position fits");
            let single = attestation(3, attester_index, H256::zero());
            pool.insert::<Minimal>(3, &single, position, 8);
        }

        let data = attestation(3, 100, H256::zero()).data;
        let mut aggregation_bits = BitList::with_length(8);
        aggregation_bits.set(1, true);
        aggregation_bits.set(2, true);

        pool.set_base(&PqPoolAttestation::<Minimal> {
            aggregation_bits,
            data,
            committee_index: 0,
            proof: AttestationProof::<Minimal>::try_from(vec![0])
                .expect("one byte fits in a proof"),
        });

        let mut signatures = pool
            .committee_signatures(data, 0)
            .expect("signatures were inserted");

        signatures.keep_unproven(2);

        // The base proves positions 1 and 2, so their signatures stay.
        assert_eq!(signatures.positions().collect::<Vec<_>>(), [0, 1, 2, 3]);
        assert_eq!(signatures.unproven_signature_count(), 2);

        signatures.keep_unproven(0);

        assert_eq!(signatures.positions().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(signatures.unproven_signature_count(), 0);
    }

    #[test]
    fn signatures_of_past_slots_are_dropped() {
        let mut pool = PqSignaturePool::default();

        pool.insert::<Minimal>(4, &attestation(3, 1, H256::zero()), 0, 1);

        assert!(pool.signatures.is_empty());

        pool.insert::<Minimal>(4, &attestation(4, 1, H256::zero()), 0, 1);
        pool.insert::<Minimal>(
            4 + RETAIN_SLOTS,
            &attestation(5 + RETAIN_SLOTS, 1, H256::zero()),
            0,
            1,
        );

        assert_eq!(pool.signatures.len(), 1);
    }

    #[test]
    fn attestation_data_per_slot_is_bounded() {
        let mut pool = PqSignaturePool::default();
        let maximum = <Minimal as Preset>::MaxCommitteesPerSlotPq::U64 * MAX_DATA_PER_COMMITTEE;

        for root in 0..=maximum {
            let root = H256::from_low_u64_be(root);
            pool.insert::<Minimal>(3, &attestation(3, 1, root), 0, 1);
        }

        assert_eq!(u64::try_from(pool.signatures.len()), Ok(maximum));
    }
}
