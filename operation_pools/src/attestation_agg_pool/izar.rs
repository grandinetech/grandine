use core::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use anyhow::Result;
use bit_field::BitField as _;
use helper_functions::{accessors, izar, misc};
use itertools::Itertools as _;
use ssz::{BitList, BitVector, ProgressiveList, SszList as _};
use try_from_iterator::TryFromIterator as _;
use typenum::Unsigned as _;
use types::{
    altair::{consts::TIMELY_SOURCE_FLAG_INDEX, primitives::ParticipationFlags},
    izar::{
        beacon_state::BeaconState,
        containers::{Attestation, SingleAttestation},
    },
    nonstandard::AttestationEpoch,
    phase0::{
        containers::AttestationData,
        primitives::{Epoch, ValidatorIndex},
    },
    preset::Preset,
};
use xmss::XmssSignature;

/// Signatures of verified PQ attestations by data and attester.
///
/// XMSS signatures cannot be aggregated. A block carries one for every attester it includes.
#[derive(Default)]
pub struct IzarAttestations {
    signatures: BTreeMap<AttestationData, HashMap<ValidatorIndex, XmssSignature>>,
}

impl IzarAttestations {
    pub fn insert(&mut self, attestation: &SingleAttestation) {
        let SingleAttestation {
            attester_index,
            data,
            ref signature,
            ..
        } = *attestation;

        self.signatures
            .entry(data)
            .or_default()
            .entry(attester_index)
            .or_insert_with(|| signature.clone());
    }

    pub fn prune_before(&mut self, epoch: Epoch) {
        self.signatures.retain(|data, _| data.target.epoch >= epoch);
    }

    #[cfg(test)]
    pub fn pack<P: Preset>(
        &self,
        state: &BeaconState<P>,
        reserved_signatures: u64,
    ) -> Result<Vec<Attestation<P>>> {
        self.pack_with_counts(state, reserved_signatures)
            .map(|(attestations, _)| attestations)
    }

    /// The attestations for a block on `state`, which must reflect the parent payload.
    ///
    /// Only attesters that would set a new participation flag are included. Attestations from the
    /// previous slot go first, as they are the only ones that can have a timely head vote, then
    /// those with a timely source vote.
    ///
    /// `reserved_signatures` is the number of signatures in the attester slashings of the block.
    ///
    /// Also returns the counts reported by `orbit` telemetry.
    pub fn pack_with_counts<P: Preset>(
        &self,
        state: &BeaconState<P>,
        reserved_signatures: u64,
    ) -> Result<(Vec<Attestation<P>>, pq_telemetry::PackingCounts)> {
        let mut counts = pq_telemetry::PackingCounts {
            eligible_complete: true,
            ..pq_telemetry::PackingCounts::default()
        };

        let candidates = self
            .signatures
            .iter()
            .filter_map(|(data, signatures)| {
                let flags = participation_flags(state, *data)?;
                Some((data, flags, signatures))
            })
            .sorted_by_key(|(data, flags, signatures)| {
                let priority = if misc::previous_slot(state.slot) == data.slot {
                    0
                } else if flags.get_bit(TIMELY_SOURCE_FLAG_INDEX) {
                    1
                } else {
                    2
                };

                (priority, data.slot, Reverse(signatures.len()))
            })
            .collect_vec();

        let mut signatures_left =
            P::MAX_ATTESTATION_SIGNATURES_PER_BLOCK.saturating_sub(reserved_signatures);
        let mut orbit_signatures_left = P::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK;
        let mut packed_flags = HashMap::<(Epoch, ValidatorIndex), ParticipationFlags>::new();
        let mut attestations = vec![];

        for (data, flags, signatures) in candidates {
            if signatures_left == 0 || attestations.len() == P::MaxAttestationsIzar::USIZE {
                counts.eligible_complete = false;
                break;
            }

            let epoch = data.target.epoch;
            let orbit = &izar::get_attesting_set(state, epoch)?.orbit;

            let participation = match accessors::attestation_epoch(state, epoch)? {
                AttestationEpoch::Previous => &state.previous_epoch_participation,
                AttestationEpoch::Current => &state.current_epoch_participation,
            };

            let mut committee_bits = BitVector::default();
            let mut aggregation_bits = vec![];
            let mut included = BTreeMap::new();

            for (committee_index, committee) in
                accessors::beacon_committees(state, data.slot)?.enumerate()
            {
                let mut attester_bits = BitList::with_length(committee.len());

                for (position, validator_index) in committee.into_iter().enumerate() {
                    let Some(signature) = signatures.get(&validator_index) else {
                        continue;
                    };

                    let in_orbit = orbit.binary_search(&validator_index).is_ok();
                    let packed = packed_flags.entry((epoch, validator_index)).or_default();
                    let known_flags = participation.get(validator_index)? | *packed;

                    if flags & !known_flags == 0 {
                        continue;
                    }

                    let (eligible, selected) = if in_orbit {
                        (&mut counts.eligible_orbit, &mut counts.selected_orbit)
                    } else {
                        (&mut counts.eligible_core, &mut counts.selected_core)
                    };

                    *eligible = eligible.saturating_add(1);

                    if signatures_left == 0 || (in_orbit && orbit_signatures_left == 0) {
                        continue;
                    }

                    *selected = selected.saturating_add(1);
                    *packed |= flags;
                    signatures_left = signatures_left.saturating_sub(1);

                    if in_orbit {
                        orbit_signatures_left = orbit_signatures_left.saturating_sub(1);
                    }

                    attester_bits.set(position, true);
                    included.insert(validator_index, signature);
                }

                // > `assert len(committee_attesters) > 0`
                if attester_bits.any() {
                    committee_bits.set(committee_index, true);
                    aggregation_bits.push(attester_bits);
                }
            }

            if included.is_empty() {
                continue;
            }

            attestations.push(Attestation {
                aggregation_bits: BitList::concatenate(&aggregation_bits)?.into(),
                data: *data,
                // > Signatures are in the order of the attesting indices
                signature: ProgressiveList::try_from_iter(included.into_values().cloned())?,
                committee_bits,
            });
        }

        Ok((attestations, counts))
    }
}

/// The flags `process_attestation` would set, or `None` if a block on `state` cannot or should not
/// include an attestation with `data`.
fn participation_flags<P: Preset>(
    state: &BeaconState<P>,
    data: AttestationData,
) -> Option<ParticipationFlags> {
    // `is_valid_single_attestation_for_block` checks these as `process_attestation` does.
    // The other conditions are checked below or while packing.
    if data.target.epoch != misc::compute_epoch_at_slot::<P>(data.slot) || data.index >= 2 {
        return None;
    }

    let inclusion_delay = state
        .slot
        .checked_sub(data.slot)
        .filter(|delay| *delay >= P::MIN_ATTESTATION_INCLUSION_DELAY.get())?;

    accessors::get_attestation_participation_flags(
        state,
        data,
        inclusion_delay,
        Some(state.latest_block_header.slot),
    )
    .ok()
    .filter(|flags| *flags != 0)
}

#[cfg(test)]
mod tests {
    use anyhow::bail;
    use genesis::Incremental;
    use pubkey_cache::PubkeyCache;
    use ssz::SszListMut as _;
    use transition_functions::combined;
    use types::{
        combined::BeaconState as CombinedBeaconState,
        config::Config,
        izar::primitives::VrfRoot,
        nonstandard::Phase,
        phase0::{
            containers::Checkpoint,
            primitives::{ExecutionBlockHash, H256, Slot},
        },
        preset::Minimal,
    };
    use xmss::XmssPublicKey;

    use super::*;

    fn state_at_slot(config: &Config, slot: Slot) -> Result<BeaconState<Minimal>> {
        let pubkey_cache = PubkeyCache::default();
        let mut incremental = Incremental::<Minimal>::new(config);

        for index in 1..=64 {
            incremental.add_pq_validator(
                XmssPublicKey::from_array([index; xmss::PUBLIC_KEY_SIZE]),
                VrfRoot::default(),
                H256::default(),
                Minimal::MIN_ACTIVATION_BALANCE,
            )?;
        }

        let (mut state, _) =
            incremental.finish(&pubkey_cache, ExecutionBlockHash::repeat_byte(1), None)?;

        combined::process_slots(config, &pubkey_cache, &mut state, slot)?;

        let CombinedBeaconState::Izar(state) = state else {
            bail!("state should be a PQ state");
        };

        Ok(state.as_ref().clone())
    }

    fn config_with_core_size(core_size: u64) -> Config {
        Config {
            core_size,
            ..Config::minimal().start_and_stay_in(Phase::Izar)
        }
    }

    fn data_at_slot(state: &BeaconState<Minimal>, slot: Slot) -> Result<AttestationData> {
        let root = accessors::get_block_root_at_slot(state, slot)?;

        Ok(AttestationData {
            slot,
            index: 0,
            beacon_block_root: root,
            source: state.current_justified_checkpoint,
            target: Checkpoint {
                epoch: 0,
                root: accessors::get_block_root_at_slot(state, 0)?,
            },
        })
    }

    fn attesters(state: &BeaconState<Minimal>, slot: Slot) -> Result<Vec<ValidatorIndex>> {
        Ok(accessors::beacon_committees(state, slot)?
            .flatten()
            .collect())
    }

    fn signature(attester_index: ValidatorIndex) -> Result<XmssSignature> {
        let mut bytes = [0; xmss::SIGNATURE_SIZE];
        bytes[0] = attester_index.try_into()?;
        Ok(XmssSignature::from_array(bytes))
    }

    fn insert_all(
        pool: &mut IzarAttestations,
        state: &BeaconState<Minimal>,
        slot: Slot,
    ) -> Result<()> {
        for attester_index in attesters(state, slot)? {
            pool.insert(&SingleAttestation {
                committee_index: 0,
                attester_index,
                data: data_at_slot(state, slot)?,
                signature: signature(attester_index)?,
            });
        }

        Ok(())
    }

    #[test]
    fn packs_signatures_in_the_order_of_attesting_indices() -> Result<()> {
        let state = state_at_slot(&config_with_core_size(64), 3)?;
        let mut pool = IzarAttestations::default();

        insert_all(&mut pool, &state, 1)?;
        insert_all(&mut pool, &state, 2)?;

        let attestations = pool.pack(&state, 0)?;

        assert_eq!(
            attestations
                .iter()
                .map(|attestation| attestation.data.slot)
                .collect_vec(),
            [2, 1],
        );

        for attestation in attestations {
            let indexed = izar::get_indexed_attestation(&state, &attestation)?;

            assert_eq!(
                indexed.attesting_indices.len(),
                attesters(&state, attestation.data.slot)?.len(),
            );

            for (index, packed) in indexed.attesting_indices.iter().zip(&indexed.signature) {
                assert_eq!(*packed, signature(*index)?);
            }
        }

        Ok(())
    }

    #[test]
    fn leaves_out_attesters_that_set_no_new_flag() -> Result<()> {
        let mut state = state_at_slot(&config_with_core_size(64), 3)?;
        let mut pool = IzarAttestations::default();

        insert_all(&mut pool, &state, 2)?;

        let included = attesters(&state, 2)?;
        *state.current_epoch_participation.get_mut(included[0])? = 0b111;

        let [attestation] = pool.pack(&state, 0)?.try_into().expect("one attestation");
        let indices = izar::get_attesting_indices(&state, &attestation)?;

        assert_eq!(indices, included[1..]);

        Ok(())
    }

    #[test]
    fn respects_total_and_orbit_signature_limits() -> Result<()> {
        let config = config_with_core_size(8);
        let state = state_at_slot(&config, 7)?;
        let mut pool = IzarAttestations::default();

        for slot in 0..7 {
            insert_all(&mut pool, &state, slot)?;
        }

        let orbit = &izar::get_attesting_set(&state, 0)?.orbit;

        let count = |attestations: &[Attestation<Minimal>]| -> Result<(u64, u64)> {
            let indices = attestations
                .iter()
                .map(|attestation| izar::get_attesting_indices(&state, attestation))
                .flatten_ok()
                .collect::<Result<Vec<_>>>()?;

            let in_orbit = indices
                .iter()
                .filter(|index| orbit.binary_search(index).is_ok())
                .count();

            Ok((indices.len().try_into()?, in_orbit.try_into()?))
        };

        let (_, in_orbit) = count(&pool.pack(&state, 0)?)?;
        assert_eq!(
            in_orbit,
            Minimal::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK
        );

        let reserved = Minimal::MAX_ATTESTATION_SIGNATURES_PER_BLOCK - 5;
        let (total, _) = count(&pool.pack(&state, reserved)?)?;
        assert_eq!(total, 5);

        Ok(())
    }

    #[test]
    fn skips_attestations_with_a_target_in_another_epoch() -> Result<()> {
        let state = state_at_slot(&config_with_core_size(64), 9)?;
        let mut pool = IzarAttestations::default();
        let mut data = data_at_slot(&state, 7)?;
        let attester_index = attesters(&state, 7)?[0];

        // The current epoch, but not the epoch of slot 7.
        data.target.epoch = 1;

        pool.insert(&SingleAttestation {
            committee_index: 0,
            attester_index,
            data,
            signature: signature(attester_index)?,
        });

        assert!(pool.pack(&state, 0)?.is_empty());

        Ok(())
    }

    #[test]
    fn skips_attestations_with_an_invalid_payload_status() -> Result<()> {
        let state = state_at_slot(&config_with_core_size(64), 3)?;
        let mut pool = IzarAttestations::default();
        let mut data = data_at_slot(&state, 2)?;
        let attester_index = attesters(&state, 2)?[0];

        data.index = 2;

        pool.insert(&SingleAttestation {
            committee_index: 0,
            attester_index,
            data,
            signature: signature(attester_index)?,
        });

        assert!(pool.pack(&state, 0)?.is_empty());

        Ok(())
    }

    #[test]
    fn skips_attestations_with_another_source() -> Result<()> {
        let state = state_at_slot(&config_with_core_size(64), 3)?;
        let mut pool = IzarAttestations::default();
        let mut data = data_at_slot(&state, 2)?;
        let attester_index = attesters(&state, 2)?[0];

        data.source.root = H256::repeat_byte(0xff);

        pool.insert(&SingleAttestation {
            committee_index: 0,
            attester_index,
            data,
            signature: signature(attester_index)?,
        });

        assert!(pool.pack(&state, 0)?.is_empty());

        Ok(())
    }
}
