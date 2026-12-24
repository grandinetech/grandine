use core::net::SocketAddr;
use std::collections::{HashMap, HashSet};

use anyhow::{Error as AnyhowError, Result, anyhow, bail};
use bls::{SignatureBytes, traits::SignatureBytes as _};
use helper_functions::{accessors, izar, misc, signing::SignForSingleFork as _};
use hex_literal::hex;
use http_api_utils::{
    ETH_BLOB_DATA_INCLUDED, ETH_CONSENSUS_VERSION, ETH_EXECUTION_PAYLOAD_INCLUDED,
    ValidatorAttesterDutyResponse, ValidatorPTCDutyResponse, ValidatorProposerDutyResponse,
};
use itertools::{Itertools as _, izip};
use mime::{APPLICATION_JSON, APPLICATION_OCTET_STREAM, Mime};
use pubkey_cache::PubkeyCache;
use reqwest::{
    Client, Response, StatusCode,
    header::{ACCEPT, CONTENT_TYPE},
};
use serde::Serialize;
use serde_json::{Value, json};
use signer::{PqKey, PqKeyRanges};
use ssz::{
    ContiguousList, H256, Hc, ProgressiveList, Ssz, SszHash as _, SszList as _,
    SszReadDefault as _, SszWrite as _,
};
use std_ext::ArcExt as _;
use transition_functions::combined;
use try_from_iterator::TryFromIterator as _;
use types::{
    combined::BeaconState,
    deneb::primitives::{Blob, KzgProof},
    gloas::{
        self,
        consts::BUILDER_INDEX_SELF_BUILD,
        containers::{ExecutionPayloadBid, PayloadAttestationData, ProposerPreferences},
    },
    heze::containers::{ExecutionPayloadEnvelope, ValidatorPqRegistration},
    izar::{
        containers::{
            AttesterSlashing, BeaconBlock, IndexedAttestation, PayloadAttestationMessage,
            ProposerSlashing, SignedBeaconBlock, SignedBeaconBlockHeader,
            SignedExecutionPayloadBid, SignedExecutionPayloadEnvelope, SignedProposerPreferences,
            SingleAttestation,
        },
        primitives::VrfProof,
    },
    nonstandard::Phase,
    phase0::{
        consts::GENESIS_EPOCH,
        containers::{AttestationData, BeaconBlockHeader, Checkpoint},
        primitives::{Epoch, ExecutionAddress, ExecutionBlockHash, Slot, ValidatorIndex},
    },
    preset::{Minimal, Preset},
    traits::{self, BeaconState as _},
};
use xmss::{LeafIndex, XmssPublicKey, XmssSecretKey, XmssSignature};

use crate::context::Context;

const VALIDATOR_COUNT: u8 = 64;

#[derive(Ssz)]
#[ssz(derive_hash = false, derive_write = false)]
struct BlockContents<P: Preset> {
    block: BeaconBlock<P>,
    execution_payload_envelope: ExecutionPayloadEnvelope<P>,
    kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[derive(Serialize, Ssz)]
#[serde(bound = "")]
#[ssz(derive_hash = false, derive_read = false)]
struct SignedExecutionPayloadEnvelopeContents<P: Preset> {
    signed_execution_payload_envelope: SignedExecutionPayloadEnvelope<P>,
    kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[test]
fn produce_block_v4_returns_self_built_blocks() -> Result<()> {
    let vrf_key = vrf_key()?;
    let randao_reveal = vrf_key.vrf_proof(1).expect("the VRF key covers slot 1");

    Context::minimal_pq(fake_public_keys(), vrf_key.vrf_root()).run_requests(
        |address| async move {
            let client = Client::new();

            let produce = async |include_payload, accept| {
                produce_block(&client, address, 1, &randao_reveal, include_payload, accept).await
            };

            let json = APPLICATION_JSON.as_ref();
            let ssz = APPLICATION_OCTET_STREAM.as_ref();

            let response = produce(false, json).await?.json::<Value>().await?;

            assert_eq!(response["version"], "izar");
            assert_eq!(response["execution_payload_included"], false);

            let block = serde_json::from_value::<BeaconBlock<Minimal>>(response["data"].clone())?;
            let block_root = block.hash_tree_root();
            let signed_bid = &block.body.signed_execution_payload_bid;

            assert_eq!(block.slot, 1);
            assert_eq!(*block.body.randao_reveal, randao_reveal);
            assert_eq!(signed_bid.message.builder_index, BUILDER_INDEX_SELF_BUILD);
            assert_eq!(signed_bid.signature, XmssSignature::empty());

            let bytes = produce(false, ssz).await?.bytes().await?;

            assert_eq!(BeaconBlock::from_ssz_default(bytes)?, block);

            // The payload of a block returned without it is served separately.
            let envelope = execution_payload_envelope(&client, address, block_root).await?;

            assert_eq!(envelope.beacon_block_root, block_root);
            assert_eq!(envelope.parent_beacon_block_root, block.parent_root);
            assert_eq!(envelope.payload.block_hash, signed_bid.message.block_hash);
            assert_eq!(
                envelope.execution_requests.hash_tree_root(),
                signed_bid.message.execution_requests_root,
            );

            let response = produce(true, json).await?.json::<Value>().await?;

            assert_eq!(response["version"], "izar");
            assert_eq!(response["execution_payload_included"], true);
            assert_eq!(
                response["data"],
                json!({
                    "block": block,
                    "execution_payload_envelope": envelope,
                    "kzg_proofs": [],
                    "blobs": [],
                }),
            );

            let bytes = produce(true, ssz).await?.bytes().await?;
            let contents = BlockContents::<Minimal>::from_ssz_default(bytes)?;

            assert_eq!(contents.block, block);
            assert_eq!(contents.execution_payload_envelope, envelope);
            assert!(contents.kzg_proofs.is_empty());
            assert!(contents.blobs.is_empty());

            Ok(())
        },
    );

    Ok(())
}

#[expect(clippy::too_many_lines)]
#[test]
fn signed_messages_are_published() -> Result<()> {
    let vrf_key = vrf_key()?;

    let keys = secret_keys()?;

    let context = Context::minimal_pq(
        keys.iter().map(XmssSecretKey::public_key),
        vrf_key.vrf_root(),
    );

    let config = Context::minimal_pq_config();
    let state = context.anchor_state();

    context.run_requests(|address| async move {
        // Every message of a validator is signed at a leaf of its own.
        let sign = |validator_index, leaf_index, signing_root| {
            sign(&keys, validator_index, leaf_index, signing_root)
        };

        let client = Client::new();

        let post = async |path, content_type: Mime, body: Vec<u8>, blob_data_included: bool| {
            let response = client
                .post(format!("http://{address}{path}"))
                .header(CONTENT_TYPE, content_type.as_ref())
                .header(ETH_CONSENSUS_VERSION, Phase::Izar.as_ref())
                .header(ETH_BLOB_DATA_INCLUDED, blob_data_included.to_string())
                .body(body)
                .send()
                .await?;

            let status = response.status();

            if !status.is_success() {
                bail!("{path}: {status}: {}", response.text().await?);
            }

            Ok(status)
        };

        let json = APPLICATION_JSON;
        let ssz = APPLICATION_OCTET_STREAM;

        let block = publish_block(&client, address, &keys, &vrf_key, &state, 1, 1).await?;
        let block_root = block.message.hash_tree_root();
        let proposer_index = block.message.proposer_index;
        let envelope = execution_payload_envelope(&client, address, block_root).await?;

        // The block is known by now.
        let path = "/eth/v2/beacon/blocks";
        let status = post(path, ssz.clone(), block.to_ssz()?, false).await?;
        assert_eq!(status, StatusCode::ACCEPTED);

        let message: &dyn traits::ExecutionPayloadEnvelope<Minimal> = &envelope;

        let envelope = SignedExecutionPayloadEnvelope {
            signature: sign(proposer_index, 2, message.signing_root(&config, &state))?,
            message: envelope,
        };

        let path = "/eth/v1/beacon/execution_payload_envelopes";
        let status = post(path, json.clone(), serde_json::to_vec(&envelope)?, false).await?;
        assert_eq!(status, StatusCode::OK);

        let status = post(path, ssz.clone(), envelope.to_ssz()?, false).await?;
        assert_eq!(status, StatusCode::ACCEPTED);

        let contents = SignedExecutionPayloadEnvelopeContents {
            signed_execution_payload_envelope: envelope.clone(),
            kzg_proofs: ContiguousList::default(),
            blobs: ContiguousList::default(),
        };

        let status = post(path, json.clone(), serde_json::to_vec(&contents)?, true).await?;
        assert_eq!(status, StatusCode::ACCEPTED);

        let status = post(path, ssz.clone(), contents.to_ssz()?, true).await?;
        assert_eq!(status, StatusCode::ACCEPTED);

        let attestations = slot_1_attestations(&keys, &state, block_root, 3)?;

        let [first, second, ..] = attestations.as_slice() else {
            bail!("the committee should have at least 2 members");
        };

        let path = "/eth/v2/beacon/pool/attestations";
        post(path, json.clone(), serde_json::to_vec(&[first])?, false).await?;
        post(path, ssz.clone(), second.to_ssz()?, false).await?;

        let data = PayloadAttestationData {
            beacon_block_root: block_root,
            slot: 1,
            payload_present: true,
            blob_data_available: true,
        };

        let payload_attestations = accessors::get_ptc(&config, &state, 1)?
            .iter()
            .copied()
            .unique()
            .take(2)
            .map(|validator_index| {
                Ok(PayloadAttestationMessage {
                    validator_index,
                    data,
                    signature: sign(validator_index, 4, data.signing_root(&config, &state))?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let [first_vote, second_vote] = payload_attestations.as_slice() else {
            bail!("the PTC should have at least 2 members");
        };

        let path = "/eth/v1/beacon/pool/payload_attestations";
        post(
            path,
            json.clone(),
            serde_json::to_vec(&[first_vote])?,
            false,
        )
        .await?;
        post(path, ssz.clone(), second_vote.to_ssz()?, false).await?;

        let proposer_preferences = (2..4)
            .zip(5..)
            .map(|(proposal_slot, leaf_index)| {
                let validator_index =
                    accessors::get_beacon_proposer_index_at_slot(&config, &state, proposal_slot)?;

                let message = ProposerPreferences {
                    dependent_root: block.message.parent_root,
                    proposal_slot,
                    validator_index,
                    fee_recipient: ExecutionAddress::repeat_byte(1),
                    target_gas_limit: 60_000_000,
                };

                Ok(SignedProposerPreferences {
                    message,
                    signature: sign(
                        validator_index,
                        leaf_index,
                        message.signing_root(&config, &state),
                    )?,
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let [first_preferences, second_preferences] = proposer_preferences.as_slice() else {
            bail!("there should be preferences for 2 slots");
        };

        let path = "/eth/v1/validator/proposer_preferences";
        post(
            path,
            json.clone(),
            serde_json::to_vec(&[first_preferences])?,
            false,
        )
        .await?;
        post(path, ssz.clone(), second_preferences.to_ssz()?, false).await?;

        // No builder is active at genesis, so the most a bid can do is to be read and ignored.
        let bid = SignedExecutionPayloadBid {
            message: ExecutionPayloadBid::<Minimal> {
                slot: 1,
                block_hash: ExecutionBlockHash::repeat_byte(1),
                ..ExecutionPayloadBid::default()
            },
            signature: XmssSignature::default(),
        };

        let path = "/eth/v1/beacon/execution_payload_bids";
        post(path, json, serde_json::to_vec(&bid)?, false).await?;
        post(path, ssz, bid.to_ssz()?, false).await?;

        let block_message = json!({ "PublishBeaconBlock": block });
        let envelope_message = json!({ "PublishExecutionPayloadEnvelope": envelope });

        assert_eq!(
            take_api_messages(&client, address).await?,
            json!([
                block_message,
                block_message,
                envelope_message,
                envelope_message,
                envelope_message,
                envelope_message,
                { "PublishSingularAttestation": [first, 0] },
                { "PublishSingularAttestation": [second, 0] },
                { "PublishPayloadAttestation": first_vote },
                { "PublishPayloadAttestation": second_vote },
                { "PublishProposerPreferences": first_preferences },
                { "PublishProposerPreferences": second_preferences },
            ]),
        );

        Ok(())
    });

    Ok(())
}

#[expect(clippy::too_many_lines)]
#[test]
fn slashings_are_pooled_published_and_proposed() -> Result<()> {
    let vrf_key = vrf_key()?;
    let randao_reveal = vrf_key.vrf_proof(1).expect("the VRF key covers slot 1");
    let keys = secret_keys()?;

    let context = Context::minimal_pq(
        keys.iter().map(XmssSecretKey::public_key),
        vrf_key.vrf_root(),
    );

    let config = Context::minimal_pq_config();
    let state = context.anchor_state();

    let attester_slashing = double_vote(&keys, &state, 10)?;

    // The signatures do not match the messages.
    let mut invalid_attester_slashing = double_vote(&keys, &state, 11)?;

    invalid_attester_slashing
        .attestation_2
        .data
        .beacon_block_root = H256::repeat_byte(3);

    let gloas_attester_slashing = {
        let AttesterSlashing {
            attestation_1,
            attestation_2,
        } = attester_slashing.clone();

        let [attestation_1, attestation_2] = [attestation_1, attestation_2].map(|attestation| {
            gloas::containers::IndexedAttestation {
                attesting_indices: ProgressiveList::try_from_iter([13])
                    .expect("one index should fit in the list"),
                data: attestation.data,
                signature: SignatureBytes::empty(),
            }
        });

        gloas::containers::AttesterSlashing::<Minimal> {
            attestation_1,
            attestation_2,
        }
    };

    let signed_header = |leaf_index, body_root| -> Result<_> {
        let message = BeaconBlockHeader {
            proposer_index: 12,
            body_root,
            ..BeaconBlockHeader::default()
        };

        Ok(SignedBeaconBlockHeader {
            message,
            signature: sign(&keys, 12, leaf_index, message.signing_root(&config, &state))?,
        })
    };

    let proposer_slashing = ProposerSlashing {
        signed_header_1: signed_header(1, H256::repeat_byte(1))?,
        signed_header_2: signed_header(2, H256::repeat_byte(2))?,
    };

    context.run_requests(|address| async move {
        let client = Client::new();

        let post = async |path, phase: Phase, slashing: Value| {
            client
                .post(format!("http://{address}/eth/{path}"))
                .header(ETH_CONSENSUS_VERSION, phase.as_ref())
                .json(&slashing)
                .send()
                .await
                .map(|response| response.status())
        };

        let get = async |path| -> Result<Value> {
            client
                .get(format!("http://{address}/eth/{path}"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await
                .map_err(Into::into)
        };

        start_slot(&client, address, 1).await?;

        let attester_path = "v2/beacon/pool/attester_slashings";
        let proposer_path = "v1/beacon/pool/proposer_slashings";

        // Slashings that are already in the pool are not published again.
        for _ in 0..2 {
            assert_eq!(
                post(attester_path, Phase::Izar, json!(attester_slashing)).await?,
                StatusCode::OK,
            );

            assert_eq!(
                post(proposer_path, Phase::Izar, json!(proposer_slashing)).await?,
                StatusCode::OK,
            );
        }

        assert_eq!(
            post(attester_path, Phase::Izar, json!(invalid_attester_slashing)).await?,
            StatusCode::BAD_REQUEST,
        );

        assert_eq!(
            post(attester_path, Phase::Gloas, json!(gloas_attester_slashing)).await?,
            StatusCode::BAD_REQUEST,
        );

        let response = get(attester_path).await?;

        assert_eq!(response["version"], "izar");
        assert_eq!(response["data"], json!([attester_slashing]));
        assert_eq!(
            get(proposer_path).await?["data"],
            json!([proposer_slashing])
        );

        assert_eq!(
            take_api_messages(&client, address).await?,
            json!([
                { "PublishAttesterSlashing": attester_slashing },
                { "PublishProposerSlashing": proposer_slashing },
            ]),
        );

        let block = produce_block(
            &client,
            address,
            1,
            &randao_reveal,
            false,
            APPLICATION_JSON.as_ref(),
        )
        .await?
        .json::<Value>()
        .await?;

        let body = &block["data"]["body"];

        assert_eq!(body["attester_slashings"], json!([attester_slashing]));
        assert_eq!(body["proposer_slashings"], json!([proposer_slashing]));

        Ok(())
    });

    Ok(())
}

#[test]
fn committees_are_drawn_from_attesting_sets() -> Result<()> {
    let context = Context::minimal_pq(fake_public_keys(), vrf_key()?.vrf_root());
    let config = Context::minimal_pq_config();
    let pubkey_cache = PubkeyCache::default();
    let genesis_state = context.anchor_state();

    let state_at_slot = |slot| -> Result<_> {
        let mut state = genesis_state.clone_arc();
        combined::process_slots(&config, &pubkey_cache, state.make_mut(), slot)?;
        Ok(state)
    };

    // No blocks are imported, so the head stays at genesis.
    let epoch_1_state = state_at_slot(8)?;
    let epoch_4_state = state_at_slot(32)?;

    context.run_requests(|address| async move {
        let client = Client::new();

        let get = async |path: String, accept: Mime| {
            client
                .get(format!("http://{address}/eth/v1/beacon/states/{path}"))
                .header(ACCEPT, accept.as_ref())
                .send()
                .await?
                .error_for_status()
                .map_err(AnyhowError::new)
        };

        start_slot(&client, address, 32).await?;

        for (state_id, epoch, state) in [
            ("genesis", 0, &genesis_state),
            ("head", 1, &genesis_state),
            ("0", 1, &genesis_state),
            ("8", 0, &epoch_1_state),
            ("8", 2, &epoch_1_state),
            // The head is too old for the next epoch.
            ("head", 5, &epoch_4_state),
        ] {
            let response = get(
                format!("{state_id}/committees?epoch={epoch}"),
                APPLICATION_JSON,
            )
            .await?
            .json::<Value>()
            .await?;

            assert_eq!(response["data"], committees(state, epoch)?);

            let attesting_set = izar::get_attesting_set(state, epoch)?;
            let attester_count = izar::attesting_set_indices(attesting_set).count();

            assert_eq!(attester_count, 48);

            let duties = client
                .post(format!(
                    "http://{address}/eth/v1/validator/duties/attester/{epoch}",
                ))
                .json(
                    &(0..VALIDATOR_COUNT)
                        .map(|index| index.to_string())
                        .collect_vec(),
                )
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;

            let attesters = serde_json::from_value::<Vec<ValidatorAttesterDutyResponse>>(
                duties["data"].clone(),
            )?
            .into_iter()
            .map(|duty| duty.validator_index)
            .collect::<HashSet<_>>();

            assert_eq!(
                attesters,
                izar::attesting_set_indices(attesting_set).collect::<HashSet<_>>(),
            );
        }

        for (state_id, slot, state) in [
            ("genesis", 0, &genesis_state),
            ("head", 15, &genesis_state),
            ("8", 7, &epoch_1_state),
            ("8", 20, &epoch_1_state),
        ] {
            let path = format!("{state_id}/ptc?slot={slot}");
            let ptc = accessors::get_ptc(&config, &**state, slot)?;

            assert_eq!(ptc.len(), 8);

            let response = get(path.clone(), APPLICATION_JSON)
                .await?
                .json::<Value>()
                .await?;

            assert_eq!(
                response["data"],
                json!({
                    "slot": slot.to_string(),
                    "validators": ptc.iter().map(ToString::to_string).collect_vec(),
                }),
            );

            let bytes = get(path, APPLICATION_OCTET_STREAM).await?.bytes().await?;

            let expected_bytes = core::iter::once(&slot)
                .chain(ptc)
                .flat_map(|value| value.to_le_bytes())
                .collect_vec();

            assert_eq!(bytes, expected_bytes);
        }

        Ok(())
    });

    Ok(())
}

#[expect(clippy::too_many_lines)]
#[test]
fn duties_of_the_fork_epoch_come_from_the_upgraded_state() -> Result<()> {
    let vrf_root = vrf_key()?.vrf_root();

    // The others are exited by the upgrade.
    let registrations = (0..40)
        .zip(fake_public_keys())
        .map(|(validator_index, public_key)| {
            let pq_data = [public_key.as_ref(), vrf_root.as_ref()].concat();

            Ok(ValidatorPqRegistration {
                validator_index,
                pq_data: pq_data.as_slice().try_into()?,
                target_index: validator_index,
                sweep_threshold: 0,
                slot: 0,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let context = Context::minimal_izar_upgrade(registrations);
    let config = Context::minimal_izar_upgrade_config();
    let genesis_state = context.anchor_state();
    let genesis_block_root = accessors::latest_block_root(&*genesis_state);

    let mut fork_state = genesis_state.clone_arc();
    combined::process_slots(&config, &PubkeyCache::default(), fork_state.make_mut(), 8)?;

    let attesting_set = izar::get_attesting_set(&fork_state, 1)?;

    assert_eq!(attesting_set.core.len(), 32);
    assert_eq!(attesting_set.orbit.len(), 8);

    let expected_attesters = izar::attesting_set_indices(attesting_set).collect::<HashSet<_>>();

    let expected_ptc_members = (8..16)
        .map(|slot| {
            Ok(accessors::get_ptc(&config, &*fork_state, slot)?
                .iter()
                .map(move |validator_index| (*validator_index, slot))
                .collect_vec())
        })
        .flatten_ok()
        .collect::<Result<HashSet<_>>>()?;

    let expected_proposers = (8..16)
        .map(|slot| accessors::get_beacon_proposer_index_at_slot(&config, &*fork_state, slot))
        .collect::<Result<Vec<_>>>()?;

    context.run_requests(|address| async move {
        let client = Client::new();
        let indices = (0..VALIDATOR_COUNT)
            .map(|index| index.to_string())
            .collect_vec();

        let post = async |path: &str| -> Result<Value> {
            client
                .post(format!("http://{address}/eth/v1/validator/duties/{path}"))
                .json(&indices)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await
                .map_err(Into::into)
        };

        // The head stays at genesis, before the fork.
        start_slot(&client, address, 7).await?;

        let response = post("attester/1").await?;
        let duties =
            serde_json::from_value::<Vec<ValidatorAttesterDutyResponse>>(response["data"].clone())?;

        assert_eq!(response["dependent_root"], json!(genesis_block_root));

        assert_eq!(
            duties
                .iter()
                .map(|duty| duty.validator_index)
                .collect::<HashSet<_>>(),
            expected_attesters,
        );

        for duty in duties {
            assert_eq!(
                duty.pubkey,
                *accessors::public_key(&*fork_state, duty.validator_index)?,
            );
        }

        let response = post("ptc/1").await?;
        let duties =
            serde_json::from_value::<Vec<ValidatorPTCDutyResponse>>(response["data"].clone())?;

        assert_eq!(response["dependent_root"], json!(genesis_block_root));

        assert_eq!(
            duties
                .iter()
                .map(|duty| (duty.validator_index, duty.slot))
                .collect::<HashSet<_>>(),
            expected_ptc_members,
        );

        for version in ["v1", "v2"] {
            let response = client
                .get(format!(
                    "http://{address}/eth/{version}/validator/duties/proposer/1"
                ))
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;

            let duties = serde_json::from_value::<Vec<ValidatorProposerDutyResponse>>(
                response["data"].clone(),
            )?;

            assert_eq!(response["dependent_root"], json!(genesis_block_root));

            assert_eq!(
                duties.iter().map(|duty| duty.validator_index).collect_vec(),
                expected_proposers,
            );
        }

        Ok(())
    });

    Ok(())
}

#[expect(clippy::too_many_lines)]
#[test]
fn attestation_rewards_match_balance_changes() -> Result<()> {
    let vrf_key = vrf_key()?;
    let keys = secret_keys()?;

    let context = Context::minimal_pq(
        keys.iter().map(XmssSecretKey::public_key),
        vrf_key.vrf_root(),
    );

    let state = context.anchor_state();

    context.run_requests(|address| async move {
        let client = Client::new();

        let balances = async |slot: Slot| -> Result<Vec<i64>> {
            let response = client
                .get(format!(
                    "http://{address}/eth/v1/beacon/states/{slot}/validator_balances",
                ))
                .send()
                .await?
                .error_for_status()?
                .json::<Value>()
                .await?;

            response["data"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|balance| parse_i64(&balance["balance"]))
                .collect()
        };

        let propose = async |slot, leaf_index| {
            publish_block(&client, address, &keys, &vrf_key, &state, slot, leaf_index).await
        };

        let block_root = propose(1, 2).await?.message.hash_tree_root();

        let attestations = slot_1_attestations(&keys, &state, block_root, 1)?;

        let attesters = attestations
            .iter()
            .map(|attestation| attestation.attester_index)
            .collect_vec();

        client
            .post(format!("http://{address}/eth/v2/beacon/pool/attestations"))
            .header(ETH_CONSENSUS_VERSION, Phase::Izar.as_ref())
            .json(&attestations)
            .send()
            .await?
            .error_for_status()?;

        let block = propose(2, 3).await?;

        assert_eq!(block.message.body.attestations.len_usize(), 1);

        // Rewards for epoch 0 are applied at the end of epoch 1.
        propose(16, 4).await?;

        let response = client
            .post(format!(
                "http://{address}/eth/v1/beacon/rewards/attestations/0"
            ))
            .json(&json!([]))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;

        let data = &response["data"];
        let ideal_rewards = data["ideal_rewards"].as_array().into_iter().flatten();

        // All validators have the same effective balance.
        let [ideal_reward] = ideal_rewards.collect_vec()[..] else {
            bail!("there should be 1 ideal reward");
        };

        let total_rewards = data["total_rewards"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|reward| Ok((parse_i64(&reward["validator_index"])?, reward)))
            .collect::<Result<HashMap<_, _>>>()?;

        assert_eq!(total_rewards.len(), 48);

        let attesting_set = izar::get_attesting_set(&*state, GENESIS_EPOCH)?;
        let orbit_size = i64::try_from(attesting_set.orbit.len_u64())?;
        let orbit_candidate_count = i64::try_from(attesting_set.orbit_candidate_count)?;

        assert!(orbit_candidate_count > orbit_size);

        let mut rewarded_in_orbit = HashSet::new();

        for (validator_index, before, after) in
            izip!(0_u64.., balances(15).await?, balances(16).await?)
        {
            let Some(reward) = total_rewards.get(&i64::try_from(validator_index)?) else {
                assert_eq!(after, before);
                continue;
            };

            let in_orbit = (&attesting_set.orbit)
                .into_iter()
                .contains(&validator_index);
            let mut total = parse_i64(&reward["inactivity"])?;

            for component in ["head", "target", "source"] {
                let actual = parse_i64(&reward[component])?;
                let ideal = parse_i64(&ideal_reward[component])?;

                total = total.saturating_add(actual);

                if !attesters.contains(&validator_index) {
                    assert!(actual <= 0);
                } else if in_orbit {
                    assert_eq!(
                        Some(actual),
                        ideal
                            .saturating_mul(orbit_candidate_count)
                            .checked_div(orbit_size),
                    );
                } else {
                    assert_eq!(actual, ideal);
                }
            }

            assert_eq!(
                after.saturating_sub(before),
                total,
                "validator {validator_index}",
            );

            if in_orbit && attesters.contains(&validator_index) {
                assert!(total > 0);
                rewarded_in_orbit.insert(validator_index);
            }
        }

        assert!(!rewarded_in_orbit.is_empty());
        assert!(rewarded_in_orbit.len() < attesters.len());

        Ok(())
    });

    Ok(())
}

#[test]
fn statistics_include_proposals_of_validators_slashed_later() -> Result<()> {
    let vrf_key = vrf_key()?;
    let keys = secret_keys()?;

    let context = Context::minimal_pq(
        keys.iter().map(XmssSecretKey::public_key),
        vrf_key.vrf_root(),
    );

    let state = context.anchor_state();

    context.run_requests(|address| async move {
        let client = Client::new();

        let propose = async |slot, leaf_index| {
            publish_block(&client, address, &keys, &vrf_key, &state, slot, leaf_index).await
        };

        let block = propose(1, 3).await?;
        let proposer_index = block.message.proposer_index;
        let pubkey = accessors::public_key(&*state, proposer_index)?;

        client
            .post(format!(
                "http://{address}/eth/v2/beacon/pool/attester_slashings",
            ))
            .header(ETH_CONSENSUS_VERSION, Phase::Izar.as_ref())
            .json(&double_vote(&keys, &state, proposer_index)?)
            .send()
            .await?
            .error_for_status()?;

        let block_with_slashing = propose(2, 4).await?;

        assert_eq!(
            block_with_slashing
                .message
                .body
                .attester_slashings
                .len_usize(),
            1,
        );

        // Slashed validators cannot propose, but the proposers of epoch 0 were drawn before that.
        propose(16, 5).await?;

        let statistics = client
            .get(format!(
                "http://{address}/validator/statistics?start=1&end=1&pubkeys[]={pubkey:?}",
            ))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;

        let report = &statistics["validator_reports"][format!("{pubkey:?}")]["epoch_reports"]["1"]
            ["PostAltair"];

        assert_eq!(report["summary"]["slashed"], true);
        assert_eq!(
            report["previous_epoch_proposals"],
            json!({ "1": block.message.hash_tree_root() }),
        );

        Ok(())
    });

    Ok(())
}

fn parse_i64(value: &Value) -> Result<i64> {
    value
        .as_str()
        .ok_or_else(|| anyhow!("{value} should be a string"))?
        .parse()
        .map_err(Into::into)
}

fn committees(state: &BeaconState<Minimal>, epoch: Epoch) -> Result<Value> {
    let committees = misc::slots_in_epoch::<Minimal>(epoch)?
        .map(|slot| {
            let committees = accessors::beacon_committees(state, slot)?
                .enumerate()
                .map(|(index, committee)| {
                    json!({
                        "index": index.to_string(),
                        "slot": slot.to_string(),
                        "validators": committee
                            .into_iter()
                            .map(|index| index.to_string())
                            .collect_vec(),
                    })
                })
                .collect_vec();

            Ok(committees)
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(Value::Array(committees.concat()))
}

/// Attestations to `beacon_block_root` by the only committee of slot 1.
fn slot_1_attestations(
    keys: &[XmssSecretKey],
    state: &BeaconState<Minimal>,
    beacon_block_root: H256,
    leaf_index: LeafIndex,
) -> Result<Vec<SingleAttestation>> {
    let data = AttestationData {
        slot: 1,
        index: 0,
        beacon_block_root,
        source: state.current_justified_checkpoint(),
        target: Checkpoint {
            epoch: GENESIS_EPOCH,
            root: accessors::latest_block_root(state),
        },
    };

    let signing_root = data.signing_root(&Context::minimal_pq_config(), state);

    accessors::beacon_committee(state, 1, 0)?
        .into_iter()
        .map(|attester_index| {
            Ok(SingleAttestation {
                committee_index: 0,
                attester_index,
                data,
                signature: sign(keys, attester_index, leaf_index, signing_root)?,
            })
        })
        .collect()
}

/// Votes for different blocks in slot 0, signed at leaves 1 and 2.
fn double_vote(
    keys: &[XmssSecretKey],
    state: &BeaconState<Minimal>,
    validator_index: ValidatorIndex,
) -> Result<AttesterSlashing<Minimal>> {
    let indexed_attestation = |leaf_index, beacon_block_root| -> Result<_> {
        let data = AttestationData {
            beacon_block_root,
            ..AttestationData::default()
        };

        let signing_root = data.signing_root(&Context::minimal_pq_config(), state);
        let signature = sign(keys, validator_index, leaf_index, signing_root)?;

        Ok(IndexedAttestation {
            attesting_indices: ProgressiveList::try_from_iter([validator_index])?,
            data,
            signature: ProgressiveList::try_from_iter([signature])?,
        })
    };

    Ok(AttesterSlashing {
        attestation_1: indexed_attestation(1, H256::repeat_byte(1))?,
        attestation_2: indexed_attestation(2, H256::repeat_byte(2))?,
    })
}

fn secret_keys() -> Result<Vec<XmssSecretKey>> {
    (0..VALIDATOR_COUNT)
        .map(|index| XmssSecretKey::pruned(&[index; xmss::SEED_SIZE], 0..=7).map_err(Into::into))
        .collect()
}

fn sign(
    keys: &[XmssSecretKey],
    validator_index: ValidatorIndex,
    leaf_index: LeafIndex,
    signing_root: H256,
) -> Result<XmssSignature> {
    keys[usize::try_from(validator_index)?]
        .sign(&izar::signing_root_message(signing_root), leaf_index)
        .map_err(Into::into)
}

fn fake_public_keys() -> impl Iterator<Item = XmssPublicKey> {
    (0..VALIDATOR_COUNT).map(|index| XmssPublicKey::from_array([index; xmss::PUBLIC_KEY_SIZE]))
}

async fn start_slot(client: &Client, address: SocketAddr, slot: Slot) -> Result<()> {
    client
        .post(format!("http://{address}/test/tick"))
        .json(&json!({ "slot": slot.to_string(), "kind": "Propose" }))
        .send()
        .await?
        .error_for_status()?;

    Ok(())
}

fn vrf_key() -> Result<PqKey> {
    PqKey::load(
        &hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"),
        XmssPublicKey::from_array(hex!(
            "2800e8e0ff40c6fe75454b44d343a50f126e1d06a7bf79c61f70c4fa58f1ada34499a949a72a7b58"
        )),
        &PqKeyRanges {
            xmss_leaves: 0..=15,
            vrf_slots: 0..=255,
        },
        None,
        None,
    )
}

/// The messages that the API has published since the last call.
async fn take_api_messages(client: &Client, address: SocketAddr) -> Result<Value> {
    let messages = client
        .post(format!("http://{address}/test/take_messages"))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;

    Ok(messages["api_to_p2p"].clone())
}

async fn produce_block(
    client: &Client,
    address: SocketAddr,
    slot: Slot,
    randao_reveal: &VrfProof,
    include_payload: bool,
    accept: &str,
) -> Result<Response> {
    let randao_reveal = hex::encode(randao_reveal.to_ssz()?);

    let response = client
        .post(format!(
            "http://{address}/eth/v4/validator/blocks/{slot}\
             ?randao_reveal=0x{randao_reveal}&include_payload={include_payload}",
        ))
        .header(ACCEPT, accept)
        .header(ETH_CONSENSUS_VERSION, Phase::Izar.as_ref())
        .json(&json!({
            "min_bid": "0",
            "builder_boost_factor": "100",
            "builders": [],
        }))
        .send()
        .await?;

    if !response.status().is_success() {
        bail!("{}: {}", response.status(), response.text().await?);
    }

    assert_eq!(
        response.headers()[ETH_EXECUTION_PAYLOAD_INCLUDED],
        include_payload.to_string(),
    );

    Ok(response)
}

/// Produces a block in `slot`, signs it and publishes it.
async fn publish_block(
    client: &Client,
    address: SocketAddr,
    keys: &[XmssSecretKey],
    vrf_key: &PqKey,
    state: &BeaconState<Minimal>,
    slot: Slot,
    leaf_index: LeafIndex,
) -> Result<SignedBeaconBlock<Minimal>> {
    start_slot(client, address, slot).await?;

    let randao_reveal = vrf_key
        .vrf_proof(slot)
        .expect("the VRF key covers the slot");

    let response = produce_block(
        client,
        address,
        slot,
        &randao_reveal,
        false,
        APPLICATION_JSON.as_ref(),
    )
    .await?
    .json::<Value>()
    .await?;

    let block = serde_json::from_value::<BeaconBlock<Minimal>>(response["data"].clone())?;
    let block = Hc::from(block);
    let message: &dyn traits::BeaconBlock<Minimal> = &block;
    let signing_root = message.signing_root(&Context::minimal_pq_config(), state);

    let block = SignedBeaconBlock {
        signature: sign(keys, block.proposer_index, leaf_index, signing_root)?,
        message: block,
    };

    let status = client
        .post(format!(
            "http://{address}/eth/v2/beacon/blocks?broadcast_validation=consensus",
        ))
        .header(ETH_CONSENSUS_VERSION, Phase::Izar.as_ref())
        .json(&block)
        .send()
        .await?
        .status();

    assert_eq!(status, StatusCode::OK);

    Ok(block)
}

async fn execution_payload_envelope(
    client: &Client,
    address: SocketAddr,
    block_root: H256,
) -> Result<ExecutionPayloadEnvelope<Minimal>> {
    let response = client
        .get(format!(
            "http://{address}/eth/v1/validator/execution_payload_envelopes/1/{block_root:?}",
        ))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?;

    assert_eq!(response["version"], "izar");

    serde_json::from_value(response["data"].clone()).map_err(Into::into)
}
