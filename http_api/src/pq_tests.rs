use anyhow::{Result, bail};
use hex_literal::hex;
use http_api_utils::{ETH_CONSENSUS_VERSION, ETH_EXECUTION_PAYLOAD_INCLUDED};
use mime::{APPLICATION_JSON, APPLICATION_OCTET_STREAM};
use reqwest::{Client, Response, header::ACCEPT};
use serde_json::{Value, json};
use signer::{PqKey, PqKeyRanges};
use ssz::{ContiguousList, Ssz, SszHash as _, SszReadDefault as _, SszWrite as _};
use types::{
    deneb::primitives::{Blob, KzgProof},
    gloas::consts::BUILDER_INDEX_SELF_BUILD,
    nonstandard::Phase,
    pq::containers::{BeaconBlock, ExecutionPayloadEnvelope},
    preset::{Minimal, Preset},
};
use xmss::{XmssPublicKey, XmssSignature};

use crate::context::Context;

#[derive(Ssz)]
#[ssz(derive_hash = false, derive_write = false)]
struct BlockContents<P: Preset> {
    block: BeaconBlock<P>,
    execution_payload_envelope: ExecutionPayloadEnvelope<P>,
    kzg_proofs: ContiguousList<KzgProof, P::MaxCellProofsPerBlock>,
    blobs: ContiguousList<Blob<P>, P::MaxBlobCommitmentsPerBlock>,
}

#[test]
fn produce_block_v4_returns_self_built_blocks() -> Result<()> {
    let key = PqKey::load(
        &hex!("78897286a417216b2c8fed7023496767bff03e25ce194c3c8123ab1a93feaed1"),
        XmssPublicKey::from_array(hex!(
            "a7bf79c61f70c4fa58f1ada34499a949a72a7b582800e8e0ff40c6fe75454b44d343a50f126e1d06"
        )),
        &PqKeyRanges {
            xmss_leaves: 0..=15,
            vrf_slots: 0..=255,
        },
        None,
    )?;

    let randao_reveal = key.vrf_proof(1).expect("the VRF key covers slot 1");
    let randao_reveal_bytes = randao_reveal.to_ssz()?;

    Context::minimal_pq(key.vrf_root()).run_requests(|address| async move {
        let client = Client::new();
        let randao_reveal_hex = hex::encode(&randao_reveal_bytes);

        let produce = async |include_payload, accept| -> Result<Response> {
            let response = client
                .post(format!(
                    "http://{address}/eth/v4/validator/blocks/1\
                     ?randao_reveal=0x{randao_reveal_hex}&include_payload={include_payload}",
                ))
                .header(ACCEPT, accept)
                .header(ETH_CONSENSUS_VERSION, Phase::Pq.as_ref())
                .json(&json!({
                    "min_bid": "0",
                    "builder_boost_factor": "100",
                    "builders": [],
                }))
                .send()
                .await?;

            check(response, include_payload).await
        };

        let json = APPLICATION_JSON.as_ref();
        let ssz = APPLICATION_OCTET_STREAM.as_ref();

        let response = produce(false, json).await?.json::<Value>().await?;

        assert_eq!(response["version"], "pq");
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
        let response = client
            .get(format!(
                "http://{address}/eth/v1/validator/execution_payload_envelopes/1/{block_root:?}",
            ))
            .send()
            .await?
            .error_for_status()?
            .json::<Value>()
            .await?;

        assert_eq!(response["version"], "pq");

        let envelope =
            serde_json::from_value::<ExecutionPayloadEnvelope<Minimal>>(response["data"].clone())?;

        assert_eq!(envelope.beacon_block_root, block_root);
        assert_eq!(envelope.parent_beacon_block_root, block.parent_root);
        assert_eq!(envelope.payload.block_hash, signed_bid.message.block_hash);
        assert_eq!(
            envelope.execution_requests.hash_tree_root(),
            signed_bid.message.execution_requests_root,
        );

        let response = produce(true, json).await?.json::<Value>().await?;

        assert_eq!(response["version"], "pq");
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
    });

    Ok(())
}

async fn check(response: Response, payload_included: bool) -> Result<Response> {
    if !response.status().is_success() {
        bail!("{}: {}", response.status(), response.text().await?);
    }

    assert_eq!(
        response.headers()[ETH_EXECUTION_PAYLOAD_INCLUDED],
        payload_included.to_string(),
    );

    Ok(response)
}
