use pq_prover::{Error, ProverBackend, Statement};
use prometheus_metrics::{
    METRICS, is_building_pq_base_proof, start_timer_vec, stop_and_discard, stop_and_record,
};
use xmss::XmssSignature;

#[derive(Clone, Copy)]
pub enum Role {
    Aggregate,
    Block,
}

/// Records leanMetrics aggregation metrics around `inner`.
pub struct MeteredBackend<B> {
    pub inner: B,
    pub role: Role,
}

impl<B: ProverBackend> ProverBackend for MeteredBackend<B> {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    fn prove(
        &self,
        statements: &[Statement],
        signatures: &[Vec<XmssSignature>],
    ) -> Result<Vec<u8>, Error> {
        observe_building("prove", &[statements], || {
            self.inner.prove(statements, signatures)
        })
    }

    fn extend(
        &self,
        child: (&[Statement], &[u8]),
        statements: &[Statement],
        signatures: &[Vec<XmssSignature>],
    ) -> Result<Vec<u8>, Error> {
        observe_building("extend", &[child.0, statements], || {
            self.inner.extend(child, statements, signatures)
        })
    }

    fn ignores_statement_order(&self) -> bool {
        self.inner.ignores_statement_order()
    }

    fn merge(&self, children: &[(&[Statement], &[u8])]) -> Result<Vec<u8>, Error> {
        let _timer = METRICS.get().map(|metrics| {
            metrics
                .pq_block_building_payload_aggregation_time
                .start_timer()
        });

        self.inner.merge(children)
    }

    fn verify(&self, statements: &[Statement], proof: &[u8]) -> Result<bool, Error> {
        let (Role::Aggregate, Some(metrics)) = (self.role, METRICS.get()) else {
            return self.inner.verify(statements, proof);
        };

        let result = metrics
            .pq_aggregated_signatures_verification_time
            .observe_closure_duration(|| self.inner.verify(statements, proof));

        match result {
            Ok(true) => metrics.pq_aggregated_signatures_valid.inc(),
            Ok(false) => metrics.pq_aggregated_signatures_invalid.inc(),
            Err(_) => {}
        }

        result
    }
}

// Records building an aggregated signature of `statements` if `build` succeeds.
fn observe_building(
    kind: &str,
    statements: &[&[Statement]],
    build: impl FnOnce() -> Result<Vec<u8>, Error>,
) -> Result<Vec<u8>, Error> {
    let Some(metrics) = METRICS.get() else {
        return build();
    };

    let kind = if is_building_pq_base_proof() {
        "base"
    } else {
        kind
    };

    let timer = start_timer_vec(&metrics.pq_aggregated_signatures_building_time, kind);
    let result = build();

    if result.is_ok() {
        stop_and_record(timer);

        let attestations = statements
            .iter()
            .copied()
            .flatten()
            .map(|statement| statement.pubkeys.len() as u64)
            .sum();

        metrics.pq_aggregated_signatures.inc();
        metrics
            .pq_attestations_in_aggregated_signatures
            .inc_by(attestations);
    } else {
        stop_and_discard(timer);
    }

    result
}
