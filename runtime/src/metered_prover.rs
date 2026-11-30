use pq_prover::{Error, ProverBackend, Statement};
use prometheus_metrics::METRICS;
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
        let Some(metrics) = METRICS.get() else {
            return self.inner.prove(statements, signatures);
        };

        let timer = metrics.pq_aggregated_signatures_building_time.start_timer();
        let result = self.inner.prove(statements, signatures);

        if result.is_ok() {
            timer.observe_duration();

            let attestations = statements
                .iter()
                .map(|statement| statement.pubkeys.len() as u64)
                .sum();

            metrics.pq_aggregated_signatures.inc();
            metrics
                .pq_attestations_in_aggregated_signatures
                .inc_by(attestations);
        } else {
            timer.stop_and_discard();
        }

        result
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
