use core::cell::Cell;

thread_local! {
    static BUILDING_PQ_BASE_PROOF: Cell<bool> = const { Cell::new(false) };
}

/// Runs `build`, labelling the aggregated signatures it builds on this thread as base proofs.
pub fn building_pq_base_proof<T>(build: impl FnOnce() -> T) -> T {
    // Clears the flag even if `build` panics, as blocking threads are reused.
    struct Clear;

    impl Drop for Clear {
        fn drop(&mut self) {
            BUILDING_PQ_BASE_PROOF.set(false);
        }
    }

    BUILDING_PQ_BASE_PROOF.set(true);
    let _clear = Clear;

    build()
}

/// Whether [`building_pq_base_proof`] is running on this thread.
#[must_use]
pub fn is_building_pq_base_proof() -> bool {
    BUILDING_PQ_BASE_PROOF.get()
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;

    #[test]
    fn the_base_proof_label_is_scoped_to_the_build() {
        assert!(!is_building_pq_base_proof());
        assert!(building_pq_base_proof(is_building_pq_base_proof));
        assert!(!is_building_pq_base_proof());

        let panicked = catch_unwind(AssertUnwindSafe(|| {
            building_pq_base_proof(|| panic!("proving failed"))
        }));

        assert!(panicked.is_err());
        assert!(!is_building_pq_base_proof());
    }
}
