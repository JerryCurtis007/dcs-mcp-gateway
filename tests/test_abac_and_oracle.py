from __future__ import annotations

from dcs_gateway.datastore import ManufacturingDataStore
from dcs_gateway.policy_engine import AbacPolicyEngine
from eval.run_authorization_harness import TEST_PERSONAS, evaluate_matrix


def test_full_abac_matrix_matches_independent_policy_oracle_with_zero_leaks() -> None:
    store = ManufacturingDataStore.load_default()
    engine = AbacPolicyEngine(inject_broken_export_bug=False)
    result = evaluate_matrix(engine, store)

    assert result["matrix_size"] == len(TEST_PERSONAS) * len(store.all_records)
    assert result["matrix_size"] >= 4000
    assert result["unauthorized_disclosures"] == 0, f"Leaks detected: {result['sample_leaks']}"
    assert result["false_denials"] == 0


def test_mutation_fault_is_caught_by_independent_policy_oracle() -> None:
    """Deliberately breaks export-control enforcement to prove our test oracle catches leaks."""
    store = ManufacturingDataStore.load_default()
    broken_engine = AbacPolicyEngine(inject_broken_export_bug=True)
    result = evaluate_matrix(broken_engine, store)

    assert result["unauthorized_disclosures"] > 0
