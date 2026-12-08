"""Synthetic recovery comparison and math checks. Real competitor products are not tested.

The regression checks confirm that the current code blocks the known attacks.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile

from agentrail_four_security_tests import SecurityDenied
from agentrail_integration import AuthorizationService, Navigator
from agentrail_integration_demo import fixture
from agentrail_scenarioproof_audit import cohort, solver_max, brute_max, random_check


def journey(recovery, scenario="cloud"):
    with tempfile.TemporaryDirectory() as tmp:
        _, requests, evidence, ledger, _ = fixture(Path(tmp) / "test.db", scenario)
        authority = AuthorizationService(ledger, evidence)
        met = 0
        for request in requests:
            candidates = ([item.offer.offer_id for item in Navigator(ledger, evidence).proposals(request)[1]]
                          if recovery else [request.offer_id])
            for offer_id in candidates:
                try:
                    authority.authorize(request, offer_id)
                except SecurityDenied:
                    continue
                met += 1
                break
        return {"needs_met": met, "unresolved_needs": len(requests)-met,
                "committed_cents": ledger.totals()["committed_cents"]}


def current_main_security_regressions():
    """Check the current main behavior, rather than reproducing outdated failures."""
    from agentrail_policy import load_scenario
    from agentrail_safedeal import CommitmentLedger, SafeDeal
    from agentrail_bound_gateway import BoundGateway, terms_of
    from agentrail_four_security_tests import OriginalContractRepository, ProtectedSupplier

    with tempfile.TemporaryDirectory() as tmp:
        p, requests, offers = load_scenario(Path(__file__).with_name("safedeal_offers_cparts.json"))
        ledger = CommitmentLedger(str(Path(tmp)/"legacy.db"), p.budget_chf)
        safedeal = SafeDeal(p, ledger, offers)
        first = safedeal.decide(requests[0]).approval
        assert first is not None and first.amount_chf == 1500
        changed = replace(requests[0], offer_id="hygiapro-6m")
        again = safedeal.decide(changed).approval
        assert again == first
        assert ledger.pool_totals() == (6000, 1500)
        repo = OriginalContractRepository()
        for offer in offers.values():
            if offer.source_verified:
                repo.publish(offer.contract_id, offer.contract_version, offer.contract_text())
        gateway = BoundGateway(ProtectedSupplier(), repo, ledger, p, offers)
        small_id = "raw-small-test"
        ledger.reserve(small_id, requests[0].agent_id, 100)
        forged = replace(first, reservation_id=small_id, amount_chf=100)
        denied = False
        try:
            gateway.execute_approved(forged, terms_of(forged), offers[first.offer_id].contract_text())
        except SecurityDenied:
            denied = True
        assert denied, "Gateway must block under-reserved forged approval"
        return {"same_request_new_offer_reserves_nothing": True,
                "under_reserved_gateway_attempt_denied": True}


def main():
    matched = rejected = 0
    for case in cohort():
        try:
            expected, _, _ = brute_max(case)
        except ValueError:
            try:
                solver_max(case)
            except ValueError:
                rejected += 1
                continue
            raise AssertionError("solver accepted reference-invalid case")
        actual, _ = solver_max(case)
        assert actual == expected
        matched += 1
    report = {
        "scope": "synthetic local fixtures; no deployed vendors compared",
        "cloud": {"blocking_only": journey(False), "recovery": journey(True)},
        "cparts": {"blocking_only": journey(False, "cparts"),
                   "recovery": journey(True, "cparts")},
        "mathematical_reference": {
            "supported_cohort_exact_matches": matched,
            "invalid_cohort_both_reject": rejected,
            "seeded_feasible_random_exact_matches": random_check(150, 20261128),
            "advantage_over_equally_capable_reference": False,
        },
        "current_main_regressions": current_main_security_regressions(),
        "strong_OPA_SQL_ERP_gateway_end_to_end": "NOT IMPLEMENTED OR BENCHMARKED",
        "real_vendor_performance_or_integration_costs": "UNKNOWN",
    }
    assert report["cloud"]["blocking_only"]["needs_met"] == 1
    assert report["cloud"]["recovery"]["needs_met"] == 2
    assert report["cloud"]["recovery"]["committed_cents"] == 960000
    assert report["cparts"]["recovery"]["committed_cents"] == 570000
    print(json.dumps(report, indent=2, sort_keys=True))
    return report


if __name__ == "__main__":
    main()
