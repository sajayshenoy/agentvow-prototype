"""AgentVow integrated offline demo. Supports 'cloud' and 'cparts'.

Run:
    python agentrail_integration_demo.py
    python agentrail_integration_demo.py cparts

All contracts, stock triggers, supplier acceptance and payments are synthetic.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import sys
import tempfile

from agentrail_four_security_tests import OriginalContractRepository, ProtectedSupplier, SecurityDenied
from agentrail_policy import load_scenario
from agentrail_integration import (
    Contract, Evidence, Ledger, Mandate, Navigator, AuthorizationService, ProofGateway,
)

HERE = Path(__file__).resolve().parent
SCENARIOS = {"cloud": "safedeal_offers.json", "cparts": "safedeal_offers_cparts.json"}


def fixture(path, scenario="cloud", budget_chf=None):
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario {scenario}; choose cloud or cparts")
    policy, requests, offers = load_scenario(HERE / SCENARIOS[scenario])
    if budget_chf is not None:
        policy = replace(policy, budget_chf=budget_chf)
    # Trusted scope is created by customer, not populated from agent at runtime.
    scopes = tuple((request.agent_id, request.category, tuple(sorted(request.required_features)))
                   for request in requests)
    mandate = Mandate(policy, scopes, mandate_id="UZH-AGENTVOW-" + scenario.upper())
    contracts = {key: Contract(offer) for key, offer in offers.items()}
    repo = OriginalContractRepository()
    for contract in contracts.values():
        if contract.offer.source_verified:
            repo.publish(contract.offer.contract_id, contract.offer.contract_version,
                         contract.document())
    evidence = Evidence(contracts, repo)
    ledger = Ledger(path, mandate)
    supplier = ProtectedSupplier()
    return mandate, requests, evidence, ledger, supplier


def recover(request, ledger, evidence, authority):
    evaluations, ranked = Navigator(ledger, evidence).proposals(request)
    print(f"\n{request.agent_id} requests {request.offer_id} ({request.category})")
    for evaluation in evaluations:
        status = "eligible" if evaluation.passes else "; ".join(evaluation.reasons)
        print(f"  {evaluation.offer.offer_id}: commitment CHF {evaluation.commitment_chf}, {status}")
    for item in ranked:
        try:
            proof = authority.authorize(request, item.offer.offer_id)
            print(f"  APPROVED: {item.offer.offer_id}, CHF {proof['amount_cents']//100}")
            return proof
        except SecurityDenied as exc:
            # A candidate may become unavailable between advice and atomic authorization.
            print("  Final authority rejected candidate:", exc)
    print("  BLOCKED: no compliant alternative")
    return None


def expect_denied(label, action):
    try:
        action()
    except SecurityDenied as exc:
        print(f"  DENIED {label}: {exc}")
        return
    raise AssertionError(f"Unsafe approval: {label}")


def main(scenario="cloud"):
    print("AGENTVOW: SYNTHETIC OFFLINE DEMONSTRATION (NO REAL PURCHASING OR PAYMENTS)")
    with tempfile.TemporaryDirectory() as tmp:
        mandate, requests, evidence, ledger, supplier = fixture(Path(tmp) / "demo.db", scenario)
        authority = AuthorizationService(ledger, evidence)
        gateway = ProofGateway(ledger, evidence, supplier)
        print(f"Scenario {scenario}: CHF {mandate.policy.budget_chf} shared authority; "
              f"maximum {mandate.policy.max_term_months} months")
        proofs = []
        for request in requests:
            expect_denied("original chosen offer", lambda r=request: authority.authorize(r, r.offer_id))
            proof = recover(request, ledger, evidence, authority)
            if proof is None:
                raise AssertionError("Example expected a compliant alternative")
            proofs.append(proof)
        expected = {"cloud": (960000, 40000), "cparts": (570000, 30000)}[scenario]
        totals = ledger.totals()
        assert totals["committed_cents"] == expected[0]
        assert totals["remaining_authority_cents"] == expected[1]
        print("Shared budget state:", json.dumps(totals, sort_keys=True))
        reopened = Ledger(ledger.path, mandate)
        for request, proof in zip(requests, proofs):
            assert AuthorizationService(reopened, evidence).authorize(
                request, proof["offer"]["offer_id"]) == proof
        proof = proofs[0]
        document = evidence.contracts[proof["offer"]["offer_id"]].document()
        for field, value in (("payee_account", "UNAPPROVED-PAYEE"), ("term_months", 12),
                             ("monthly_price_chf", 1), ("contract_version", 99)):
            changed = json.loads(json.dumps(proof))
            changed["offer"][field] = value
            expect_denied("changed " + field, lambda p=changed: gateway.execute(p, document))
        expect_denied("altered document", lambda: gateway.execute(proof, b"price only"))
        for approved in proofs:
            doc = evidence.contracts[approved["offer"]["offer_id"]].document()
            assert gateway.execute(approved, doc) == "ORDER_ACCEPTED"
        expect_denied("replayed request", lambda: gateway.execute(proof, document))
        # Cloud case demonstrates lifecycle accounting for a CHF 700 installment.
        if scenario == "cloud":
            ledger.register_installment("cloud-month-1", requests[0].request_id, 70000)
            assert ledger.settle("payment-1", "cloud-month-1", 70000) == "SETTLED"
            assert ledger.settle("payment-1", "cloud-month-1", 70000) == "IDEMPOTENT_RETRY"
            assert ledger.totals()["outstanding_bound_cents"] == 890000
            assert ledger.totals()["remaining_authority_cents"] == 40000
        print(f"PASS: CHF {expected[0]//100:,} committed, CHF {expected[1]//100:,} remaining")
        print("No live stock, supplier, ERP, bank or payment integration is demonstrated.")
        return totals


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "cloud")
