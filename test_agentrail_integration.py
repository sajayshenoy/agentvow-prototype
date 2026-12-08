"""Independent regression tests for the new synthetic integration path."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import threading
import unittest

from agentrail_four_security_tests import SecurityDenied
from agentrail_integration import (
    AuthorizationService, Contract, Evidence, Fee, Ledger, Mandate,
    Navigator, ProofGateway, cents,
)
from agentrail_integration_demo import fixture


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "integration.db"
        self.mandate, self.requests, self.evidence, self.ledger, self.supplier = fixture(self.db)
        self.auth = AuthorizationService(self.ledger, self.evidence)
        self.gateway = ProofGateway(self.ledger, self.evidence, self.supplier)

    def tearDown(self):
        self.tmp.cleanup()

    def approved(self, idx=0):
        request = self.requests[idx]
        eligible = Navigator(self.ledger, self.evidence).proposals(request)[1]
        for entry in eligible:
            try:
                proof = self.auth.authorize(request, entry.offer.offer_id)
                return proof
            except SecurityDenied:
                continue
        self.fail("no approved offer")

    def document(self, proof):
        return self.evidence.contracts[proof["offer"]["offer_id"]].document()

    def test_two_agents_share_full_commitment(self):
        self.assertEqual(self.approved()["amount_cents"], 420000)
        self.assertEqual(self.approved(1)["amount_cents"], 540000)
        self.assertEqual(self.ledger.totals()["remaining_authority_cents"], 40000)

    def test_bad_originals_blocked(self):
        # The original 12-month cloud offer fails on its own. Market data
        # becomes unaffordable only after the first compliant reservation.
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], self.requests[0].offer_id)
        self.approved()
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[1], self.requests[1].offer_id)

    def test_navigator_does_not_reserve(self):
        Navigator(self.ledger, self.evidence).proposals(self.requests[0])
        self.assertEqual(self.ledger.totals()["committed_cents"], 0)
        with self.assertRaises(SecurityDenied):
            Navigator(self.ledger, self.evidence).decide(self.requests[0])

    def test_safe_deal_preferred_offer_remains_when_valid(self):
        request = replace(self.requests[0], offer_id="cloudco-6m")
        _, results = Navigator(self.ledger, self.evidence).proposals(request)
        self.assertEqual(results[0].offer.offer_id, "cloudco-6m")

    def test_same_request_new_offer_rejected(self):
        a = self.approved()
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "nimbus-6m")
        self.assertEqual(self.ledger.totals()["committed_cents"], a["amount_cents"])

    def test_exact_retry_after_full_budget(self):
        a = self.approved()
        self.approved(1)
        self.assertEqual(self.auth.authorize(self.requests[0], a["offer"]["offer_id"]), a)
        self.assertEqual(self.ledger.totals()["committed_cents"], 960000)

    def test_reopen_mandate_and_no_reset(self):
        self.approved()
        reopened = Ledger(self.db, self.mandate)
        self.assertEqual(reopened.totals()["committed_cents"], 420000)
        with self.assertRaises(SecurityDenied):
            Ledger(self.db, replace(self.mandate, version=2))

    def test_owner_update_invalidates_prior_undispatched_proof(self):
        proof = self.approved()
        self.ledger.owner_update(replace(self.mandate, version=2))
        with self.assertRaises(SecurityDenied):
            self.gateway.execute(proof, self.document(proof))

    def test_cross_agent_request_identity_not_reusable(self):
        proof = self.approved()
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(replace(self.requests[0], agent_id="Agent-B"), proof["offer"]["offer_id"])

    def test_changed_requirements_fail_closed(self):
        bad = replace(self.requests[0], required_features=frozenset({"uptime_99_9"}))
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(bad, "cloudco-6m")

    def test_source_unavailable_before_reserve(self):
        self.evidence.repository.online = False
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "cloudco-6m")
        self.assertEqual(self.ledger.totals()["committed_cents"], 0)

    def test_source_unavailable_at_execution(self):
        proof = self.approved()
        self.evidence.repository.online = False
        with self.assertRaises(SecurityDenied):
            self.gateway.execute(proof, self.document(proof))
        self.assertEqual(self.ledger.totals()["committed_cents"], 420000)

    def test_no_unbounded_contract(self):
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "skyserve-payg")

    def test_unaccepted_counteroffer(self):
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "cloudco-6m-counter")

    def test_forged_small_reservation_rejected(self):
        proof = self.approved()
        forged = json.loads(json.dumps(proof))
        forged["amount_cents"] = 10000
        with self.assertRaises(SecurityDenied):
            self.gateway.execute(forged, self.document(proof))

    def test_complete_proof_binding(self):
        proof = self.approved()
        for section, field, value in (
            ("offer", "payee_account", "BAD"),
            ("offer", "term_months", 12),
            ("offer", "monthly_price_chf", 10),
            ("offer", "contract_version", 99),
            ("mandate", "version", 999),
            ("request", "agent_id", "BAD"),
        ):
            bad = json.loads(json.dumps(proof))
            bad[section][field] = value
            with self.subTest(section=section, field=field):
                with self.assertRaises(SecurityDenied):
                    self.gateway.execute(bad, self.document(proof))
        self.assertEqual(self.supplier.completed, [])

    def test_contract_document_tamper_blocked(self):
        proof = self.approved()
        with self.assertRaises(SecurityDenied):
            self.gateway.execute(proof, b"partial contract")

    def test_exact_execution_and_duplicate_blocked(self):
        proof = self.approved()
        self.assertEqual(self.gateway.execute(proof, self.document(proof)), "ORDER_ACCEPTED")
        with self.assertRaises(SecurityDenied):
            self.gateway.execute(proof, self.document(proof))
        self.assertEqual(len(self.supplier.completed), 1)

    def test_replay_after_gateway_restart(self):
        proof = self.approved()
        self.gateway.execute(proof, self.document(proof))
        new_gateway = ProofGateway(Ledger(self.db, self.mandate), self.evidence, self.supplier)
        with self.assertRaises(SecurityDenied):
            new_gateway.execute(proof, self.document(proof))

    def test_race_one_commitment_not_two(self):
        request = self.requests[0]
        barrier = threading.Barrier(8)

        def try_request(i):
            barrier.wait()
            return AuthorizationService(Ledger(self.db, self.mandate), self.evidence).authorize(
                request, "cloudco-6m")

        with ThreadPoolExecutor(max_workers=8) as pool:
            proofs = list(pool.map(try_request, range(8)))
        self.assertTrue(all(p == proofs[0] for p in proofs))
        self.assertEqual(self.ledger.totals()["committed_cents"], 420000)

    def test_race_two_distinct_agents_cannot_overspend(self):
        with tempfile.TemporaryDirectory() as tmp:
            mandate, requests, evidence, ledger, _ = fixture(Path(tmp)/"race.db", budget_chf=5000)
            barrier = threading.Barrier(2)

            def try_request(item):
                barrier.wait()
                try:
                    return AuthorizationService(ledger, evidence).authorize(item, "cloudco-6m")
                except SecurityDenied:
                    return None

            # Distinct agents request same contract. Unique contract ID adds an additional guard.
            a = requests[0]
            b = replace(a, agent_id="Agent-B", request_id="SECOND")
            revised = replace(mandate, scopes=mandate.scopes + (("Agent-B", a.category, tuple(sorted(a.required_features))),))
            ledger.owner_update(replace(revised, version=2))
            with ThreadPoolExecutor(max_workers=2) as pool:
                outcomes = list(pool.map(try_request, [a, b]))
            self.assertEqual(sum(p is not None for p in outcomes), 1)
            self.assertLessEqual(ledger.totals()["committed_cents"], 500000)

    def test_settlements_linked_without_replenishing_authority(self):
        proof = self.approved()
        self.gateway.execute(proof, self.document(proof))
        self.ledger.register_installment("inst-1", self.requests[0].request_id, cents(700))
        self.assertEqual(self.ledger.settle("pay-1", "inst-1", cents(700)), "SETTLED")
        self.assertEqual(self.ledger.settle("pay-1", "inst-1", cents(700)), "IDEMPOTENT_RETRY")
        totals = self.ledger.totals()
        self.assertEqual(totals["remaining_authority_cents"], 580000)
        self.assertEqual(totals["outstanding_bound_cents"], 350000)
        with self.assertRaises(SecurityDenied):
            self.ledger.settle("pay-2", "inst-1", cents(700))

    def test_installments_cannot_exceed_executed_contract(self):
        proof = self.approved()
        with self.assertRaises(SecurityDenied):
            self.ledger.register_installment("inst-1", self.requests[0].request_id, cents(700))
        self.gateway.execute(proof, self.document(proof))
        with self.assertRaises(SecurityDenied):
            self.ledger.register_installment("too-high", self.requests[0].request_id, cents(4201))

    def test_wrong_money_units_rejected(self):
        for amount in (True, 1.5, -1, None):
            with self.subTest(amount=amount):
                with self.assertRaises(SecurityDenied):
                    cents(amount)

    def test_cparts_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, requests, evidence, ledger, supplier = fixture(Path(tmp)/"cparts.db", "cparts")
            authority = AuthorizationService(ledger, evidence)
            proofs = []
            for request in requests:
                candidates = Navigator(ledger, evidence).proposals(request)[1]
                proofs.append(authority.authorize(request, candidates[0].offer.offer_id))
            self.assertEqual([p["amount_cents"] for p in proofs], [150000, 420000])
            self.assertEqual(ledger.totals()["committed_cents"], 570000)
            gateway = ProofGateway(ledger, evidence, supplier)
            for proof in proofs:
                gateway.execute(proof, evidence.contracts[proof["offer"]["offer_id"]].document())
            self.assertEqual(len(supplier.completed), 2)


    def test_outstanding_not_double_counted(self):
        proof = self.approved()
        self.gateway.execute(proof, self.document(proof))
        self.ledger.register_installment("month1", self.requests[0].request_id, 70000)
        self.ledger.register_installment("month2", self.requests[0].request_id, 70000)
        self.ledger.settle("payment1", "month1", 70000)
        self.assertEqual(self.ledger.totals()["committed_cents"], 420000)
        self.assertEqual(self.ledger.totals()["outstanding_bound_cents"], 350000)

    def test_different_payment_id_cannot_pay_same_installment(self):
        proof = self.approved()
        self.gateway.execute(proof, self.document(proof))
        self.ledger.register_installment("month1", self.requests[0].request_id, 70000)
        self.ledger.settle("payment1", "month1", 70000)
        with self.assertRaises(SecurityDenied):
            self.ledger.settle("payment2", "month1", 70000)

    def test_duplicate_installment_id_cannot_change_payload(self):
        proof = self.approved()
        self.gateway.execute(proof, self.document(proof))
        self.ledger.register_installment("month1", self.requests[0].request_id, 70000)
        self.ledger.register_installment("month1", self.requests[0].request_id, 70000)
        with self.assertRaises(SecurityDenied):
            self.ledger.register_installment("month1", self.requests[0].request_id, 80000)

    def test_change_evidence_after_approval_prevents_dispatch(self):
        proof = self.approved()
        offer = self.evidence.contracts[proof["offer"]["offer_id"]].offer
        self.evidence.repository.publish(offer.contract_id, offer.contract_version + 1, b"revised")
        with self.assertRaises(SecurityDenied):
            self.gateway.execute(proof, self.document(proof))
        self.assertEqual(self.supplier.completed, [])

    def test_disallowed_supplier_is_rejected(self):
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "cheapcloud-6m")

    def test_incompatible_substitute_is_rejected(self):
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "nimbus-6m")

    def test_zero_and_unverified_offer_denied(self):
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[1], "datahub-promo")

    def test_uncertain_supplier_reply_keeps_full_commitment(self):
        class AmbiguousSupplier(type(self.supplier)):
            def execute(self, payload, signature):
                super().execute(payload, signature)
                raise OSError("simulated reply lost after the supplier accepted")
        from agentrail_four_security_tests import ProtectedSupplier
        ambiguous = AmbiguousSupplier()
        gateway = ProofGateway(self.ledger, self.evidence, ambiguous)
        proof = self.approved()
        with self.assertRaises(OSError):
            gateway.execute(proof, self.document(proof))
        self.assertEqual(self.ledger.totals()["committed_cents"], 420000)
        with self.assertRaises(SecurityDenied):
            gateway.execute(proof, self.document(proof))



    def test_contingent_fees_mutual_exclusivity(self):
        from agentrail_integration import Contract, Fee
        key = "cloudco-6m"
        current = self.evidence.contracts[key]
        revised = replace(current, fees=(
            Fee(100, "pick_one"), Fee(200, "pick_one"), Fee(300),
        ))
        self.evidence.contracts[key] = revised
        self.evidence.repository.publish(revised.offer.contract_id,
                                         revised.offer.contract_version, revised.document())
        proof = self.auth.authorize(self.requests[0], key)
        # 4,200 base + max(100,200) + 300 independent fee.
        self.assertEqual(proof["amount_cents"], 470000)

    def test_usage_fee_cap_part_of_full_amount(self):
        key = "cloudco-6m"
        old = self.evidence.contracts[key]
        new_offer = replace(old.offer, usage_fee_cap_chf=250)
        revised = replace(old, offer=new_offer)
        self.evidence.contracts[key] = revised
        self.evidence.repository.publish(revised.offer.contract_id,
                                         revised.offer.contract_version, revised.document())
        proof = self.auth.authorize(self.requests[0], key)
        self.assertEqual(proof["amount_cents"], 445000)

    def test_mandate_restriction_blocks_unauthorized_agent(self):
        unknown = replace(self.requests[0], agent_id="untrusted-agent")
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(unknown, "cloudco-6m")

    def test_invalid_mandate_consent_rejected(self):
        self.ledger.owner_update(replace(self.mandate, version=2, source_checks_allowed=False))
        with self.assertRaises(SecurityDenied):
            self.auth.authorize(self.requests[0], "cloudco-6m")

    def test_parallel_gateway_only_one_execution(self):
        proof = self.approved()
        doc = self.document(proof)
        barrier = threading.Barrier(8)

        def try_dispatch(_):
            barrier.wait()
            try:
                return ProofGateway(self.ledger, self.evidence, self.supplier).execute(proof, doc)
            except SecurityDenied:
                return "DENIED"

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(try_dispatch, range(8)))
        self.assertEqual(results.count("ORDER_ACCEPTED"), 1)
        self.assertEqual(len(self.supplier.completed), 1)

    def test_parallel_settlement_only_one(self):
        proof = self.approved()
        self.gateway.execute(proof, self.document(proof))
        self.ledger.register_installment("month1", self.requests[0].request_id, 70000)
        barrier = threading.Barrier(8)

        def try_settle(i):
            barrier.wait()
            try:
                return self.ledger.settle(f"pay-{i}", "month1", 70000)
            except SecurityDenied:
                return "DENIED"

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(try_settle, range(8)))
        self.assertEqual(results.count("SETTLED"), 1)
        self.assertEqual(results.count("DENIED"), 7)
        self.assertEqual(self.ledger.totals()["paid_cents"], 70000)



if __name__ == "__main__":
    unittest.main(verbosity=2)
