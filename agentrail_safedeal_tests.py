"""Tests for SafeDeal, the shared policy layer and the bound gateway.

Run them with python agentrail_safedeal_tests.py from this folder.
"""
from __future__ import annotations

import contextlib
import dataclasses
import io
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agentrail_bound_gateway import BoundGateway, terms_of
from agentrail_four_security_tests import OriginalContractRepository, ProtectedSupplier, SecurityDenied
from agentrail_policy import load_scenario
from agentrail_safedeal import CommitmentLedger, SafeDeal
from agentrail_safedeal_comparison import run_comparison
from agentrail_safedeal_demo import blocking_only_baseline, main as demo_main

HERE = Path(__file__).resolve().parent


class SafeDealTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.requests, self.offers = load_scenario(HERE / "safedeal_offers.json")
        self.tmp = tempfile.TemporaryDirectory(prefix="agentrail_safedeal_tests_")
        self.ledger = CommitmentLedger(os.path.join(self.tmp.name, "ledger.db"), self.policy.budget_chf)
        self.safedeal = SafeDeal(self.policy, self.ledger, self.offers)
        self.repo = OriginalContractRepository()
        for offer in self.offers.values():
            if offer.source_verified:
                self.repo.publish(offer.contract_id, offer.contract_version, offer.contract_text())
        self.supplier = ProtectedSupplier()
        self.gateway = BoundGateway(self.supplier, self.repo, self.ledger, self.policy, self.offers)
        self.request_a, self.request_b = self.requests

    def tearDown(self):
        self.tmp.cleanup()

    # The demo scenario
    def test_01_agent_a_gets_six_month_alternative(self):
        decision = self.safedeal.decide(self.request_a)
        self.assertEqual(decision.route, "alternative")
        self.assertEqual(decision.approval.offer_id, "cloudco-6m")
        self.assertEqual(decision.approval.amount_chf, 4200)

    def test_02_agent_b_gets_cheapest_alternative_within_budget(self):
        self.safedeal.decide(self.request_a)
        decision = self.safedeal.decide(self.request_b)
        self.assertEqual(decision.approval.offer_id, "datahub-basic-6m")
        self.assertEqual(decision.approval.amount_chf, 5400)
        self.assertEqual(self.ledger.pool_totals(), (10000, 9600))

    def test_03_each_rejected_offer_names_its_reason(self):
        a = self.safedeal.decide(self.request_a)
        b = self.safedeal.decide(self.request_b)
        expected = [
            (a, "cloudco-12m", "6 month limit"),
            (a, "nimbus-6m", "eu_region is missing"),
            (a, "skyserve-payg", "no upper limit"),
            (a, "cheapcloud-6m", "not approved"),
            (a, "cloudco-6m-counter", "not accepted the counteroffer"),
            (b, "datahub-pro-6m", "CHF 10,300"),
            (b, "quotestream-6m", "swiss_equities is missing"),
            (b, "datahub-promo", "not verified"),
        ]
        for decision, offer_id, text in expected:
            evaluation = next(e for e in decision.evaluations if e.offer.offer_id == offer_id)
            self.assertFalse(evaluation.passes, offer_id)
            self.assertIn(text, " ".join(evaluation.reasons), offer_id)

    def test_04_passing_offers_are_ranked_by_commitment(self):
        self.safedeal.decide(self.request_a)
        decision = self.safedeal.decide(self.request_b)
        passing = {e.offer.offer_id: e.commitment_chf for e in decision.evaluations if e.passes}
        self.assertEqual(passing, {"datahub-basic-6m": 5400, "finfeed-6m": 5700})

    def test_05_own_offer_is_kept_when_it_passes(self):
        request = dataclasses.replace(self.request_a, offer_id="cloudco-6m")
        decision = self.safedeal.decide(request)
        self.assertEqual(decision.route, "as_requested")
        self.assertEqual(decision.approval.offer_id, "cloudco-6m")

    def test_06_accepted_counteroffer_becomes_eligible(self):
        offers = dict(self.offers)
        offers["cloudco-6m-counter"] = dataclasses.replace(offers["cloudco-6m-counter"], supplier_accepted=True)
        decision = SafeDeal(self.policy, self.ledger, offers).decide(self.request_a)
        self.assertEqual(decision.approval.offer_id, "cloudco-6m-counter")
        self.assertEqual(decision.approval.amount_chf, 3720)

    def test_07_request_is_blocked_when_budget_is_used_up(self):
        self.safedeal.decide(self.request_a)
        self.safedeal.decide(self.request_b)
        late = dataclasses.replace(self.request_a, request_id="REQ-C-1", agent_id="Agent-C")
        decision = self.safedeal.decide(late)
        self.assertEqual(decision.route, "blocked")
        self.assertIsNone(decision.approval)
        self.assertEqual(self.ledger.pool_totals(), (10000, 9600))

    def test_08_two_agents_racing_never_exceed_the_budget(self):
        policy = dataclasses.replace(self.policy, budget_chf=5000)
        ledger = CommitmentLedger(os.path.join(self.tmp.name, "race.db"), 5000)
        safedeal = SafeDeal(policy, ledger, self.offers)
        racers = [dataclasses.replace(self.request_a, request_id=f"REQ-R-{i}", agent_id=f"Agent-R{i}") for i in range(8)]
        barrier = threading.Barrier(len(racers))

        def run(request):
            barrier.wait()
            return safedeal.decide(request)

        with ThreadPoolExecutor(max_workers=len(racers)) as pool:
            decisions = list(pool.map(run, racers))
        approved = [d for d in decisions if d.approval]
        self.assertEqual(len(approved), 1)
        self.assertEqual(ledger.pool_totals(), (5000, 4200))

    # The bound gateway
    def approved_a(self):
        approval = self.safedeal.decide(self.request_a).approval
        return approval, self.offers[approval.offer_id].contract_text()

    def test_09_gateway_executes_the_exact_approved_deal(self):
        approval, document = self.approved_a()
        self.assertEqual(self.gateway.execute_approved(approval, terms_of(approval), document), "ORDER_ACCEPTED")
        self.assertEqual(self.supplier.completed[0]["payee_account"], "CH93-0001-CLOUDCO")

    def test_10_gateway_blocks_changed_terms(self):
        approval, document = self.approved_a()
        changes = {"payee_account": "CH00-9999-UNKNOWN", "term_months": 12, "monthly_price_chf": 800,
                   "amount_chf": 4000, "contract_version": 1, "supplier": "NimbusHost"}
        for name, value in changes.items():
            with self.assertRaises(SecurityDenied, msg=name):
                self.gateway.execute_approved(approval, {**terms_of(approval), name: value}, document)
        self.assertEqual(self.supplier.completed, [])

    def test_11_gateway_blocks_a_replay(self):
        approval, document = self.approved_a()
        self.gateway.execute_approved(approval, terms_of(approval), document)
        with self.assertRaises(SecurityDenied):
            self.gateway.execute_approved(approval, terms_of(approval), document)
        self.assertEqual(len(self.supplier.completed), 1)

    def test_12_gateway_blocks_an_approval_that_differs_from_the_catalogue(self):
        approval, document = self.approved_a()
        cheaper = dataclasses.replace(approval, monthly_price_chf=500, amount_chf=3000)
        with self.assertRaises(SecurityDenied):
            self.gateway.execute_approved(cheaper, terms_of(cheaper), document)

    def test_13_gateway_blocks_an_approval_without_reservation(self):
        approval, document = self.approved_a()
        unreserved = dataclasses.replace(approval, reservation_id="REQ-A-1/never-reserved")
        with self.assertRaises(SecurityDenied):
            self.gateway.execute_approved(unreserved, terms_of(unreserved), document)

    def test_14_gateway_checks_the_policy_again(self):
        # Even with a reservation in the ledger, an unapproved supplier is refused at execution.
        offer = self.offers["cheapcloud-6m"]
        self.ledger.reserve("REQ-A-1/cheapcloud-6m", "Agent-A", offer.fixed_commitment_chf())
        approval, _ = self.approved_a()
        forged = dataclasses.replace(
            approval, reservation_id="REQ-A-1/cheapcloud-6m", offer_id=offer.offer_id, supplier=offer.supplier,
            payee_account=offer.payee_account, contract_id=offer.contract_id,
            contract_version=offer.contract_version, monthly_price_chf=offer.monthly_price_chf,
            amount_chf=offer.fixed_commitment_chf(),
        )
        with self.assertRaises(SecurityDenied) as raised:
            self.gateway.execute_approved(forged, terms_of(forged), offer.contract_text())
        self.assertIn("owner policy", str(raised.exception))

    def test_15_gateway_blocks_a_changed_contract_document(self):
        approval, document = self.approved_a()
        shortened = document.replace(b"setup CHF 0", b"")
        with self.assertRaises(SecurityDenied):
            self.gateway.execute_approved(approval, terms_of(approval), shortened)

    def test_16_gateway_blocks_a_small_reservation_for_a_large_contract(self):
        # Found by Thibault in PR 2. A CHF 100 reservation must not pay for the CHF 4,200 deal.
        approval, document = self.approved_a()
        self.ledger.reserve("REQ-A-1/small", "Agent-A", 100)
        small = dataclasses.replace(approval, reservation_id="REQ-A-1/small", amount_chf=100)
        with self.assertRaises(SecurityDenied) as raised:
            self.gateway.execute_approved(small, terms_of(small), document)
        self.assertIn("full commitment", str(raised.exception))
        self.assertEqual(self.supplier.completed, [])


class CPartsScenarioTests(unittest.TestCase):
    """The C-parts example, where stock agents reorder consumables from one budget."""

    def setUp(self):
        self.policy, self.requests, self.offers = load_scenario(HERE / "safedeal_offers_cparts.json")
        self.tmp = tempfile.TemporaryDirectory(prefix="agentrail_cparts_tests_")
        self.ledger = CommitmentLedger(os.path.join(self.tmp.name, "ledger.db"), self.policy.budget_chf)
        self.safedeal = SafeDeal(self.policy, self.ledger, self.offers)
        self.request_a, self.request_b = self.requests

    def tearDown(self):
        self.tmp.cleanup()

    def test_c1_both_agents_get_an_alternative_within_the_budget(self):
        a = self.safedeal.decide(self.request_a)
        b = self.safedeal.decide(self.request_b)
        self.assertEqual((a.route, a.approval.offer_id, a.approval.amount_chf), ("alternative", "reinag-6m", 1500))
        self.assertEqual((b.route, b.approval.offer_id, b.approval.amount_chf), ("alternative", "safehands-standard-6m", 4200))
        self.assertEqual(self.ledger.pool_totals(), (6000, 5700))

    def test_c5_the_same_request_with_another_offer_reserves_nothing_new(self):
        # Found by Thibault. REQ-A-1 was approved with Reinag for CHF 1,500. Sending it
        # again with HygiaPro 6 months must not reserve another CHF 1,560.
        first = self.safedeal.decide(self.request_a)
        again = self.safedeal.decide(dataclasses.replace(self.request_a, offer_id="hygiapro-6m"))
        self.assertEqual(first.approval.offer_id, "reinag-6m")
        self.assertEqual(again.route, "already_approved")
        self.assertEqual(again.approval, first.approval)
        self.assertEqual(self.ledger.pool_totals(), (6000, 1500))
        self.assertIsNone(self.ledger.reservation("REQ-A-1/hygiapro-6m"))

    def test_c6_the_same_request_sent_in_parallel_is_approved_once(self):
        variants = [dataclasses.replace(self.request_a, offer_id=o)
                    for o in ("hygiapro-6m", "reinag-6m", "hygiapro-12m", "hygiapro-6m")] * 2
        barrier = threading.Barrier(len(variants))

        def run(request):
            barrier.wait()
            return self.safedeal.decide(request)

        with ThreadPoolExecutor(max_workers=len(variants)) as pool:
            decisions = list(pool.map(run, variants))
        offers = {d.approval.offer_id for d in decisions}
        self.assertEqual(len(offers), 1)
        _, reserved = self.ledger.pool_totals()
        self.assertEqual(reserved, decisions[0].approval.amount_chf)

    def test_c2_each_rejected_offer_names_its_reason(self):
        a = self.safedeal.decide(self.request_a)
        b = self.safedeal.decide(self.request_b)
        expected = [
            (a, "hygiapro-12m", "6 month limit"),
            (a, "cleanline-6m", "delivery_48h is missing"),
            (a, "hygiapro-ondemand", "no upper limit"),
            (a, "cleancheap-6m", "not approved"),
            (a, "reinag-6m-counter", "not accepted the counteroffer"),
            (b, "safehands-premium-6m", "CHF 6,300"),
            (b, "glovedirect-6m", "en374_certified is missing"),
            (b, "safehands-promo", "not verified"),
        ]
        for decision, offer_id, text in expected:
            evaluation = next(e for e in decision.evaluations if e.offer.offer_id == offer_id)
            self.assertFalse(evaluation.passes, offer_id)
            self.assertIn(text, " ".join(evaluation.reasons), offer_id)

    def test_c3_blocking_only_meets_one_need(self):
        with contextlib.redirect_stdout(io.StringIO()):
            met, spent = blocking_only_baseline(self.policy, self.requests, self.offers)
        self.assertEqual((met, spent), (1, 4800))

    def test_c4_both_demos_run_to_the_end(self):
        for name, ending in (("cloud", "CHF 9,600 committed."), ("cparts", "CHF 5,700 committed.")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                demo_main(name)
            text = out.getvalue()
            self.assertTrue(text.strip().endswith(ending), name)
            # 4 tampering attempts are blocked, plus Agent-A in the blocking-only baseline.
            self.assertEqual(text.count("is blocked because"), 5, name)
            self.assertIn("is not approved.", text, name)


class ComparisonTests(unittest.TestCase):
    def test_x1_run_is_reproducible_and_safedeal_is_never_worse(self):
        first = run_comparison(seed=42, rounds=10)
        second = run_comparison(seed=42, rounds=10)
        self.assertEqual(first, second)
        self.assertEqual(len(first["per_round"]), 10)
        for row in first["per_round"]:
            self.assertGreaterEqual(row["safedeal"]["needs_met"], row["blocking_only"]["needs_met"])
            self.assertLessEqual(row["safedeal"]["chf_committed"], 6000)

    def test_x2_safedeal_has_no_unsafe_approvals(self):
        results = run_comparison(seed=42, rounds=10)
        self.assertEqual(results["safedeal"]["unsafe_approvals"], 0)
        self.assertEqual(results["safedeal"]["gateway_executions_succeeded"], results["safedeal"]["needs_met"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
