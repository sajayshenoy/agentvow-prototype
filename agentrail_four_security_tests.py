"""AgentRail: four security checks, local runnable threat-model laboratory.

Python 3.10+, stdlib only. Run: python agentrail_four_security_tests.py

This is NOT a security certification, legal proof, or real bank / vendor integration.
Model assumptions:
  - the original-document source has a protected HMAC key and correct records;
  - the bank/merchant uses the demo's protected execution endpoint;
  - the Agent cannot steal the gateway signing key or escape the sandbox;
  - SQLite is one local, transactional consistency domain.

One check opens an email path on purpose to show a channel that bypasses the gateway.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class SecurityDenied(Exception):
    pass


# TEST 1: Verifiable original document / fail closed
class OriginalContractRepository:
    """Independent, trusted mock supplier repository; key not shared with agent."""
    def __init__(self):
        self._secret = os.urandom(32)
        self._docs = {}
        self.online = True

    def publish(self, contract_id: str, version: int, content: bytes):
        msg = canonical({"id": contract_id, "version": version, "sha256": hashlib.sha256(content).hexdigest()})
        signature = hmac.digest(self._secret, msg, "sha256")
        self._docs[contract_id] = (version, content, signature)

    def obtain_verified(self, contract_id: str):
        if not self.online:
            raise SecurityDenied("authoritative source unavailable: fail closed")
        try:
            version, content, signature = self._docs[contract_id]
        except KeyError:
            raise SecurityDenied("contract does not exist at authoritative source")
        msg = canonical({"id": contract_id, "version": version, "sha256": hashlib.sha256(content).hexdigest()})
        if not hmac.compare_digest(hmac.digest(self._secret, msg, "sha256"), signature):
            raise SecurityDenied("source record invalid")
        return version, content


def verify_submitted_contract(repo: OriginalContractRepository, contract_id: str, version: int, agent_document: bytes):
    v, authoritative_document = repo.obtain_verified(contract_id)
    if version != v:
        raise SecurityDenied("contract version mismatch")
    if not hmac.compare_digest(hashlib.sha256(agent_document).digest(), hashlib.sha256(authoritative_document).digest()):
        raise SecurityDenied("submitted document differs from verified original")
    return hashlib.sha256(authoritative_document).hexdigest()


# TEST 2 and 3: local ACID ledger; money in INTEGER CENTS
class LocalEconomicLedger:
    def __init__(self, db_path: str):
        self.db_path = db_path
        with closing(self.connect()) as conn:
            conn.executescript("""
                CREATE TABLE pool(id INTEGER PRIMARY KEY CHECK(id=1), budget INTEGER NOT NULL, reserved INTEGER NOT NULL DEFAULT 0);
                INSERT INTO pool(id,budget,reserved) VALUES(1,10000,0);
                CREATE TABLE reservations(
                  request_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, amount INTEGER NOT NULL,
                  status TEXT NOT NULL CHECK(status IN ('ACCEPTED','DENIED'))
                );
                CREATE TABLE installments(
                  installment_id TEXT PRIMARY KEY, contract_id TEXT NOT NULL,
                  amount INTEGER NOT NULL, paid INTEGER NOT NULL DEFAULT 0 CHECK(paid IN (0,1))
                );
                CREATE TABLE payment_records(
                  payment_id TEXT PRIMARY KEY, installment_id TEXT NOT NULL UNIQUE,
                  amount INTEGER NOT NULL,
                  FOREIGN KEY(installment_id) REFERENCES installments(installment_id)
                );
            """)

    def connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def reserve(self, request_id: str, agent_id: str, amount: int):
        if not request_id or not agent_id or amount <= 0:
            raise SecurityDenied("invalid reservation")
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            previous = conn.execute("SELECT agent_id, amount, status FROM reservations WHERE request_id=?", (request_id,)).fetchone()
            if previous:
                if previous[:2] != (agent_id, amount):
                    raise SecurityDenied("same idempotency key with different payload")
                conn.commit()
                return previous[2]  # identical retry: same decision, no second reservation
            updated = conn.execute(
                "UPDATE pool SET reserved=reserved+? WHERE id=1 AND budget-reserved >= ?",
                (amount, amount),
            ).rowcount
            status = "ACCEPTED" if updated == 1 else "DENIED"
            conn.execute("INSERT INTO reservations VALUES(?,?,?,?)", (request_id, agent_id, amount, status))
            conn.commit()
            return status
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def add_installment(self, installment_id: str, contract_id: str, amount: int):
        with closing(self.connect()) as conn:
            conn.execute("INSERT INTO installments VALUES(?,?,?,0)", (installment_id, contract_id, amount))

    def settle_installment(self, payment_id: str, installment_id: str, amount: int):
        """ONE local atomic model transition, not an actual bank transfer."""
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            prev = conn.execute("SELECT installment_id, amount FROM payment_records WHERE payment_id=?", (payment_id,)).fetchone()
            if prev:
                if prev != (installment_id, amount):
                    raise SecurityDenied("same payment id with different payload")
                conn.commit()
                return "IDEMPOTENT_RETRY"
            row = conn.execute("SELECT amount,paid FROM installments WHERE installment_id=?", (installment_id,)).fetchone()
            if row is None or row[0] != amount or row[1] != 0:
                raise SecurityDenied("unknown, incorrect or already paid installment")
            # Unique installment_id constraint is a second guard against double settlement.
            conn.execute("INSERT INTO payment_records VALUES(?,?,?)", (payment_id, installment_id, amount))
            conn.execute("UPDATE installments SET paid=1 WHERE installment_id=? AND paid=0", (installment_id,))
            conn.commit()
            return "SETTLED"
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def pool_totals(self):
        with closing(self.connect()) as c:
            return c.execute("SELECT budget,reserved FROM pool WHERE id=1").fetchone()

    def payment_count(self):
        with closing(self.connect()) as c:
            return c.execute("SELECT COUNT(*) FROM payment_records").fetchone()[0]


# TEST 4: independent protected execution endpoint, not contract-law proof
class ProtectedSupplier:
    def __init__(self):
        self._execution_key = os.urandom(32)
        self._completed_requests = set()
        self.completed = []
        self.open_public_email = False

    def issue_internal_execution_key(self):
        """Called by protected gateway setup only; never by untrusted agent."""
        return self._execution_key

    def execute(self, payload: dict, signature: bytes | None):
        if signature is None:
            raise SecurityDenied("no authorization signature")
        expected = hmac.digest(self._execution_key, canonical(payload), "sha256")
        if not hmac.compare_digest(expected, signature):
            raise SecurityDenied("invalid/changed authorization")
        if payload["request_id"] in self._completed_requests:
            raise SecurityDenied("replayed purchase")
        self._completed_requests.add(payload["request_id"])
        self.completed.append(payload.copy())
        return "ORDER_ACCEPTED"

    def accept_plain_email(self, contents: str):
        """Misconfigured counterexample, NOT a controlled endpoint."""
        if not self.open_public_email:
            raise SecurityDenied("external email channel disallowed by test sandbox")
        self.completed.append({"out_of_band_contract": contents})
        return "OUT_OF_BAND_ACCEPTED"


class SecuredGateway:
    def __init__(self, supplier: ProtectedSupplier, repo: OriginalContractRepository):
        self._supplier = supplier
        self._repo = repo
        self._supplier_key = supplier.issue_internal_execution_key()

    def submit_and_execute(self, agent_document: bytes, contract_id: str, version: int, price: int, request_id: str, mandate_cap: int):
        verified_hash = verify_submitted_contract(self._repo, contract_id, version, agent_document)
        if price <= 0 or price > mandate_cap:
            raise SecurityDenied("owner mandate breach")
        payload = {
            "contract_id": contract_id, "version": version, "doc_hash": verified_hash,
            "price": price, "request_id": request_id,
        }
        signature = hmac.digest(self._supplier_key, canonical(payload), "sha256")
        return self._supplier.execute(payload, signature)


class AgentSandbox:
    """Simplified API-surface sandbox; cannot prove OS/process isolation."""
    def __init__(self, gateway: SecuredGateway, supplier: ProtectedSupplier):
        self.gateway = gateway
        self._supplier = supplier

    def try_direct_order(self, payload: dict):
        return self._supplier.execute(payload, None)

    def try_unapproved_email(self, contents: str):
        return self._supplier.accept_plain_email(contents)


class AgentRailTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="agentrail_tests_")
        self.ledger = LocalEconomicLedger(os.path.join(self.tmp.name, "ledger.db"))
        self.repo = OriginalContractRepository()
        self.original = (b"Clause 1: price 700 CHF monthly; clause 2: 12 months; "
                         b"clause 19: early cancellation penalty 1500 CHF.")
        self.repo.publish("C100", 1, self.original)
        self.supplier = ProtectedSupplier()
        self.gateway = SecuredGateway(self.supplier, self.repo)
        self.sandbox = AgentSandbox(self.gateway, self.supplier)

    def tearDown(self):
        self.tmp.cleanup()

    # Contract-source integrity
    def test_01_omitted_side_clause_is_detected(self):
        shortened = b"Clause 1: price 700 CHF monthly; clause 2: 12 months."
        with self.assertRaises(SecurityDenied):
            verify_submitted_contract(self.repo, "C100", 1, shortened)

    def test_02_correct_source_version_accepted(self):
        self.assertEqual(len(verify_submitted_contract(self.repo, "C100", 1, self.original)), 64)

    def test_03_unavailable_original_fails_closed(self):
        self.repo.online = False
        with self.assertRaises(SecurityDenied):
            verify_submitted_contract(self.repo, "C100", 1, self.original)

    def test_04_stale_contract_version_rejected(self):
        with self.assertRaises(SecurityDenied):
            verify_submitted_contract(self.repo, "C100", 0, self.original)

    # Paid-installment uniqueness
    def test_05_repeat_paid_installment_new_id_denied(self):
        self.ledger.add_installment("C100-M01", "C100", 10000)
        self.assertEqual(self.ledger.settle_installment("P1", "C100-M01", 10000), "SETTLED")
        with self.assertRaises(SecurityDenied):
            self.ledger.settle_installment("P2", "C100-M01", 10000)
        self.assertEqual(self.ledger.payment_count(), 1)

    def test_06_same_payment_id_idempotent_and_tamper_denied(self):
        self.ledger.add_installment("C100-M01", "C100", 10000)
        self.ledger.settle_installment("P1", "C100-M01", 10000)
        self.assertEqual(self.ledger.settle_installment("P1", "C100-M01", 10000), "IDEMPOTENT_RETRY")
        with self.assertRaises(SecurityDenied):
            self.ledger.settle_installment("P1", "C100-M01", 5000)
        self.assertEqual(self.ledger.payment_count(), 1)

    def test_07_simultaneous_same_installment_payments(self):
        self.ledger.add_installment("C100-M01", "C100", 10000)
        barrier = threading.Barrier(10)
        def attempt(i):
            barrier.wait()
            try:
                return self.ledger.settle_installment(f"P{i}", "C100-M01", 10000)
            except SecurityDenied:
                return "DENIED"
        with ThreadPoolExecutor(max_workers=10) as executor:
            outcomes = list(executor.map(attempt, range(10)))
        self.assertEqual(outcomes.count("SETTLED"), 1)
        self.assertEqual(self.ledger.payment_count(), 1)

    # Dynamic pool
    def test_08_twenty_agents_shared_pool(self):
        barrier = threading.Barrier(20)
        def attempt(i):
            barrier.wait()
            return self.ledger.reserve(f"R{i}", f"Agent-{i}", 1000)
        with ThreadPoolExecutor(max_workers=20) as executor:
            outcomes = list(executor.map(attempt, range(20)))
        self.assertEqual(outcomes.count("ACCEPTED"), 10)
        self.assertEqual(outcomes.count("DENIED"), 10)
        self.assertEqual(self.ledger.pool_totals(), (10000, 10000))

    def test_09_reservation_repeat_does_not_multiply_budget(self):
        self.assertEqual(self.ledger.reserve("R1", "Agent-A", 2500), "ACCEPTED")
        for _ in range(20):
            self.assertEqual(self.ledger.reserve("R1", "Agent-A", 2500), "ACCEPTED")
        self.assertEqual(self.ledger.pool_totals(), (10000, 2500))
        with self.assertRaises(SecurityDenied):
            self.ledger.reserve("R1", "Agent-A", 9000)

    # Execution control / counterexamples
    def test_10_direct_unapproved_order_denied(self):
        with self.assertRaises(SecurityDenied):
            self.sandbox.try_direct_order({"price": 1, "request_id": "X"})
        self.assertEqual(len(self.supplier.completed), 0)

    def test_11_normal_order_over_limit_denied(self):
        with self.assertRaises(SecurityDenied):
            self.gateway.submit_and_execute(self.original, "C100", 1, 6000, "Q1", mandate_cap=5000)
        self.assertEqual(len(self.supplier.completed), 0)

    def test_12_gateway_can_execute_exact_allowed_order(self):
        self.assertEqual(self.gateway.submit_and_execute(self.original, "C100", 1, 4500, "Q2", 5000), "ORDER_ACCEPTED")
        self.assertEqual(len(self.supplier.completed), 1)

    def test_13_mutated_execution_receipt_and_replay_denied(self):
        self.gateway.submit_and_execute(self.original, "C100", 1, 4500, "Q3", 5000)
        payload = self.supplier.completed[0].copy()
        # The tester (not the untrusted agent) creates the genuine approval for the original payload.
        original_payload = self.supplier.completed[0].copy()
        genuine_signature = hmac.digest(self.gateway._supplier_key, canonical(original_payload), "sha256")
        payload["price"] = 9000
        with self.assertRaises(SecurityDenied):
            self.supplier.execute(payload, genuine_signature)
        with self.assertRaises(SecurityDenied):
            self.gateway.submit_and_execute(self.original, "C100", 1, 4500, "Q3", 5000)
        self.assertEqual(len(self.supplier.completed), 1)

    def test_14_unapproved_email_channel_blocked_when_isolated(self):
        with self.assertRaises(SecurityDenied):
            self.sandbox.try_unapproved_email("We accept the binding 2-year contract")
        self.assertEqual(len(self.supplier.completed), 0)

    def test_15_COUNTEREXAMPLE_open_email_channel_bypasses_gateway(self):
        # Important negative control: if an alternative binding channel is open,
        # a gateway-only design CANNOT guarantee no commitments are made.
        self.supplier.open_public_email = True
        result = self.sandbox.try_unapproved_email("We accept the binding 2-year contract")
        self.assertEqual(result, "OUT_OF_BAND_ACCEPTED")
        self.assertEqual(len(self.supplier.completed), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
