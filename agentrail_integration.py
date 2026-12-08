"""AgentVow synthetic integration: independent authorization of purchases before execution.

AgentVow does not handle payments.

The customer-owned ordering/execution boundary is represented by a protected mock
supplier. No real supplier, ERP, bank or stock system is connected. All authority
setup and source publication are trusted simulator operations. Agents receive only
request/proposal interfaces, not database or signing credentials.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, is_dataclass
import hashlib
import hmac
import json
import sqlite3
import time
import uuid

from agentrail_four_security_tests import (
    SecurityDenied, OriginalContractRepository, ProtectedSupplier,
    canonical, verify_submitted_contract,
)
from agentrail_policy import AgentRequest, Offer, OwnerPolicy, policy_violations
from agentrail_safedeal import SafeDeal
from agentrail_scenarioproof_audit import Case, Exposure, Rule, solver_max


def plain(value):
    if is_dataclass(value):
        return plain(asdict(value))
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items()}
    if isinstance(value, (set, frozenset)):
        return sorted(plain(v) for v in value)
    if isinstance(value, (tuple, list)):
        return [plain(v) for v in value]
    return value


def packed(value):
    return canonical(plain(value)).decode("utf-8")


def digest(value):
    return hashlib.sha256(packed(value).encode("utf-8")).hexdigest()


def integer(value, name, minimum=0):
    if type(value) is not int or not minimum <= value <= 10**10:
        raise SecurityDenied(f"invalid integer {name}")
    return value


def cents(chf):
    return integer(chf, "whole CHF") * 100


@dataclass(frozen=True)
class Mandate:
    policy: OwnerPolicy
    scopes: tuple[tuple[str, str, tuple[str, ...]], ...]
    mandate_id: str = "UZH-AGENTVOW-DEMO"
    version: int = 1
    valid_from: int = 0
    valid_until: int = 4102444800
    action: str = "purchase"
    source_checks_allowed: bool = True
    active: bool = True

    def validate(self):
        integer(self.policy.budget_chf, "budget", 1)
        integer(self.policy.max_term_months, "maximum term", 1)
        integer(self.version, "mandate version", 1)
        integer(self.valid_from, "valid from")
        integer(self.valid_until, "valid until", 1)
        if (not self.mandate_id or self.valid_until <= self.valid_from
                or len({(s[0], s[1]) for s in self.scopes}) != len(self.scopes)):
            raise SecurityDenied("invalid mandate identity, interval or scopes")
        if not isinstance(self.policy.allowed_suppliers, frozenset):
            raise SecurityDenied("invalid trusted supplier set")

    @classmethod
    def from_json(cls, text):
        data = json.loads(text)
        p = data.pop("policy")
        p["allowed_suppliers"] = frozenset(p["allowed_suppliers"])
        data["scopes"] = tuple((a, c, tuple(f)) for a, c, f in data["scopes"])
        return cls(policy=OwnerPolicy(**p), **data)

    def check(self, request, now):
        if not self.active or not self.valid_from <= now < self.valid_until:
            raise SecurityDenied("inactive or expired owner mandate")
        if self.action != "purchase" or not self.source_checks_allowed:
            raise SecurityDenied("purchase or source-check authorization missing")
        if not request.request_id or not request.offer_id:
            raise SecurityDenied("request identity missing")
        goals = {(a, c): frozenset(f) for a, c, f in self.scopes}
        required = goals.get((request.agent_id, request.category))
        if required is None or not required <= request.required_features:
            raise SecurityDenied("principal/category not authorized or requirements weakened")


@dataclass(frozen=True)
class Fee:
    amount_chf: int
    exclusive_group: str = ""


@dataclass(frozen=True)
class Contract:
    offer: Offer
    fees: tuple[Fee, ...] = ()
    currency: str = "CHF"
    auto_renews: bool = False
    unsupported_clauses: tuple[str, ...] = ()
    source_id: str = "synthetic-supplier-catalogue-v1"

    def document(self):
        return packed(self).encode("utf-8")

    def case(self):
        o = self.offer
        for name in ("monthly_price_chf", "setup_fee_chf"):
            integer(getattr(o, name), name)
        integer(o.term_months, "term", 1)
        integer(o.contract_version, "contract version", 1)
        integer(o.usage_fee_cap_chf, "usage fee cap")  # None -> fail closed
        if (self.currency != "CHF" or self.auto_renews or self.unsupported_clauses
                or not self.source_id or not o.contract_id or not o.payee_account
                or not o.source_verified or not o.supplier_accepted
                or o.kind not in {"existing", "counteroffer"}):
            raise SecurityDenied("unsupported, unbounded, unaccepted or unverified contract")
        if len(self.fees) > 16:
            raise SecurityDenied("fee catalogue limit exceeded")
        exposures = [
            Exposure("fixed", o.fixed_commitment_chf(), "fixed_subscription", True, True),
            Exposure("usage", o.usage_fee_cap_chf, "usage_cap", True, False),
        ]
        exclusive = {}
        for i, fee in enumerate(self.fees):
            integer(fee.amount_chf, "contingent fee")
            key = f"fee_{i}"
            exposures.append(Exposure(key, fee.amount_chf, "contingent_fee", True, False))
            if fee.exclusive_group:
                exclusive.setdefault(fee.exclusive_group, {})[key] = 1
        integer(sum(x.amount_chf for x in exposures), "model upper bound", 1)
        rules = [Rule(members, upper=1, label=group) for group, members in exclusive.items()]
        return Case(o.offer_id, exposures, rules)


class Evidence:
    """Independent mock of an authoritative contract source, provisioned by owner."""
    def __init__(self, contracts, repository: OriginalContractRepository):
        self.contracts = dict(contracts)
        self.repository = repository

    def verified(self, offer_id):
        try:
            contract = self.contracts[offer_id]
        except KeyError:
            raise SecurityDenied("unknown offer") from None
        o = contract.offer
        sha = verify_submitted_contract(self.repository, o.contract_id,
                                        o.contract_version, contract.document())
        return contract, sha


def check_candidate(mandate, request, evidence, offer_id, now):
    mandate.check(request, now)
    contract, sha = evidence.verified(offer_id)
    violations = policy_violations(mandate.policy, request, contract.offer)
    if violations:
        raise SecurityDenied("; ".join(violations))
    try:
        amount, witness = solver_max(contract.case())
    except (ValueError, AssertionError) as exc:
        raise SecurityDenied(f"ScenarioProof: {exc}") from exc
    if amount <= 0:
        raise SecurityDenied("zero commitment outside supported catalogue")
    return contract, sha, cents(amount), witness


class Ledger:
    """Durable local SQLite model in CHF cents. It never holds client money."""
    def __init__(self, path, mandate):
        mandate.validate()
        self.path = str(path)
        with self.transaction() as conn:
            for ddl in (
                "CREATE TABLE IF NOT EXISTS mandate(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL)",
                "CREATE TABLE IF NOT EXISTS commitments(request_id TEXT PRIMARY KEY, intent TEXT NOT NULL, proof TEXT NOT NULL, contract_id TEXT NOT NULL UNIQUE, amount_cents INTEGER NOT NULL CHECK(amount_cents>0), state TEXT NOT NULL CHECK(state IN ('RESERVED','DISPATCHING','EXECUTED','UNKNOWN')))",
                "CREATE TABLE IF NOT EXISTS installments(id TEXT PRIMARY KEY, request_id TEXT NOT NULL REFERENCES commitments(request_id), amount_cents INTEGER NOT NULL CHECK(amount_cents>0))",
                "CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY, installment_id TEXT NOT NULL UNIQUE REFERENCES installments(id), amount_cents INTEGER NOT NULL CHECK(amount_cents>0))",
            ):
                conn.execute(ddl)
            row = conn.execute("SELECT body FROM mandate WHERE id=1").fetchone()
            if row is None:
                conn.execute("INSERT INTO mandate VALUES(1,?)", (packed(mandate),))
            elif row[0] != packed(mandate):
                raise SecurityDenied("existing pool mandate differs; privileged owner update required")

    @contextmanager
    def transaction(self):
        conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def current(conn):
        return Mandate.from_json(conn.execute("SELECT body FROM mandate WHERE id=1").fetchone()[0])

    @staticmethod
    def committed(conn):
        return conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM commitments").fetchone()[0]

    def owner_update(self, mandate):
        """Trusted setup operation; prior commitments are never automatically released."""
        mandate.validate()
        with self.transaction() as conn:
            old = self.current(conn)
            if mandate.mandate_id != old.mandate_id or mandate.version != old.version + 1:
                raise SecurityDenied("owner update must advance same mandate one version")
            conn.execute("UPDATE mandate SET body=? WHERE id=1", (packed(mandate),))

    def totals(self):
        with self.transaction() as conn:
            budget = cents(self.current(conn).policy.budget_chf)
            committed = self.committed(conn)
            paid = conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM payments").fetchone()[0]
            return {"budget_cents": budget, "committed_cents": committed,
                    "remaining_authority_cents": budget - committed,
                    "paid_cents": paid, "outstanding_bound_cents": committed - paid}

    def register_installment(self, installment_id, request_id, amount_cents):
        """Only callable by trusted invoice adapter; never directly by untrusted agent."""
        integer(amount_cents, "installment cents", 1)
        if not installment_id:
            raise SecurityDenied("missing installment ID")
        with self.transaction() as conn:
            old = conn.execute("SELECT request_id,amount_cents FROM installments WHERE id=?", (installment_id,)).fetchone()
            if old:
                if old != (request_id, amount_cents):
                    raise SecurityDenied("changed installment payload")
                return
            row = conn.execute("SELECT amount_cents,state FROM commitments WHERE request_id=?", (request_id,)).fetchone()
            scheduled = conn.execute("SELECT COALESCE(SUM(amount_cents),0) FROM installments WHERE request_id=?", (request_id,)).fetchone()[0]
            if not row or row[1] != "EXECUTED" or scheduled + amount_cents > row[0]:
                raise SecurityDenied("invoice exceeds or lacks executed commitment")
            conn.execute("INSERT INTO installments VALUES(?,?,?)", (installment_id, request_id, amount_cents))

    def settle(self, payment_id, installment_id, amount_cents):
        """Record a simulated payment event, not an actual transfer."""
        integer(amount_cents, "payment cents", 1)
        if not payment_id:
            raise SecurityDenied("missing payment identity")
        with self.transaction() as conn:
            old = conn.execute("SELECT installment_id,amount_cents FROM payments WHERE id=?", (payment_id,)).fetchone()
            if old:
                if old != (installment_id, amount_cents):
                    raise SecurityDenied("changed payment idempotency payload")
                return "IDEMPOTENT_RETRY"
            invoice = conn.execute("SELECT amount_cents FROM installments WHERE id=?", (installment_id,)).fetchone()
            if invoice != (amount_cents,) or conn.execute("SELECT 1 FROM payments WHERE installment_id=?", (installment_id,)).fetchone():
                raise SecurityDenied("unknown, changed or already settled installment")
            conn.execute("INSERT INTO payments VALUES(?,?,?)", (payment_id, installment_id, amount_cents))
            return "SETTLED"


class _Snapshot:
    """Read-only whole-CHF adapter to Ajay's existing SafeDeal evaluator."""
    def __init__(self, budget, accepted):
        self.budget = budget
        self.accepted = accepted

    def pool_totals(self):
        return self.budget, sum(amount for _, amount in self.accepted)

    def accepted_amounts(self):
        return self.accepted


class Navigator(SafeDeal):
    """Reuse SafeDeal.evaluate(), but selection never gains ledger write permission."""
    def __init__(self, ledger, evidence, now=None):
        self.store, self.evidence = ledger, evidence
        self.now = time.time if now is None else now
        self.offers = {key: contract.offer for key, contract in evidence.contracts.items()}

    def _exposures(self, offer, approved):
        try:
            contract, _ = self.evidence.verified(offer.offer_id)
            amount, _ = solver_max(contract.case())
        except (SecurityDenied, ValueError, AssertionError) as exc:
            raise ValueError(str(exc)) from exc
        return [Exposure("held_" + rid, amount, "fixed_subscription", True, True)
                for rid, amount in approved] + [Exposure("candidate", amount, "new_request", True, True)]

    def evaluate(self, request):
        with self.store.transaction() as conn:
            self.mandate = self.store.current(conn)
            approved = conn.execute("SELECT request_id,amount_cents FROM commitments").fetchall()
        self.policy = self.mandate.policy
        self.ledger = _Snapshot(self.policy.budget_chf, [(rid, amount // 100) for rid, amount in approved])
        evaluations = super().evaluate(request)
        for result in evaluations:
            try:
                check_candidate(self.mandate, request, self.evidence,
                                result.offer.offer_id, self.now())
            except SecurityDenied as exc:
                if str(exc) not in result.reasons:
                    result.reasons.append(str(exc))
        return evaluations

    def decide(self, request):
        raise SecurityDenied("recommendations cannot reserve; use AuthorizationService")

    def proposals(self, request):
        evaluated = self.evaluate(request)
        passing = [e for e in evaluated if e.passes]
        # Maintain original offer if it is valid. Otherwise choose the cheapest
        # compliant alternative, matching the shared AgentVow product brief.
        own = [e for e in passing if e.offer.offer_id == request.offer_id]
        alternatives = sorted((e for e in passing if e.offer.offer_id != request.offer_id),
                              key=lambda e: (e.commitment_chf, e.offer.term_months, e.offer.offer_id))
        return evaluated, own + alternatives


class AuthorizationService:
    def __init__(self, ledger, evidence, now=None):
        self.ledger, self.evidence = ledger, evidence
        self.now = time.time if now is None else now

    def authorize(self, request, offer_id):
        intent = packed({"request": request, "selected_offer_id": offer_id})
        with self.ledger.transaction() as conn:
            mandate = self.ledger.current(conn)
            contract, sha, amount, witness = check_candidate(
                mandate, request, self.evidence, offer_id, self.now())
            old = conn.execute("SELECT intent,proof FROM commitments WHERE request_id=?", (request.request_id,)).fetchone()
            if old:
                proof = json.loads(old[1])
                if old[0] != intent or proof["mandate_hash"] != digest(mandate) or proof["document_hash"] != sha:
                    raise SecurityDenied("changed idempotency payload, mandate or evidence")
                return proof
            if self.ledger.committed(conn) + amount > cents(mandate.policy.budget_chf):
                raise SecurityDenied("aggregate economic commitment exceeds owner budget")
            if conn.execute("SELECT 1 FROM commitments WHERE contract_id=?", (contract.offer.contract_id,)).fetchone():
                raise SecurityDenied("contract already committed under another request")
            proof = plain({
                "authorization_id": str(uuid.uuid4()), "reservation_id": request.request_id,
                "request": request, "offer": contract.offer, "currency": contract.currency,
                "amount_cents": amount, "document_hash": sha, "source_id": contract.source_id,
                "mandate_id": mandate.mandate_id, "mandate_version": mandate.version,
                "mandate_hash": digest(mandate), "mandate": mandate,
                "source_document": contract.document().decode("utf-8"),
                "action": "purchase", "witness": witness,
            })
            conn.execute("INSERT INTO commitments VALUES(?,?,?,?,?,'RESERVED')",
                         (request.request_id, intent, packed(proof), contract.offer.contract_id, amount))
            return proof


class ProofGateway:
    """Local exact-proof dispatch model, not a regulated payment-initiation gateway.

    A dispatch claim persists before the mock supplier call. An ambiguous outcome
    keeps the full commitment and rejects automatic retries until reconciliation.
    """
    def __init__(self, ledger, evidence, supplier: ProtectedSupplier, now=None):
        self.ledger, self.evidence, self.supplier = ledger, evidence, supplier
        self.now = time.time if now is None else now
        self._key = supplier.issue_internal_execution_key()

    def execute(self, proof, document):
        proof = json.loads(packed(proof))
        rid = proof.get("reservation_id")
        with self.ledger.transaction() as conn:
            row = conn.execute("SELECT proof,state FROM commitments WHERE request_id=?", (rid,)).fetchone()
            if row is None or row[0] != packed(proof):
                raise SecurityDenied("proof does not match exact reserved authorization")
            if row[1] != "RESERVED":
                raise SecurityDenied("replay or unresolved previous execution")
            mandate = self.ledger.current(conn)
            if digest(mandate) != proof["mandate_hash"]:
                raise SecurityDenied("owner mandate changed since authorization")
            req = dict(proof["request"])
            req["required_features"] = frozenset(req["required_features"])
            contract, sha, amount, _ = check_candidate(
                mandate, AgentRequest(**req), self.evidence, proof["offer"]["offer_id"], self.now())
            if (amount != proof["amount_cents"] or sha != proof["document_hash"]
                    or document != contract.document()
                    or self.ledger.committed(conn) > cents(mandate.policy.budget_chf)):
                raise SecurityDenied("economic terms, evidence or current pool invalid")
            conn.execute("UPDATE commitments SET state='DISPATCHING' WHERE request_id=?", (rid,))
        payload = {**proof, "request_id": rid}
        try:
            result = self.supplier.execute(payload, hmac.digest(self._key, canonical(payload), "sha256"))
            if result != "ORDER_ACCEPTED":
                raise SecurityDenied("unexpected supplier response")
        except Exception:
            with self.ledger.transaction() as conn:
                conn.execute("UPDATE commitments SET state='UNKNOWN' WHERE request_id=?", (rid,))
            raise
        with self.ledger.transaction() as conn:
            conn.execute("UPDATE commitments SET state='EXECUTED' WHERE request_id=?", (rid,))
        return result
