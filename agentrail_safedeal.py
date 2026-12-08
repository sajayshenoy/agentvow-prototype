"""AgentRail SafeDeal: find an allowed alternative when an agent's deal is not allowed.

For each request SafeDeal checks every offer in the same category against the
owner policy, computes the worst-case total commitment with ScenarioProof's
solver_max, compares it with the budget, ranks the offers that pass and
reserves the chosen one atomically in the shared ledger.

The agent's own offer is approved as it is when it passes. Otherwise the
cheapest passing offer is used, then the shorter term, then the offer id.

Synthetic examples only. No real suppliers, contracts or payments.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field, replace

from agentrail_four_security_tests import LocalEconomicLedger
from agentrail_policy import AgentRequest, Offer, OwnerPolicy, policy_violations
from agentrail_scenarioproof_audit import Case, Exposure, solver_max

# ScenarioProof error codes in plain words for the demo output.
SCENARIOPROOF_REASONS = {
    "UNVERIFIED_SOURCE": "the contract source is not verified",
    "UNBOUNDED_OR_INVALID_EXPOSURE": "the usage fees have no upper limit",
}


class CommitmentLedger(LocalEconomicLedger):
    """Thibault's ledger with a configurable budget and read access to reservations."""

    def __init__(self, db_path: str, budget_chf: int):
        super().__init__(db_path)
        with closing(self.connect()) as conn:
            conn.execute("UPDATE pool SET budget=? WHERE id=1", (budget_chf,))
            # One approved offer per purchase request. A request that is sent again,
            # even with another offer, gets the approval it already has.
            conn.execute(
                "CREATE TABLE IF NOT EXISTS request_approvals("
                "request_id TEXT PRIMARY KEY, reservation_id TEXT NOT NULL, offer_id TEXT NOT NULL, requested_offer_id TEXT NOT NULL)"
            )

    def approved_offer(self, request_id: str) -> tuple[str, str] | None:
        """The approved offer and the offer the agent asked for, or None."""
        with closing(self.connect()) as conn:
            return conn.execute(
                "SELECT offer_id, requested_offer_id FROM request_approvals WHERE request_id=?", (request_id,)
            ).fetchone()

    def reserve_for_request(self, request_id: str, offer_id: str, requested_offer_id: str, agent_id: str, amount: int) -> str:
        """Reserve the offer for the request in one transaction.

        Returns ACCEPTED, DENIED (budget too small) or EXISTING (the request already
        has an approved offer, so nothing new is reserved).
        """
        reservation_id = request_id + "/" + offer_id
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("SELECT 1 FROM request_approvals WHERE request_id=?", (request_id,)).fetchone():
                conn.commit()
                return "EXISTING"
            updated = conn.execute(
                "UPDATE pool SET reserved=reserved+? WHERE id=1 AND budget-reserved >= ?", (amount, amount)
            ).rowcount
            status = "ACCEPTED" if updated == 1 else "DENIED"
            conn.execute("INSERT OR REPLACE INTO reservations VALUES(?,?,?,?)", (reservation_id, agent_id, amount, status))
            if status == "ACCEPTED":
                conn.execute(
                    "INSERT INTO request_approvals VALUES(?,?,?,?)", (request_id, reservation_id, offer_id, requested_offer_id)
                )
            conn.commit()
            return status
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def reservation(self, reservation_id: str):
        with closing(self.connect()) as conn:
            return conn.execute(
                "SELECT agent_id, amount, status FROM reservations WHERE request_id=?", (reservation_id,)
            ).fetchone()

    def accepted_amounts(self) -> list[tuple[str, int]]:
        with closing(self.connect()) as conn:
            return conn.execute(
                "SELECT request_id, amount FROM reservations WHERE status='ACCEPTED' ORDER BY rowid"
            ).fetchall()


@dataclass(frozen=True)
class Approval:
    """The exact deal SafeDeal approved. The gateway executes only this."""
    reservation_id: str
    request: AgentRequest
    offer_id: str
    supplier: str
    payee_account: str
    contract_id: str
    contract_version: int
    monthly_price_chf: int
    term_months: int
    amount_chf: int


@dataclass
class Evaluation:
    offer: Offer
    commitment_chf: int | None
    worst_case_total_chf: int | None
    reasons: list[str] = field(default_factory=list)

    @property
    def passes(self) -> bool:
        return not self.reasons


@dataclass
class Decision:
    request: AgentRequest
    evaluations: list[Evaluation]
    approval: Approval | None
    route: str  # "as_requested", "alternative", "already_approved" or "blocked"


class SafeDeal:
    def __init__(self, policy: OwnerPolicy, ledger: CommitmentLedger, offers: dict[str, Offer]):
        self.policy = policy
        self.ledger = ledger
        self.offers = offers
        budget, _ = ledger.pool_totals()
        if budget != policy.budget_chf:
            raise ValueError("ledger budget and owner policy budget differ")

    def _exposures(self, offer: Offer, approved: list[tuple[str, int]]) -> list[Exposure]:
        """The offer as ScenarioProof exposures, next to everything already approved."""
        exposures = [
            Exposure("approved_" + rid, amount, "fixed_subscription", True, True)
            for rid, amount in approved
        ]
        exposures.append(Exposure(offer.offer_id, offer.fixed_commitment_chf(), "new_request", offer.source_verified, True))
        if offer.usage_fee_cap_chf is None or offer.usage_fee_cap_chf > 0:
            # Usage fees may or may not occur, so they are not fixed. The solver counts them in the worst case.
            exposures.append(Exposure(offer.offer_id + "_usage", offer.usage_fee_cap_chf, "usage_cap", offer.source_verified, False))
        return exposures

    def evaluate(self, request: AgentRequest) -> list[Evaluation]:
        evaluations = []
        candidates = [o for o in self.offers.values() if o.category == request.category]
        # One read of the ledger for all offers, so a reservation by another agent in the
        # middle cannot mix two states. The atomic reservation in decide() is the final check.
        approved = self.ledger.accepted_amounts()
        approved_total = sum(amount for _, amount in approved)
        for offer in candidates:
            reasons = policy_violations(self.policy, request, offer)
            commitment = worst = None
            try:
                case = Case(request.request_id + "/" + offer.offer_id, self._exposures(offer, approved), [], self.policy.budget_chf)
                worst, _ = solver_max(case)
                commitment = worst - approved_total
                if worst > self.policy.budget_chf:
                    reasons.append(f"the total commitment would be CHF {worst:,} with a budget of CHF {self.policy.budget_chf:,}")
            except ValueError as error:
                code = str(error).split(":")[0]
                reason = SCENARIOPROOF_REASONS.get(code, f"ScenarioProof rejected it with {error}")
                if reason not in reasons:
                    reasons.append(reason)
            evaluations.append(Evaluation(offer, commitment, worst, reasons))
        return evaluations

    def _approval(self, request: AgentRequest, offer: Offer, amount: int) -> Approval:
        return Approval(
            reservation_id=request.request_id + "/" + offer.offer_id,
            request=request,
            offer_id=offer.offer_id,
            supplier=offer.supplier,
            payee_account=offer.payee_account,
            contract_id=offer.contract_id,
            contract_version=offer.contract_version,
            monthly_price_chf=offer.monthly_price_chf,
            term_months=offer.term_months,
            amount_chf=amount,
        )

    def _existing(self, request: AgentRequest, evaluations: list[Evaluation]) -> Decision | None:
        """The decision a request already has. Changing it needs a new request."""
        row = self.ledger.approved_offer(request.request_id)
        if row is None:
            return None
        offer_id, requested_offer_id = row
        agent_id, amount, _ = self.ledger.reservation(request.request_id + "/" + offer_id)
        original = replace(request, offer_id=requested_offer_id, agent_id=agent_id)
        approval = self._approval(original, self.offers[offer_id], amount)
        return Decision(request, evaluations, approval, "already_approved")

    def decide(self, request: AgentRequest) -> Decision:
        existing = self._existing(request, [])
        if existing:
            return existing
        evaluations = self.evaluate(request)
        passing = [e for e in evaluations if e.passes]
        own = [e for e in passing if e.offer.offer_id == request.offer_id]
        others = sorted(
            (e for e in passing if e.offer.offer_id != request.offer_id),
            key=lambda e: (e.commitment_chf, e.offer.term_months, e.offer.offer_id),
        )
        for evaluation in own + others:
            offer = evaluation.offer
            status = self.ledger.reserve_for_request(
                request.request_id, offer.offer_id, request.offer_id, request.agent_id, evaluation.commitment_chf
            )
            if status == "EXISTING":
                # The same request was approved in parallel. Keep that approval.
                return self._existing(request, evaluations)
            if status != "ACCEPTED":
                # Another agent took the budget between the check and the reservation.
                evaluation.reasons.append("another agent reserved the budget in the meantime")
                continue
            route = "as_requested" if offer.offer_id == request.offer_id else "alternative"
            return Decision(request, evaluations, self._approval(request, offer, evaluation.commitment_chf), route)
        return Decision(request, evaluations, None, "blocked")
