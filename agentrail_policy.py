"""AgentRail shared policy layer: the owner's rules for agent purchases.

Used twice on purpose. SafeDeal uses it to filter offers, and the execution
gateway checks the same rules again before anything is paid, so a bug or a
forged approval in SafeDeal cannot get past the owner's rules.

Synthetic examples only. Amounts are whole CHF, like ScenarioProof.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class OwnerPolicy:
    budget_chf: int
    max_term_months: int
    allowed_suppliers: frozenset[str]
    allow_unbounded_fees: bool = False


@dataclass(frozen=True)
class AgentRequest:
    """What an agent wants to buy, and the offer it picked itself."""
    request_id: str
    agent_id: str
    category: str
    required_features: frozenset[str]
    offer_id: str


@dataclass(frozen=True)
class Offer:
    offer_id: str
    supplier: str
    payee_account: str
    product: str
    category: str
    features: frozenset[str]
    monthly_price_chf: int
    term_months: int
    setup_fee_chf: int = 0
    # Maximum usage fees over the whole term. None means the contract has no cap.
    usage_fee_cap_chf: int | None = 0
    contract_id: str = ""
    contract_version: int = 1
    kind: str = "existing"  # "existing" or "counteroffer"
    supplier_accepted: bool = True
    source_verified: bool = True

    def fixed_commitment_chf(self) -> int:
        return self.monthly_price_chf * self.term_months + self.setup_fee_chf

    def contract_text(self) -> bytes:
        """Stand-in for the signed contract document held by the supplier."""
        return (
            f"{self.contract_id} v{self.contract_version}: {self.product} from {self.supplier}, "
            f"CHF {self.monthly_price_chf} per month for {self.term_months} months, "
            f"setup CHF {self.setup_fee_chf}, usage cap {self.usage_fee_cap_chf}, "
            f"payee {self.payee_account}"
        ).encode("utf-8")


def policy_violations(policy: OwnerPolicy, request: AgentRequest, offer: Offer) -> list[str]:
    """Every reason this offer may not be used for this request. Empty means allowed."""
    reasons = []
    if offer.category != request.category:
        reasons.append(f"the offer is for {offer.category} and the agent needs {request.category}")
    missing = sorted(request.required_features - offer.features)
    if missing:
        reasons.append(f"it does not meet the requirements because {' and '.join(missing)} is missing")
    if offer.supplier not in policy.allowed_suppliers:
        reasons.append(f"the supplier {offer.supplier} is not approved")
    if offer.term_months > policy.max_term_months:
        reasons.append(f"the term of {offer.term_months} months is over the {policy.max_term_months} month limit")
    if offer.usage_fee_cap_chf is None and not policy.allow_unbounded_fees:
        reasons.append("the usage fees have no upper limit")
    if offer.kind == "counteroffer" and not offer.supplier_accepted:
        reasons.append("the supplier has not accepted the counteroffer yet")
    return reasons


def load_scenario(path: str | Path):
    """Read the owner policy, the agent requests and all offers from one json file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    p = data["policy"]
    policy = OwnerPolicy(
        budget_chf=p["budget_chf"],
        max_term_months=p["max_term_months"],
        allowed_suppliers=frozenset(p["allowed_suppliers"]),
        allow_unbounded_fees=p.get("allow_unbounded_fees", False),
    )
    requests = [
        AgentRequest(r["request_id"], r["agent_id"], r["category"], frozenset(r["required_features"]), r["offer_id"])
        for r in data["requests"]
    ]
    offers = {}
    for o in data["offers"]:
        o = dict(o)
        o["features"] = frozenset(o["features"])
        offers[o["offer_id"]] = Offer(**o)
    return policy, requests, offers
