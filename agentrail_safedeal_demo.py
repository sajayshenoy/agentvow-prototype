"""AgentVow SafeDeal demo with a shared budget for two agents.

Run it from this folder with one of these.
  python agentrail_safedeal_demo.py           the CHF 10,000 cloud and market data example
  python agentrail_safedeal_demo.py cparts    the CHF 6,000 C-parts purchasing example
  python agentrail_safedeal_demo.py FILE      any other offers file in the same format
It uses a temporary ledger database.
Synthetic examples only. Supplier names, prices and contracts are made up.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from agentrail_bound_gateway import BoundGateway, terms_of
from agentrail_four_security_tests import OriginalContractRepository, ProtectedSupplier, SecurityDenied
from agentrail_policy import load_scenario, policy_violations
from agentrail_safedeal import CommitmentLedger, SafeDeal

HERE = Path(__file__).resolve().parent
SCENARIOS = {
    "cloud": HERE / "safedeal_offers.json",
    "cparts": HERE / "safedeal_offers_cparts.json",
}


def chf(amount):
    return "-" if amount is None else f"CHF {amount:,}"


def sentence(text):
    return text[0].upper() + text[1:] + "."


def show_decision(decision, trigger=None):
    request = decision.request
    needs = " and ".join(sorted(request.required_features))
    print()
    if trigger:
        print(trigger)
    print(f"{request.agent_id} asks for the offer {request.offer_id} in {request.category} and needs {needs}.")
    for e in decision.evaluations:
        chosen = decision.approval is not None and e.offer.offer_id == decision.approval.offer_id
        mark = "approved" if chosen else ("passes" if e.passes else "rejected")
        own = "  (the agent's choice)" if e.offer.offer_id == request.offer_id else ""
        print(f"  {mark:9} {e.offer.offer_id:22} {chf(e.commitment_chf):>11}{own}")
        for reason in e.reasons:
            print(f"            {sentence(reason)}")
    if decision.approval:
        a = decision.approval
        how = "as requested" if decision.route == "as_requested" else "as an alternative"
        print(f"  SafeDeal approves {a.offer_id} {how}, which is {a.supplier} at CHF {a.monthly_price_chf} a month "
              f"for {a.term_months} months, so {chf(a.amount_chf)} in total.")
    else:
        print("  SafeDeal finds no allowed offer, so the request is blocked.")


# Short error texts from agentrail_four_security_tests in full words for the output.
SUPPLIER_MESSAGES = {
    "replayed purchase": "the supplier already executed this order",
    "invalid/changed authorization": "the order differs from what the gateway signed",
    "no authorization signature": "the order has no signature from the gateway",
}


def attempt(label, action):
    try:
        action()
        print(f"  {label} goes through and the supplier accepts the order.")
    except SecurityDenied as error:
        print(f"  {label} is blocked because {SUPPLIER_MESSAGES.get(str(error), str(error))}.")


def blocking_only_baseline(policy, requests, offers):
    """A basic policy engine that checks the agent's own offer and blocks it if it fails."""
    spent = 0
    met = 0
    for request in requests:
        offer = offers[request.offer_id]
        reasons = policy_violations(policy, request, offer)
        cost = offer.fixed_commitment_chf()
        if spent + cost > policy.budget_chf:
            reasons.append("it is over the budget")
        if reasons:
            print(f"  {request.agent_id} is blocked because {' and '.join(reasons)}, so someone has to follow up by hand.")
        else:
            spent += cost
            met += 1
            print(f"  {request.agent_id} gets {offer.offer_id} approved for {chf(cost)}.")
    return met, spent


def scenario_path(name=None):
    if name is None:
        return SCENARIOS["cloud"]
    return SCENARIOS.get(name, Path(name))


def main(name=None):
    path = scenario_path(name)
    policy, requests, offers = load_scenario(path)
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    triggers = {r["request_id"]: r.get("trigger") for r in raw["requests"]}
    if raw.get("title"):
        print(raw["title"])
    with tempfile.TemporaryDirectory(prefix="agentrail_safedeal_") as tmp:
        ledger = CommitmentLedger(os.path.join(tmp, "ledger.db"), policy.budget_chf)
        repo = OriginalContractRepository()
        for offer in offers.values():
            if offer.source_verified:
                repo.publish(offer.contract_id, offer.contract_version, offer.contract_text())
        supplier = ProtectedSupplier()
        gateway = BoundGateway(supplier, repo, ledger, policy, offers)
        safedeal = SafeDeal(policy, ledger, offers)

        print(f"The owner allows a shared budget of {chf(policy.budget_chf)}, contracts of at most "
              f"{policy.max_term_months} months, approved suppliers only and no unlimited usage fees.")

        decisions = [safedeal.decide(request) for request in requests]
        for decision in decisions:
            show_decision(decision, triggers.get(decision.request.request_id))

        budget, reserved = ledger.pool_totals()
        print(f"\nThe shared budget now has {chf(reserved)} committed and {chf(budget - reserved)} free.")

        print("\nThe agents execute the approved deals through the gateway.")
        approvals = [d.approval for d in decisions if d.approval]
        for approval in approvals:
            document = offers[approval.offer_id].contract_text()
            attempt(f"{approval.request.agent_id} executing {approval.offer_id}",
                    lambda a=approval, doc=document: gateway.execute_approved(a, terms_of(a), doc))

        print("\nAn agent then tries to change an approved deal.")
        a = approvals[0]
        doc = offers[a.offer_id].contract_text()
        attempt("Changing the payee to another account",
                lambda: gateway.execute_approved(a, {**terms_of(a), "payee_account": "CH00-9999-UNKNOWN"}, doc))
        asked_term = offers[a.request.offer_id].term_months
        longer = asked_term if asked_term != a.term_months else a.term_months + 6
        attempt(f"Changing the term to {longer} months",
                lambda: gateway.execute_approved(a, {**terms_of(a), "term_months": longer}, doc))
        attempt("Sending the same approved deal a second time",
                lambda: gateway.execute_approved(a, terms_of(a), doc))
        unapproved = next((o for o in offers.values() if o.category == a.request.category
                           and o.supplier not in policy.allowed_suppliers), None)
        if unapproved:
            forged = type(a)(**{**a.__dict__, "reservation_id": f"{a.request.request_id}/{unapproved.offer_id}",
                                "offer_id": unapproved.offer_id, "supplier": unapproved.supplier,
                                "payee_account": unapproved.payee_account, "contract_id": unapproved.contract_id,
                                "contract_version": unapproved.contract_version,
                                "monthly_price_chf": unapproved.monthly_price_chf,
                                "amount_chf": unapproved.fixed_commitment_chf()})
            attempt(f"A forged approval for the unapproved supplier {unapproved.supplier}",
                    lambda: gateway.execute_approved(forged, terms_of(forged), unapproved.contract_text()))

        print("\nA policy engine that can only block handles the same two requests like this.")
        met, spent = blocking_only_baseline(policy, requests, offers)
        print(f"\nBlocking only meets {met} of {len(requests)} needs with {chf(spent)} committed, while AgentVow "
              f"with SafeDeal meets {len(approvals)} of {len(requests)} needs with {chf(reserved)} committed.")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
