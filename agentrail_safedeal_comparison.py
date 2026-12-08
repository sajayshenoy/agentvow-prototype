"""Compare a blocking-only policy engine with SafeDeal on synthetic C-parts requests.

Run it from this folder.
  python agentrail_safedeal_comparison.py                   100 rounds with seed 42
  python agentrail_safedeal_comparison.py --seed 7 --rounds 500

Each round has a fresh CHF 6,000 budget, a fresh temporary ledger and two requests
from safedeal_offers_cparts.json. One is for cleaning supplies (Agent-A) and one is
for protective gloves (Agent-B). The agent picks its offer at random from all offers
in its category, including offers that break the rules. The order of the two
requests is also random. The same seed always gives the same numbers.

What is counted, per engine and summed over all requests.
  needs met        requests that got an approved offer
  blocked          requests left for manual follow-up
  CHF committed    the sum of the approved commitments
  unsafe approvals approved offers that SafeDeal's own check would reject because the
                   contract source is not verified, the counteroffer is not accepted
                   by the supplier, or a required feature is missing
SafeDeal also reports how many approvals were the agent's own offer and how many were
an alternative, and the average CHF saved per alternative compared with the agent's own
offer. That average uses only alternatives where the agent's own offer had a finite
cost, so no unlimited usage fees. A negative number means the alternative cost more.
Unsafe approvals also count SafeDeal approvals, so a bug in SafeDeal would show up.

policy_violations already covers missing features and unaccepted counteroffers, so the
blocking-only engine can only make an unsafe approval through an unverified source.
It does not check that, so it can approve the offer safehands-promo.

Synthetic examples only. Supplier names, prices and contracts are made up.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import tempfile
from pathlib import Path

from agentrail_bound_gateway import BoundGateway, terms_of
from agentrail_four_security_tests import OriginalContractRepository, ProtectedSupplier, SecurityDenied
from agentrail_policy import AgentRequest, load_scenario, policy_violations
from agentrail_safedeal import CommitmentLedger, SafeDeal

HERE = Path(__file__).resolve().parent
SCENARIO = HERE / "safedeal_offers_cparts.json"
RESULTS = HERE / "comparison_results.json"
DEFAULT_SEED = 42
DEFAULT_ROUNDS = 100


def chf(amount):
    return f"CHF {amount:,}"


def safedeal_rejection_reasons(request, offer):
    """The reasons SafeDeal's own check would reject an offer that blocking-only may let through."""
    reasons = []
    if not offer.source_verified:
        reasons.append("unverified_source")
    if offer.kind == "counteroffer" and not offer.supplier_accepted:
        reasons.append("unaccepted_counteroffer")
    if request.required_features - offer.features:
        reasons.append("missing_feature")
    return reasons


def count_unsafe(unsafe_reasons, reasons):
    for reason in reasons:
        unsafe_reasons[reason] = unsafe_reasons.get(reason, 0) + 1


def new_totals():
    return {
        "needs_met": 0,
        "blocked": 0,
        "chf_committed": 0,
        "unsafe_approvals": 0,
        "unsafe_by_reason": {},
    }


def blocking_only(policy, requests, offers, totals):
    """Mirrors blocking_only_baseline in agentrail_safedeal_demo.py, without printing.

    It checks the agent's own offer with policy_violations and the budget against
    what this engine has already committed in the round. It returns the round numbers.
    """
    spent = 0
    met = 0
    for request in requests:
        offer = offers[request.offer_id]
        reasons = policy_violations(policy, request, offer)
        cost = offer.fixed_commitment_chf()
        if spent + cost > policy.budget_chf:
            reasons.append("it is over the budget")
        if reasons:
            totals["blocked"] += 1
            continue
        spent += cost
        met += 1
        totals["needs_met"] += 1
        unsafe = safedeal_rejection_reasons(request, offer)
        if unsafe:
            totals["unsafe_approvals"] += 1
            count_unsafe(totals["unsafe_by_reason"], unsafe)
    totals["chf_committed"] += spent
    return met, spent


def safedeal_round(policy, requests, offers, tmp, round_no, totals, extra):
    """Runs the requests through SafeDeal and executes each approval through the gateway."""
    ledger = CommitmentLedger(os.path.join(tmp, f"ledger{round_no}.db"), policy.budget_chf)
    repo = OriginalContractRepository()
    for offer in offers.values():
        if offer.source_verified:
            repo.publish(offer.contract_id, offer.contract_version, offer.contract_text())
    gateway = BoundGateway(ProtectedSupplier(), repo, ledger, policy, offers)
    safedeal = SafeDeal(policy, ledger, offers)
    met = 0
    for request in requests:
        decision = safedeal.decide(request)
        approval = decision.approval
        if approval is None:
            totals["blocked"] += 1
            continue
        met += 1
        totals["needs_met"] += 1
        offer = offers[approval.offer_id]
        unsafe = safedeal_rejection_reasons(request, offer)
        if unsafe:
            totals["unsafe_approvals"] += 1
            count_unsafe(totals["unsafe_by_reason"], unsafe)
        try:
            gateway.execute_approved(approval, terms_of(approval), offer.contract_text())
            extra["executions_succeeded"] += 1
        except SecurityDenied:
            extra["executions_denied"] += 1
        if decision.route == "as_requested":
            extra["own_offer_approvals"] += 1
        else:
            extra["alternative_approvals"] += 1
            own = offers[request.offer_id]
            if own.usage_fee_cap_chf is not None:
                own_cost = own.fixed_commitment_chf() + own.usage_fee_cap_chf
                extra["saved_chf_total"] += own_cost - approval.amount_chf
                extra["alternatives_with_finite_own"] += 1
    _, committed = ledger.pool_totals()
    totals["chf_committed"] += committed
    return met, committed


def run_comparison(seed=DEFAULT_SEED, rounds=DEFAULT_ROUNDS):
    """Runs the comparison and returns the numbers. It writes no files."""
    policy, template, offers = load_scenario(SCENARIO)
    by_category = {}
    for offer in offers.values():
        by_category.setdefault(offer.category, []).append(offer.offer_id)
    rng = random.Random(seed)
    blocking = new_totals()
    safe = new_totals()
    extra = {
        "executions_succeeded": 0, "executions_denied": 0,
        "own_offer_approvals": 0, "alternative_approvals": 0,
        "alternatives_with_finite_own": 0, "saved_chf_total": 0,
    }
    per_round = []
    with tempfile.TemporaryDirectory(prefix="agentrail_comparison_") as tmp:
        for n in range(1, rounds + 1):
            requests = [
                AgentRequest(f"R{n:03d}-{'AB'[i]}", t.agent_id, t.category, t.required_features,
                             rng.choice(by_category[t.category]))
                for i, t in enumerate(template)
            ]
            rng.shuffle(requests)
            b_met, b_spent = blocking_only(policy, requests, offers, blocking)
            s_met, s_spent = safedeal_round(policy, requests, offers, tmp, n, safe, extra)
            per_round.append({
                "round": n,
                "requests": [[r.request_id, r.offer_id] for r in requests],
                "blocking_only": {"needs_met": b_met, "chf_committed": b_spent},
                "safedeal": {"needs_met": s_met, "chf_committed": s_spent},
            })
    alternatives = extra["alternatives_with_finite_own"]
    safe.update({
        "own_offer_approvals": extra["own_offer_approvals"],
        "alternative_approvals": extra["alternative_approvals"],
        "gateway_executions_succeeded": extra["executions_succeeded"],
        "gateway_executions_denied": extra["executions_denied"],
        "alternatives_with_finite_own_cost": alternatives,
        "average_chf_saved_per_alternative": round(extra["saved_chf_total"] / alternatives, 2) if alternatives else None,
    })
    return {
        "seed": seed,
        "rounds": rounds,
        "requests": rounds * len(template),
        "budget_chf_per_round": policy.budget_chf,
        "blocking_only": blocking,
        "safedeal": safe,
        "per_round": per_round,
    }


def summary(results):
    b, s = results["blocking_only"], results["safedeal"]
    total = results["requests"]
    lines = [
        f"The comparison ran {total} synthetic requests in {results['rounds']} rounds with the seed {results['seed']}.",
        f"Each round had a fresh budget of {chf(results['budget_chf_per_round'])} and two requests, and each agent picked its offer at random.",
        f"Blocking only met {b['needs_met']} of {total} needs, left {b['blocked']} requests for manual follow-up and committed {chf(b['chf_committed'])}.",
        f"It made {b['unsafe_approvals']} unsafe approvals.",
        f"SafeDeal met {s['needs_met']} of {total} needs, left {s['blocked']} requests for manual follow-up and committed {chf(s['chf_committed'])}.",
        f"It made {s['unsafe_approvals']} unsafe approvals.",
        f"{s['own_offer_approvals']} SafeDeal approvals were the agent's own offer and {s['alternative_approvals']} were an alternative.",
        f"{s['gateway_executions_succeeded']} of {s['needs_met']} approved deals were executed through the gateway.",
    ]
    saved = s["average_chf_saved_per_alternative"]
    if saved is None:
        lines.append("No alternative could be compared with an agent's own offer that had a finite cost.")
    else:
        word = "saved" if saved >= 0 else "cost more, on average by"
        lines.append(f"An alternative {word} {chf(abs(saved))} compared with the agent's own offer, "
                     f"over the {s['alternatives_with_finite_own_cost']} alternatives where that offer had a finite cost.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Compare blocking-only with SafeDeal on synthetic C-parts requests.")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    args = parser.parse_args(argv)
    results = run_comparison(args.seed, args.rounds)
    print(summary(results))
    RESULTS.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"The numbers are in {RESULTS.name}.")


if __name__ == "__main__":
    main()
