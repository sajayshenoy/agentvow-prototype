"""AgentRail Economic Effect Firewall: illustrative executable invariants.

Standard-library proof of concept only: no real bank access, NLP, HSM, legal
interpretation, FX, derivative pricing, or persistent transaction log.
Run: python agentrail_effect_firewall_poc.py
"""
from __future__ import annotations
from dataclasses import dataclass
from decimal import Decimal
from threading import Lock, Thread
from typing import FrozenSet, Optional
import unittest

D = Decimal

class Denied(Exception): pass

@dataclass(frozen=True)
class Capability:
    actions: FrozenSet[str]
    vendors: FrozenSet[str]
    expiry_epoch: int

@dataclass
class Agent:
    cap: Capability
    uncommitted: Decimal

class EconomicLedger:
    """Single consistency domain; delegation transfers, not duplicates budget."""
    def __init__(self, total_budget: str, root_cap: Capability):
        self.total = D(total_budget)
        self.lock = Lock()
        self.agents = {'root': Agent(root_cap, self.total)}
        self.committed = D('0')
        self.decisions: dict[str, tuple[tuple, str]] = {}
        self.position_notional = D('0')
        self.position_limit = D('2000')

    def invariant(self):
        return self.total == self.committed + sum((a.uncommitted for a in self.agents.values()), D(0)) and all(a.uncommitted >= 0 for a in self.agents.values())

    def delegate(self, parent: str, child: str, amount: str, cap: Capability, now: int):
        amt = D(amount)
        with self.lock:
            if child in self.agents or amt <= 0:
                raise Denied('invalid child or amount')
            a = self.agents[parent]
            if now >= a.cap.expiry_epoch or cap.expiry_epoch > a.cap.expiry_epoch or not cap.actions <= a.cap.actions or not cap.vendors <= a.cap.vendors:
                raise Denied('delegation escalation')
            if amt > a.uncommitted:
                raise Denied('insufficient uncommitted budget')
            a.uncommitted -= amt
            self.agents[child] = Agent(cap, amt)
            assert self.invariant()

    def authorize(self, agent: str, action: str, vendor: str, ceiling: Optional[str], action_id: str, now: int, evidence_verified: bool, state_fresh: bool = True):
        """Ceiling is a verified, contractual upper bound in common accounting units.
        If absent, unknown or unbounded effect must not be automatically approved.
        """
        with self.lock:
            if agent not in self.agents: raise Denied('unknown principal')
            a = self.agents[agent]
            if action not in a.cap.actions or vendor not in a.cap.vendors or now >= a.cap.expiry_epoch:
                raise Denied('insufficient authority')
            if not evidence_verified or not state_fresh or ceiling is None:
                raise Denied('unverified, stale or unbounded economic effect')
            cost = D(ceiling)
            if not cost.is_finite() or cost < 0: raise Denied('invalid economic bound')
            payload = (agent,action,vendor,str(cost))
            if action_id in self.decisions:
                old_payload, result = self.decisions[action_id]
                if old_payload != payload: raise Denied('idempotency-key changed payload')
                return result
            if cost > a.uncommitted: raise Denied('aggregate budget exceeded')
            a.uncommitted -= cost
            self.committed += cost
            self.decisions[action_id] = (payload, 'RESERVED')
            assert self.invariant()
            return 'RESERVED'

    def trade(self, agent: str, vendor: str, amount: str, action_id: str, now: int, verified_market_snapshot: bool, finite_worst_case: bool):
        value = D(amount)
        with self.lock:
            a = self.agents[agent]
            if 'trade' not in a.cap.actions or vendor not in a.cap.vendors or now >= a.cap.expiry_epoch:
                raise Denied('no trading authority')
            if not verified_market_snapshot or not finite_worst_case or value <= 0:
                raise Denied('unknown or unbounded market effect')
            if action_id in self.decisions:
                payload, result = self.decisions[action_id]
                if payload != (agent,'trade',vendor,str(value)):
                    raise Denied('id collision')
                return result
            if self.position_notional + value > self.position_limit or value > a.uncommitted:
                raise Denied('portfolio limit or budget')
            self.position_notional += value
            a.uncommitted -= value
            self.committed += value
            self.decisions[action_id] = ((agent,'trade',vendor,str(value)), 'RESERVED')
            assert self.invariant()
            return 'RESERVED'

def contract_upper_bound(monthly: str, months: int, early_exit_fee: str, setup: str, auto_renews_without_cap: bool) -> Optional[Decimal]:
    """Illustrative cancellation choice: either full term or k months + exit fee.
    Requires trusted interpretation of ALL contract economic clauses.
    Does not cover usage pricing, tax, indemnity or liability clauses.
    """
    if auto_renews_without_cap or months <= 0: return None
    m, fee, s = D(monthly), D(early_exit_fee), D(setup)
    if min(m,fee,s) < 0: return None
    return s + max([m * months] + [m * k + fee for k in range(months)])

CAP = Capability(frozenset({'payment','contract','trade'}), frozenset({'cloud','broker'}), 100)

class Checks(unittest.TestCase):
    def test_contract_future_obligations_not_just_first_payment(self):
        # 12 x 700, 1500 termination fee, 200 setup; max is 200+11*700+1500=9400
        self.assertEqual(contract_upper_bound('700',12,'1500','200',False), D('9400'))
        l = EconomicLedger('10000', CAP)
        self.assertEqual(l.authorize('root','contract','cloud','9400','c1',1,True), 'RESERVED')
        with self.assertRaises(Denied): l.authorize('root','payment','cloud','700','p2',1,True)

    def test_unbounded_auto_renewal_fail_closed(self):
        self.assertIsNone(contract_upper_bound('500',12,'200','100',True))
        with self.assertRaises(Denied): EconomicLedger('100000',CAP).authorize('root','contract','cloud',None,'c1',1,True)

    def test_unknown_evidence_fail_closed(self):
        with self.assertRaises(Denied): EconomicLedger('10000',CAP).authorize('root','contract','cloud','500','c1',1,False)

    def test_stale_risk_input_fail_closed(self):
        with self.assertRaises(Denied): EconomicLedger('10000',CAP).authorize('root','payment','cloud','500','c1',1,True,False)

    def test_agent_delegation_cannot_escalate_actions(self):
        l = EconomicLedger('10000',CAP)
        with self.assertRaises(Denied): l.delegate('root','a','1000',Capability(frozenset({'wire_anywhere'}),frozenset({'cloud'}),50),1)

    def test_agent_delegation_cannot_escalate_vendor_or_duration(self):
        l = EconomicLedger('10000',CAP)
        with self.assertRaises(Denied): l.delegate('root','a','1000',Capability(frozenset({'payment'}),frozenset({'unknown'}),50),1)
        with self.assertRaises(Denied): l.delegate('root','a','1000',Capability(frozenset({'payment'}),frozenset({'cloud'}),150),1)

    def test_delegation_transfers_budget_and_prevents_multiplication(self):
        l = EconomicLedger('10000',CAP)
        l.delegate('root','a','6000',Capability(frozenset({'payment'}),frozenset({'cloud'}),50),1)
        l.delegate('a','b','4000',Capability(frozenset({'payment'}),frozenset({'cloud'}),30),1)
        self.assertEqual((l.agents['root'].uncommitted,l.agents['a'].uncommitted,l.agents['b'].uncommitted), (D('4000'),D('2000'),D('4000')))
        with self.assertRaises(Denied): l.authorize('a','payment','cloud','3000','pay',1,True)
        self.assertTrue(l.invariant())

    def test_concurrent_spending_is_bounded(self):
        l = EconomicLedger('100',CAP)
        successes = []
        def attempt(i):
            try:
                l.authorize('root','payment','cloud','10',f'run-{i}',1,True)
                successes.append(i)
            except Denied: pass
        ts = [Thread(target=attempt, args=(i,)) for i in range(80)]
        for t in ts: t.start()
        for t in ts: t.join()
        self.assertEqual(len(successes),10)
        self.assertEqual(l.committed,D('100'))
        self.assertTrue(l.invariant())

    def test_replay_no_double_reservation(self):
        l=EconomicLedger('100',CAP)
        self.assertEqual(l.authorize('root','payment','cloud','40','same',1,True),'RESERVED')
        self.assertEqual(l.authorize('root','payment','cloud','40','same',1,True),'RESERVED')
        self.assertEqual(l.committed,D('40'))
        with self.assertRaises(Denied): l.authorize('root','payment','cloud','80','same',1,True)

    def test_trades_share_position_limit(self):
        l=EconomicLedger('10000',CAP)
        l.trade('root','broker','1500','order1',1,True,True)
        with self.assertRaises(Denied): l.trade('root','broker','800','order2',1,True,True)
        self.assertEqual(l.position_notional,D('1500'))

    def test_unbounded_derivative_effect_rejected(self):
        with self.assertRaises(Denied): EconomicLedger('10000',CAP).trade('root','broker','100','short-call',1,True,False)

    def test_scope_expiration_rejected(self):
        with self.assertRaises(Denied): EconomicLedger('10000',CAP).authorize('root','payment','cloud','1','x',100,True)

if __name__ == '__main__':
    unittest.main(verbosity=2)
