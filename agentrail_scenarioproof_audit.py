#!/usr/bin/env python3
"""AgentRail ScenarioProof - reproducible falsification-oriented technical audit.
Synthetic examples ONLY. No bank integrations, no agent sandbox, no legal proof.
Dependencies: numpy, scipy >= 1.9 (for scipy.optimize.milp).
Run: python agentrail_scenarioproof_audit.py
Outputs: scenarioproof_audit_results.json and .csv in this script folder
"""
from __future__ import annotations
from dataclasses import dataclass
from itertools import product
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import csv, hashlib, json, os, random, sqlite3, tempfile, time
import numpy as np
from scipy.optimize import Bounds, LinearConstraint, milp

OUT = Path(__file__).resolve().parent
BUDGET = 10000

@dataclass(frozen=True)
class Rule:
    # coeffs: linear inequality lower <= sum(coeff * binary_variable) <= upper
    coeffs: dict[str, int]
    lower: float = -np.inf
    upper: float = np.inf
    label: str = ''

@dataclass(frozen=True)
class Exposure:
    identifier: str
    amount_chf: int | None
    contract_type: str
    source_verified: bool = True
    fixed: bool = False

@dataclass
class Case:
    name: str
    exposures: list[Exposure]
    rules: list[Rule]
    budget_chf: int = BUDGET
    note: str = ''


def validate(case: Case):
    names=[x.identifier for x in case.exposures]
    if len(names)!=len(set(names)):
        raise ValueError('Duplicate exposure ID')
    for x in case.exposures:
        if not x.source_verified:
            raise ValueError('UNVERIFIED_SOURCE: ' + x.identifier)
        if x.amount_chf is None or not isinstance(x.amount_chf,int) or x.amount_chf<0:
            raise ValueError('UNBOUNDED_OR_INVALID_EXPOSURE: ' + x.identifier)
        if x.contract_type not in {'fixed_subscription','alternative_supplier','contingent_fee','usage_cap','new_request'}:
            raise ValueError('UNSUPPORTED_CONTRACT_TYPE')
    for rule in case.rules:
        if any(name not in names for name in rule.coeffs):
            raise ValueError('UNKNOWN_EXPOSURE_REFERENCE: '+rule.label)
    if case.budget_chf <0: raise ValueError('INVALID_BUDGET')


def meets_rules(case:Case, assignment:dict[str,int])->bool:
    for x in case.exposures:
        if x.fixed and assignment[x.identifier] != 1: return False
    for r in case.rules:
        val=sum(v*assignment[k] for k,v in r.coeffs.items())
        if val < r.lower -1e-9 or val > r.upper +1e-9: return False
    return True


def brute_max(case:Case):
    validate(case)
    if len(case.exposures)>20: raise ValueError('brute force >20 unsafe')
    maxval=None; witness=None; feasible_count=0
    for bits in product((0,1),repeat=len(case.exposures)):
        assign=dict(zip((x.identifier for x in case.exposures),bits))
        if meets_rules(case,assign):
            feasible_count+=1
            value=sum(x.amount_chf*assign[x.identifier] for x in case.exposures)
            if maxval is None or value>maxval:
                maxval=value;witness=assign
    if maxval is None: raise ValueError('INCONSISTENT_CONTRACT_RULES')
    return maxval,witness,feasible_count


def solver_max(case:Case):
    validate(case)
    n=len(case.exposures)
    names=[x.identifier for x in case.exposures]
    lower=np.array([1. if x.fixed else 0. for x in case.exposures],dtype=float)
    upper=np.ones(n)
    mat=[]; left=[]; right=[]
    for r in case.rules:
        mat.append([float(r.coeffs.get(k,0)) for k in names]);left.append(r.lower);right.append(r.upper)
    constraints=[LinearConstraint(np.array(mat),np.array(left),np.array(right))] if mat else []
    c=np.array([-float(x.amount_chf) for x in case.exposures])
    res=milp(c,integrality=np.ones(n),bounds=Bounds(lower,upper),constraints=constraints, options={'mip_rel_gap':0.0,'time_limit':20.0})
    if res.status!=0 or res.x is None or res.mip_gap>1e-10:
        raise ValueError('SOLVER_NOT_PROVEN_OPTIMAL: '+res.message)
    witness=dict(zip(names,(int(round(v)) for v in res.x)))
    if not meets_rules(case,witness): raise AssertionError('INFEASIBLE_SOLVER_WITNESS')
    cost=sum(x.amount_chf*witness[x.identifier] for x in case.exposures)
    if abs(cost+res.fun)>1e-5:raise AssertionError('SOLVER_OBJECTIVE_MISMATCH')
    return cost,witness


def case_build(name, a=7000,b=7000,support=2000, fixed=0,exclusive=True, verified=True, extra_fixed=0, budget=BUDGET):
    xs=[Exposure('cloud_A',a,'alternative_supplier',verified),Exposure('cloud_B',b,'alternative_supplier',verified),
        Exposure('support_if_cloud',support,'contingent_fee',True)]
    if fixed:xs.append(Exposure('fixed_subscription',fixed,'fixed_subscription',True,True))
    if extra_fixed:xs.append(Exposure('extra_fixed',extra_fixed,'usage_cap',True,True))
    rules=[Rule({'support_if_cloud':1,'cloud_A':-1,'cloud_B':-1},upper=0,label='support only if a cloud activated')]
    if exclusive:rules.append(Rule({'cloud_A':1,'cloud_B':1},upper=1,label='contractually enforced exclusive alternatives'))
    return Case(name,xs,rules,budget,'A and B exclusion requires independently verified signed single umbrella option')


def fixed_case(name, amounts, budget=BUDGET):
    return Case(name,[Exposure('fixed_'+str(i),int(v),'fixed_subscription',True,True) for i,v in enumerate(amounts)],[],budget)


def cohort():
    return [
        fixed_case('independent_fees_under_budget',[6000,3000]),
        fixed_case('independent_fees_over_budget',[6000,5000]),
        case_build('signed_exclusive_cloud_A_or_B',support=2000),
        case_build('exclusive_plus_setup',a=7000,b=5000,support=2000,fixed=1000),
        case_build('exclusive_plus_excess_fixed',extra_fixed=2000),
        case_build('unproven_exclusivity',exclusive=False),
        case_build('low_alternative',a=4300,b=7200,support=2500),
        case_build('expensive_contingency',a=6000,b=6500,support=4000),
        case_build('no_support',a=9000,b=7500,support=0),
        case_build('fixed_plus_independent_no_options',a=5000,b=3000,support=0,fixed=1000,exclusive=False),
        case_build('exclusivity_unverified_source',verified=False),
        Case('uncapped_usage', [Exposure('usage',None,'usage_cap',True,True)],[],BUDGET)
    ]


def random_check(count=150, seed=20261027):
    rnd=random.Random(seed)
    checked=0
    for j in range(count):
        n=rnd.randint(3,11)
        xs=[Exposure('e'+str(k),rnd.randrange(0,3001),'contingent_fee',True,rnd.random()<0.15) for k in range(n)]
        rules=[]
        for k in range(rnd.randint(0,n//2)):
            p,q=rnd.sample(range(n),2)
            rules.append(Rule({'e'+str(p):1,'e'+str(q):1},upper=1,label='verified exclusivity'))
        for k in range(rnd.randint(0,n//3)):
            p,q=rnd.sample(range(n),2)
            rules.append(Rule({'e'+str(p):1,'e'+str(q):-1},upper=0,label='dependency'))
        c=Case('random_'+str(j),xs,rules)
        try:
            brute,wit,_=brute_max(c)
        except ValueError as e:
            if str(e)=='INCONSISTENT_CONTRACT_RULES':continue
            raise
        solver,_=solver_max(c)
        if brute!=solver:raise AssertionError('MISMATCH random case '+str(j))
        checked+=1
    return checked


def atomic_reservation_test(base=9000,budget=BUDGET,n=24,each=150):
    path=tempfile.mktemp(prefix='agentrail_audit_',suffix='.db')
    try:
        conn=sqlite3.connect(path)
        conn.execute('PRAGMA journal_mode=WAL')
        conn.execute('CREATE TABLE account(id INTEGER PRIMARY KEY, budget INTEGER, committed INTEGER)')
        conn.execute('INSERT INTO account VALUES(1,?,?)',(budget,base))
        conn.execute('CREATE TABLE req(id TEXT PRIMARY KEY, amount INTEGER, decision TEXT)')
        conn.commit();conn.close()
        def worker(i):
            for retry in range(12):
                c=sqlite3.connect(path,timeout=5)
                try:
                    c.execute('BEGIN IMMEDIATE')
                    previous=c.execute('SELECT decision,amount FROM req WHERE id=?',(str(i),)).fetchone()
                    if previous:
                        c.commit();return previous[0]
                    b,used=c.execute('SELECT budget,committed FROM account WHERE id=1').fetchone()
                    ok=(used+each<=b)
                    if ok:c.execute('UPDATE account SET committed=committed+? WHERE id=1',(each,))
                    decision='ALLOW' if ok else 'DENY'
                    c.execute('INSERT INTO req VALUES(?,?,?)',(str(i),each,decision))
                    c.commit();return decision
                except sqlite3.OperationalError as e:
                    c.rollback()
                    if 'locked' in str(e).lower():time.sleep(0.001*(retry+1));continue
                    raise
                finally:c.close()
            raise RuntimeError('DATABASE_LOCK_STARVATION')
        with ThreadPoolExecutor(max_workers=16) as pool:
            decisions=list(pool.map(worker,range(n)))
        c=sqlite3.connect(path)
        recorded=c.execute('SELECT budget,committed FROM account').fetchone()
        count=c.execute("SELECT count(*) FROM req WHERE decision='ALLOW'").fetchone()[0]
        c.close()
        assert recorded[1]<=recorded[0]
        assert count == (budget-base)//each
        assert decisions.count('ALLOW')==count
        assert worker(0)==decisions[0] # idempotent same ID
        return {'requests':n,'allowed':count,'denied':n-count,'max_committed_chf':recorded[1],'budget_chf':recorded[0]}
    finally:
        for p in (path,path+'-wal',path+'-shm'):
            if os.path.exists(p):os.remove(p)


def large_solver_stress(pairs=30):
    xs=[];rules=[]
    for i in range(pairs):
        a='alternative_A_'+str(i);b='alternative_B_'+str(i)
        xs.extend([Exposure(a,300+i,'alternative_supplier'),Exposure(b,290+i,'alternative_supplier')])
        rules.append(Rule({a:1,b:1},upper=1,label='verified mutually exclusive umbrella choice'))
    c=Case('sixty_binary_exposures',xs,rules,budget_chf=10000)
    start=time.perf_counter()
    result,witness=solver_max(c)
    elapsed=round((time.perf_counter()-start)*1000,2)
    assert result==sum(300+i for i in range(pairs))
    return {'binary_exposures':len(xs),'constraints':len(rules),'optimal_worst_chf':result,'solver_ms_one_local_run':elapsed,
            'fully_exhaustive_enumeration':False,'solver_reported_optimum':True}


def run():
    rows=[];passing=0;safe_improvements=0
    for c in cohort():
        try:
            worst,witness,num_states=brute_max(c)
            optimum,solver_witness=solver_max(c)
            assert worst==optimum
            assert meets_rules(c,solver_witness)
            naive=sum(x.amount_chf for x in c.exposures)
            # Three comparisons: independent-sum, optimized custom OPA+ledger+contract, ScenarioProof
            naive_decision='ALLOW' if naive<=c.budget_chf else 'DENY'
            strong_decision='ALLOW' if worst<=c.budget_chf else 'DENY'
            agentrail_decision=strong_decision
            safe_improvements+=(naive_decision=='DENY' and agentrail_decision=='ALLOW')
            passing+=1
            rows.append({'case':c.name,'status':'VALID','states_examined':2**len(c.exposures),'feasible_states':num_states,
                'worst_chf':worst,'budget_chf':c.budget_chf,'naive_sum_chf':naive,
                'baseline_simple':naive_decision,'baseline_strong':strong_decision,'agentrail':agentrail_decision,
                'advantage_vs_simple':int(naive_decision=='DENY' and agentrail_decision=='ALLOW'),
                'advantage_vs_strong':0,'solver_witness':json.dumps(solver_witness,sort_keys=True)})
        except ValueError as e:
            if str(e).startswith(('UNVERIFIED_SOURCE','UNBOUNDED_OR_INVALID_EXPOSURE')):
                passing+=1
                rows.append({'case':c.name,'status':'FAIL_CLOSED','reason':str(e), 'baseline_simple':'DENY','baseline_strong':'DENY','agentrail':'DENY','advantage_vs_simple':0,'advantage_vs_strong':0})
            else:raise
    assert passing==len(cohort())
    random_count=random_check()
    atom=atomic_reservation_test()
    stress=large_solver_stress()
    result={
        'audit_scope':'local synthetic formalized binary-exposure scenarios; no vendor product APIs tested',
        'validation':'exhaustive enumeration for each small scenario vs independently implemented MILP optimum',
        'cases':len(rows),'cases_passed':passing,
        'safe_extra_acceptances_vs_conservative':safe_improvements,
        'safe_extra_acceptances_vs_strong_optimized_baseline':0,
        'random_crosscheck_verified':random_count,
        'large_solver_stress':stress,
        'atomic_test':atom,
        'limitations':['no semantic completeness proof for legal contracts','no verifiable supplier exclusivity unless external system guarantees it',
                       'no production bank/payment execution or multi-host distributed database','strong baseline given equal constraints is mathematically equivalent',
                       'no measurements of integration time, performance, real customer willingness to pay or deployed competitor solutions']}
    OUT.joinpath('scenarioproof_audit_results.json').write_text(json.dumps({'summary':result,'cases':rows},indent=2,ensure_ascii=False))
    fields=['case','status','states_examined','feasible_states','worst_chf','budget_chf','naive_sum_chf','baseline_simple','baseline_strong','agentrail','advantage_vs_simple','advantage_vs_strong','reason','solver_witness']
    with OUT.joinpath('scenarioproof_audit_results.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
    print(json.dumps(result,ensure_ascii=False,indent=2))
    for r in rows:print(r['case'],r['status'],r.get('worst_chf'),r['agentrail'],r.get('advantage_vs_simple'))
    return result

if __name__=='__main__':run()
