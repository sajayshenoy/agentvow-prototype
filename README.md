# AgentVow prototype

AgentVow checks the purchases that AI agents want to make against a company's rules and a shared budget before an order is placed. This is the prototype for our seminar paper in the FinTech & InsurTech seminar at the University of Zurich (Group 12, autumn 2026).

Everything here is simulated. The suppliers, offers, contracts and stock alerts are made up, and no real payments, bank access or supplier systems are involved.

The file names start with `agentrail` because AgentRail was the working title of the project.

## Files

- `agentrail_policy.py` holds the owner's rules, the purchase requests and the offers.
- `agentrail_safedeal.py` is SafeDeal. When a rule blocks an order, it looks for an allowed offer in the same category that still meets the agent's needs.
- `agentrail_bound_gateway.py` executes only the exact deal that was approved and blocks changes and repeats.
- `agentrail_safedeal_demo.py` runs the demo with two stock agents and one shared budget, for cloud services or C-parts.
- `agentrail_safedeal_comparison.py` compares SafeDeal with a policy engine that can only block, on random C-parts requests.
- `agentrail_integration.py` connects SafeDeal to a separate authorization service with a persistent SQLite ledger and a gateway that checks the stored approval. `agentrail_integration_demo.py` runs the same scenarios through this path.
- `agentrail_scenarioproof_audit.py` checks the worst-case cost of a contract against an exhaustive search.
- `agentrail_safedeal_tests.py`, `test_agentrail_integration.py`, `agentrail_four_security_tests.py` and `agentrail_effect_firewall_poc.py` contain the 90 tests. `agentrail_security_proof.py` is an older security lab and needs the `cryptography` package.
- The `.json`, `.csv` and `.txt` files are the offers and saved outputs.

## Running it

You need Python 3.10 or newer.

```
python -m pip install -r requirements.txt
python agentrail_safedeal_demo.py cparts
python agentrail_safedeal_comparison.py
python agentrail_integration_demo.py cparts
python -m unittest test_agentrail_integration agentrail_safedeal_tests agentrail_four_security_tests agentrail_effect_firewall_poc -v
```

The comparison runs 100 rounds with two requests each and the seed 42. You can change this with `--seed` and `--rounds`.

## Results

In the C-parts demo the owner allows a shared budget of CHF 6,000, contracts of at most 6 months and approved suppliers only. Both agents first pick an offer that breaks a rule. SafeDeal approves Reinag for CHF 1,500 and SafeHands standard gloves for CHF 4,200, so both needs are met and CHF 300 of the budget stays free. The gateway then blocks a changed payee, a changed contract term, a second execution and a forged approval.

On 200 random C-parts requests, SafeDeal met 189 needs and left 11 for manual follow-up. A policy engine that can only block met 105 and left 95. The blocking engine also approved 19 offers whose contract source was not verified, and SafeDeal approved none.

## Limits

This is a teaching prototype and has not been through a security audit. It has no real customer identities, bank access, supplier data or contract parsing, and all parts run in one process. A supplier that accepts orders through a channel outside the gateway, such as email, is not checked. We have not compared it with real vendor systems.

## Team

Group 12, University of Zurich. The architecture, ledger, gateway and integration are by [Thibo28](https://github.com/Thibo28). SafeDeal, the demos and the comparison are by [sajayshenoy](https://github.com/sajayshenoy).
