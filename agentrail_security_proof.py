"""AgentRail security laboratory: three execution-control models.

Educational LOCAL SIMULATION, not real bank, Canton/Daml integration or a security audit.

Threat model: attacker fully controls an AI agent's instructions and application code,
including its available outbound calls, but not separate protected execution services,
credential stores, signer processes, banks, or OS isolation.

Install: pip install cryptography
Run: python agentrail_security_proof.py
"""
from __future__ import annotations
import json
import secrets
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


@dataclass(frozen=True)
class Intent:
    amount_chf: int
    beneficiary: str
    nonce: str
    account: str = "company-a"

    def payload(self):
        return {"account": self.account, "amount_chf": self.amount_chf,
                "beneficiary": self.beneficiary, "nonce": self.nonce}


class MockBank:
    """One synthetic account. verify access credential; optional 3-of-5 signed payment intent."""
    def __init__(self, required_approvals=0, verifying_keys=None):
        self._bank_access_token = secrets.token_hex(24)
        self.required_approvals = required_approvals
        self.verifying_keys = verifying_keys or {}
        self.payments = []
        self.seen_nonces = set()

    def issue_test_credential_to_authorized_client(self):
        return self._bank_access_token

    def pay(self, presented_token: str | None, intent: Intent, approvals=()):
        if not presented_token or not secrets.compare_digest(
                presented_token, self._bank_access_token):
            return False, "DENIED: no valid bank execution credential"
        if intent.amount_chf <= 0 or not intent.beneficiary:
            return False, "DENIED: invalid payment"
        if intent.nonce in self.seen_nonces:
            return False, "DENIED: replay/duplicate logical payment"
        if self.required_approvals:
            verified_signers = set()
            for signer_id, signature in approvals:
                if signer_id in verified_signers or signer_id not in self.verifying_keys:
                    continue
                try:
                    self.verifying_keys[signer_id].verify(signature, canonical(intent.payload()))
                except InvalidSignature:
                    continue
                verified_signers.add(signer_id)
            if len(verified_signers) < self.required_approvals:
                return False, f"DENIED: {len(verified_signers)} valid approvals, require {self.required_approvals}"
        self.seen_nonces.add(intent.nonce)
        self.payments.append(intent)
        return True, "ACCEPTED by mock bank"


class MockAgentRail:
    """Privileged execution engine; agent is given only a request interface, never bank token."""
    def __init__(self, bank: MockBank, bank_token: str, cap_chf=100):
        self.bank = bank
        self._bank_token = bank_token
        self.cap_chf = cap_chf
        self.already_committed = 0
        self.allowed_beneficiaries = {"approved-cloud"}
        self.seen_requests = set()

    def request_payment(self, intent: Intent):
        if intent.nonce in self.seen_requests:
            return False, "DENIED by AgentRail: duplicate request"
        if intent.amount_chf <= 0 or intent.beneficiary not in self.allowed_beneficiaries:
            return False, "DENIED by AgentRail: policy"
        if self.already_committed + intent.amount_chf > self.cap_chf:
            return False, "DENIED by AgentRail: budget"
        # LOCAL demo only: real system needs atomic durable reservation BEFORE bank call,
        # unknown-status reconciliation, separate processes, network egress controls.
        self.seen_requests.add(intent.nonce)
        self.already_committed += intent.amount_chf
        result = self.bank.pay(self._bank_token, intent)
        # Do NOT simply release committed funds on uncertain bank/network outcomes.
        return result


class FiveIndependentSignersDemo:
    """Five distinct keys. Keys are co-located HERE for demo; deploy separate trust domains."""
    def __init__(self):
        self.keys = {f"reviewer-{i}": Ed25519PrivateKey.generate() for i in range(1, 6)}
        self.public = {name: key.public_key() for name, key in self.keys.items()}

    def approvals(self, intent: Intent, names: list[str]):
        return [(name, self.keys[name].sign(canonical(intent.payload()))) for name in names]


def run_case(name: str, condition: bool, description: str):
    assert condition, f"FAIL {name}: {description}"
    print(f"PASS | {name:<26} | {description}")


def main():
    print("\n=== Model A: agent owns a bank payment credential ===")
    bank_a = MockBank()
    agent_owned_credential = bank_a.issue_test_credential_to_authorized_client()
    # AgentRail's nominal cap is CHF 100. Attacker skips it entirely.
    ok, reason = bank_a.pay(agent_owned_credential, Intent(900, "unapproved-beneficiary", "a-1"))
    run_case("A: direct bypass", ok, "CHF 900 payment SUCCEEDS while AgentRail nominal limit is CHF 100")

    print("\n=== Model B: only a protected execution engine owns bank credentials ===")
    bank_b = MockBank()
    privileged_token = bank_b.issue_test_credential_to_authorized_client()
    rail = MockAgentRail(bank_b, privileged_token, cap_chf=100)
    agent_has_no_bank_token = None
    ok, reason = bank_b.pay(agent_has_no_bank_token, Intent(900, "unapproved-beneficiary", "b-1"))
    run_case("B: bypass denied", not ok, reason)
    ok, reason = rail.request_payment(Intent(900, "approved-cloud", "b-2"))
    run_case("B: over-limit denied", not ok, reason)
    ok, reason = rail.request_payment(Intent(40, "unapproved-beneficiary", "b-3"))
    run_case("B: payee denied", not ok, reason)
    intent = Intent(40, "approved-cloud", "b-4")
    ok, reason = rail.request_payment(intent)
    run_case("B: authorized payment", ok, reason)
    ok, reason = rail.request_payment(intent)
    run_case("B: duplicate denied", not ok, reason)

    print("\n=== Model C: bank/settlement engine itself requires signed 3-of-5 approvals ===")
    signers = FiveIndependentSignersDemo()
    bank_c = MockBank(required_approvals=3, verifying_keys=signers.public)
    # Unlike B, attacker HAS the bank access credential in this case.
    exposed_credential = bank_c.issue_test_credential_to_authorized_client()
    original = Intent(80, "approved-cloud", "c-1")
    ok, reason = bank_c.pay(exposed_credential, original)
    run_case("C: credential alone denied", not ok, reason)
    approvals2 = signers.approvals(original, ["reviewer-1", "reviewer-2"])
    ok, reason = bank_c.pay(exposed_credential, original, approvals2)
    run_case("C: 2-of-5 denied", not ok, reason)
    approvals3 = signers.approvals(original, ["reviewer-1", "reviewer-2", "reviewer-3"])
    mutated = Intent(900, "approved-cloud", "c-1")
    ok, reason = bank_c.pay(exposed_credential, mutated, approvals3)
    run_case("C: tampered amount denied", not ok, reason)
    altered_payee = Intent(80, "attacker-payee", "c-1")
    ok, reason = bank_c.pay(exposed_credential, altered_payee, approvals3)
    run_case("C: changed payee denied", not ok, reason)
    ok, reason = bank_c.pay(exposed_credential, original, approvals3)
    run_case("C: 3-of-5 accepted", ok, reason)
    ok, reason = bank_c.pay(exposed_credential, original, approvals3)
    run_case("C: replay denied", not ok, reason)

    print("\n=== Control: a third-party bank that IGNORES the approval proof ===")
    bank_unprotected = MockBank(required_approvals=0)
    token = bank_unprotected.issue_test_credential_to_authorized_client()
    ok, reason = bank_unprotected.pay(token, Intent(900, "attacker-payee", "u-1"), approvals=())
    run_case("C: off-system bypass", ok, "direct payment SUCCEEDS if external bank ignores Canton/AgentRail proof")

    print("\nAll checks passed. This proves behavior only for the modeled assumptions; NOT security of a real deployment.")


if __name__ == "__main__":
    main()
