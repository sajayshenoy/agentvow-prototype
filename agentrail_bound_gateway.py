"""AgentRail execution control for SafeDeal approvals.

Extends SecuredGateway from agentrail_four_security_tests. An approved deal is
executed only if all of these hold, each checked independently of SafeDeal:
  - the approval matches the trusted offer catalogue exactly,
  - the approved amount is the full commitment of that offer,
  - the owner policy still allows the offer,
  - the shared ledger holds an accepted reservation for exactly this amount,
  - the terms the agent submits match the approval field by field,
  - the contract document matches the verified original.
The supplier endpoint then checks the signature and refuses replays.

Synthetic examples only. Same model assumptions as SecuredGateway.
"""
from __future__ import annotations

import hmac

from agentrail_four_security_tests import (
    OriginalContractRepository, ProtectedSupplier, SecuredGateway, SecurityDenied, canonical,
    verify_submitted_contract,
)
from agentrail_policy import Offer, OwnerPolicy, policy_violations
from agentrail_safedeal import Approval, CommitmentLedger

BOUND_FIELDS = ("supplier", "payee_account", "contract_id", "contract_version", "monthly_price_chf", "term_months", "amount_chf")


class BoundGateway(SecuredGateway):
    def __init__(self, supplier: ProtectedSupplier, repo: OriginalContractRepository,
                 ledger: CommitmentLedger, policy: OwnerPolicy, offers: dict[str, Offer]):
        super().__init__(supplier, repo)
        self._ledger = ledger
        self._policy = policy
        self._offers = offers

    def execute_approved(self, approval: Approval, submitted_terms: dict, agent_document: bytes) -> str:
        offer = self._offers.get(approval.offer_id)
        if offer is None:
            raise SecurityDenied("the approval refers to an unknown offer")
        catalogue = {
            "supplier": offer.supplier, "payee_account": offer.payee_account, "contract_id": offer.contract_id,
            "contract_version": offer.contract_version, "monthly_price_chf": offer.monthly_price_chf,
            "term_months": offer.term_months,
        }
        for name, value in catalogue.items():
            if getattr(approval, name) != value:
                raise SecurityDenied(f"the approval does not match the offer catalogue for {name}")

        # The amount comes from the catalogue, never from the approval. Otherwise a small
        # reservation could be paired with a large contract.
        if offer.usage_fee_cap_chf is None:
            raise SecurityDenied("the offer has no upper limit on usage fees")
        if approval.amount_chf != offer.fixed_commitment_chf() + offer.usage_fee_cap_chf:
            raise SecurityDenied("the approved amount differs from the full commitment of the offer")

        violations = policy_violations(self._policy, approval.request, offer)
        if violations:
            raise SecurityDenied("the owner policy does not allow it, as " + " and ".join(violations))

        reservation = self._ledger.reservation(approval.reservation_id)
        if reservation != (approval.request.agent_id, approval.amount_chf, "ACCEPTED"):
            raise SecurityDenied("the shared ledger has no matching accepted reservation")

        for name in BOUND_FIELDS:
            if submitted_terms.get(name) != getattr(approval, name):
                raise SecurityDenied(f"the submitted {name} differs from the approved deal")

        doc_hash = verify_submitted_contract(self._repo, approval.contract_id, approval.contract_version, agent_document)
        payload = {name: getattr(approval, name) for name in BOUND_FIELDS}
        payload.update({"doc_hash": doc_hash, "request_id": approval.reservation_id})
        signature = hmac.digest(self._supplier_key, canonical(payload), "sha256")
        return self._supplier.execute(payload, signature)


def terms_of(approval: Approval) -> dict:
    """The terms an honest agent submits for an approval."""
    return {name: getattr(approval, name) for name in BOUND_FIELDS}
