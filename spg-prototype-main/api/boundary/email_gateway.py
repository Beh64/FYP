"""EmailGateway: SPG's connection to the mail system (tech doc 6.3). In the prototype the mail system is the
development mail catcher: queued mail appears on the /dev/inbox page (see common/mail_outbox.py).

An outbound boundary: it words the message and hands it to the mail system, using the caller's connection so the
mail is queued in the same transaction as the payment change. It reads and writes no entity."""
from __future__ import annotations

from common import config, mail_outbox


class EmailGateway:
    @staticmethod
    def send_code(c, to: str, code: str) -> None:
        """send_code(email, 6-digit code). Marked sent at once: nothing waits for the worker."""
        mail_outbox.queue(c, to, "Your SPG verification code",
                          f"Your verification code is {code}. It works for {config.STEPUP_MINUTES} minutes. "
                          "If you did not try to pay, ignore this email.", sent=True)

    @staticmethod
    def send_receipt(c, to: str | None, receipt: dict) -> None:
        """Queue the receipt; spg-worker marks queued mail as sent."""
        mail_outbox.queue(c, to, f"Your receipt from {receipt['merchant']}",
                          f"Thank you. You paid S${receipt['amount_cents'] / 100:.2f} to {receipt['merchant']} "
                          f"(order {receipt['order_ref']}) with {receipt['paid_with']}. Receipt {receipt['receipt_id']}.")
