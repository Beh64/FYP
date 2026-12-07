"""Boundary - Control - Entity model of SPG: the single source for the TD sequence diagrams (Figures 10 to 17), the
text printed on the outcome page, and the class and method names in the prototype.

  actor     someone or something outside SPG (a person, the merchant's server, the Simulated Acquirer)
  boundary  what an actor talks to: a screen, an HTTP API, or the gateway SPG uses to call an outside system
  control   one use case's logic; it decides, calls other controllers and reads or writes entities
  entity    persistent data and the rules of that data (a row of the ERD in TD section 6.10)

Rules the diagrams follow (and tests/test_bce.py checks in the code):
  1. An actor only talks to a boundary.
  2. A boundary talks to a controller, back to its actor, or (for screen-to-screen navigation) to another boundary;
     it never reads or writes an entity. The three outbound gateways (AcquirerGateway, WebhookGateway, EmailGateway)
     are boundaries to outside systems.
  3. A controller may call controllers and entities, and may call a gateway.
  4. An entity never calls a controller.

A message is  Msg(n, source, target, text, method, kind, seen, guard):
  n       the number drawn on the arrow
  method  "Class.method" in the prototype when the arrow is a call into SPG code, else None
  kind    call | return | self | note
  seen    True when the running prototype records that this arrow happened (it appears in the outcome page's step list)
  guard   a condition drawn above the arrow for one branch of an alternative, for example "[code correct]"
"""
from __future__ import annotations

from dataclasses import dataclass

ACTOR, BOUNDARY, CONTROL, ENTITY = "actor", "boundary", "control", "entity"


@dataclass(frozen=True)
class Msg:
    n: int
    src: str
    dst: str
    text: str
    method: str | None = None
    kind: str = "call"          # call | return | self | note
    seen: bool = True
    guard: str | None = None


def M(n, src, dst, text, method=None, kind="call", seen=True, guard=None):
    return Msg(n, src, dst, text, method, kind, seen, guard)


def R(n, src, dst, text, seen=True, guard=None):
    return Msg(n, src, dst, text, None, "return", seen, guard)


# ---------------------------------------------------------------- the classes (name -> kind, file, what it does)
LIFELINES: dict[str, tuple[str, str, str]] = {
    # actors
    "Customer": (ACTOR, "", "A shopper paying with a card or PayNow (a registered customer or a guest)"),
    "Merchant Server": (ACTOR, "api/boundary/demo_shop.py (the demo shop)", "The merchant's own server, which creates payment sessions and receives webhooks"),
    "Fraud Analyst": (ACTOR, "", "SPG staff who decide on held payments"),
    "Account Holder": (ACTOR, "", "Any signed-in user: customer, merchant, fraud analyst or administrator"),
    "Simulated Acquirer": (ACTOR, "acquirer_sim/app.py", "Stands in for the card network and the bank"),
    # boundaries
    "MerchantApi": (BOUNDARY, "api/boundary/merchant_api.py", "The signed REST API that merchants call (/v1)"),
    "CheckoutPage": (BOUNDARY, "api/boundary/checkout_page.py", "The hosted checkout screen (web/checkout.html)"),
    "CardFieldFrame": (BOUNDARY, "vault/boundary/card_field_frame.py", "The card box served by spg-vault inside the checkout (web/vault_fields.html)"),
    "StepUpPage": (BOUNDARY, "api/boundary/step_up_page.py", "The 'Confirm it's you' screen (web/checkout.html, step-up view)"),
    "OutcomePage": (BOUNDARY, "api/boundary/outcome_page.py", "The payment outcome screen (web/outcome.html)"),
    "LoginPage": (BOUNDARY, "api/boundary/login_page.py", "The staff sign-in screen with its two steps (web/login.html)"),
    "ReviewConsole": (BOUNDARY, "api/boundary/review_console.py", "The fraud analyst's review queue (web/backoffice.html)"),
    "BankingApp": (BOUNDARY, "acquirer_sim/boundary/banking_app.py", "The simulated banking app that scans a PayNow QR code (web/bankapp.html)"),
    "BankCallbackApi": (BOUNDARY, "api/boundary/bank_callback_api.py", "Receives the bank's signed PayNow callback"),
    "AcquirerGateway": (BOUNDARY, "common/boundary/acquirer_gateway.py", "SPG's connection to the Simulated Acquirer"),
    "WebhookGateway": (BOUNDARY, "worker/boundary/webhook_gateway.py", "SPG's connection to the merchant's webhook URL"),
    "EmailGateway": (BOUNDARY, "api/boundary/email_gateway.py", "SPG's connection to the mail system (the dev inbox)"),
    # controllers
    "MerchantApiController": (CONTROL, "api/controller/merchant_api_controller.py", "Checks the merchant's key, HMAC signature and timestamp"),
    "PaymentController": (CONTROL, "api/controller/payment_controller.py", "Creates sessions and moves a payment through its states (Figure 5)"),
    "FraudController": (CONTROL, "api/controller/fraud_controller.py", "Scores a payment 0 to 100 with reasons and picks the band"),
    "StepUpController": (CONTROL, "api/controller/step_up_controller.py", "Sends and checks the 6-digit step-up code"),
    "VaultController": (CONTROL, "vault/controller/vault_controller.py", "Tokenises cards and authorises with the acquirer; the only code that sees a card number"),
    "IntegrityController": (CONTROL, "api/controller/integrity_controller.py", "Signs receipts (Ed25519) and keeps the hash-chained audit log"),
    "IdentityAccessController": (CONTROL, "api/controller/identity_access_controller.py", "Staff sign-in, MFA, sessions and role checks"),
    "ReviewController": (CONTROL, "api/controller/review_controller.py", "The analyst's queue and decisions"),
    "WebhookController": (CONTROL, "worker/controller/webhook_controller.py", "Signs and delivers webhooks, with retries (runs in spg-worker)"),
    "ReconciliationController": (CONTROL, "worker/controller/reconciliation_controller.py", "Asks the acquirer for the final result of UNKNOWN payments (spg-worker)"),
    "PayNowController": (CONTROL, "api/controller/pay_now_controller.py", "Builds the PayNow QR code and handles the bank's callback"),
    # entities (ERD names, TD section 6.10)
    "Payment": (ENTITY, "common/entity/payment.py", "PAYMENT: the payment, its state and its integrity checksum"),
    "CardToken": (ENTITY, "vault/entity/card_token.py", "CARD_TOKEN: the encrypted card number and its token (vault database)"),
    "RiskAssessment": (ENTITY, "common/entity/risk_assessment.py", "RISK_ASSESSMENT: score, band and reasons"),
    "Receipt": (ENTITY, "common/entity/receipt.py", "RECEIPT: the signed receipt"),
    "AuditEvent": (ENTITY, "common/entity/audit_event.py", "AUDIT_EVENT: one link in the hash chain"),
    "ReviewCase": (ENTITY, "common/entity/review_case.py", "REVIEW_CASE: a held payment waiting for an analyst"),
    "WebhookDelivery": (ENTITY, "common/entity/webhook_delivery.py", "WEBHOOK_DELIVERY: one webhook and its delivery attempts"),
    "User": (ENTITY, "common/entity/user.py", "USER: a staff account with its Argon2id hash and TOTP secret"),
    "Session": (ENTITY, "common/entity/session.py", "SESSION: a signed-in device, or a half-finished sign-in waiting for the MFA code"),
}

TITLES = {
    10: "Create a payment session and open the checkout",
    11: "Enter card details and tokenise the card",
    12: "Confirm, score, authorise and issue the receipt (low-risk card payment)",
    13: "Step-up verification",
    14: "Sign in with MFA",
    15: "Analyst approves a held payment",
    16: "Webhook delivery and UNKNOWN reconciliation",
    17: "PayNow QR payment with signed bank callback",
}

# what each figure is about, for the TD text (requirement and use-case IDs from the PRD and URS)
ABOUT = {
    10: "A merchant creates a payment (M5, PAY-01). The request is authenticated by HMAC and repeats are answered from the "
        "Idempotency-Key. The customer then opens the checkout, where the amount is bound into a signed session token.",
    11: "The card number goes from the customer's browser straight to the vault inside an isolated frame (C5, G3, ENC-02). "
        "Only a token comes back, so neither the shop nor spg-api ever sees the number.",
    12: "A payment scored Allow (C6, G1, M9). The order is: confirm, fraud score, authorise once with the acquirer, "
        "signed receipt, audit event. The same authorise steps (11 to 20) are used after a step-up code or an analyst approval.",
    13: "A payment scored 40 to 59 (C7, G4). The customer proves it is them with a 6-digit code emailed to the checkout "
        "address. Three wrong codes or five minutes block the payment and put it in the review queue.",
    14: "Used by every account holder (C3, M2, F1, A1). Errors are generic, so an attacker cannot tell which part was wrong. "
        "Five failures lock the account for 15 minutes.",
    15: "F2 to F8. The role and an MFA-backed session are checked on the server for every request, and the decision is "
        "written to the audit log before the payment moves.",
    16: "M9 and PAY-02. Webhooks are retried with growing gaps. A payment with no acquirer reply becomes UNKNOWN and is "
        "resolved by asking the acquirer, never by paying again.",
    17: "A PayNow payment (PAY-07), offered only when the fraud band is Allow. The bank's callback is signed and checked "
        "before the payment succeeds.",
}

# ---------------------------------------------------------------- the diagrams
FIGURES: dict[int, list[Msg]] = {
    10: [
        M(1, "Merchant Server", "MerchantApi", "POST /v1/payment_sessions (HMAC, Idempotency-Key)", "MerchantApi.create_payment_session"),
        M(2, "MerchantApi", "MerchantApiController", "authenticate(request)", "MerchantApiController.authenticate"),
        M(3, "MerchantApiController", "MerchantApiController", "verify_signature(): key, HMAC, timestamp within 5 min", "MerchantApiController.verify_signature", "self"),
        R(4, "MerchantApiController", "MerchantApi", "merchant"),
        M(5, "MerchantApi", "PaymentController", "create_session(merchant, order, idempotency key)", "PaymentController.create_session"),
        M(6, "PaymentController", "Payment", "create(state CREATED, integrity MAC)", "Payment.create"),
        M(7, "PaymentController", "AuditEvent", "append(payment.created)", "AuditEvent.append"),
        R(8, "PaymentController", "MerchantApi", "session id + checkout URL"),
        R(9, "MerchantApi", "Merchant Server", "201 session id + checkout URL"),
        M(10, "Customer", "CheckoutPage", "GET /checkout/{session} (after the merchant's redirect)", "CheckoutPage.show"),
        M(11, "CheckoutPage", "PaymentController", "open_checkout(session)", "PaymentController.open_checkout"),
        M(12, "PaymentController", "Payment", "load(session): integrity MAC checked", "Payment.load"),
        R(13, "PaymentController", "CheckoutPage", "amount from the server + signed session token"),
        R(14, "CheckoutPage", "Customer", "checkout page (amount bound in signed token)"),
    ],
    11: [
        M(1, "Customer", "CardFieldFrame", "POST /tokens (card no., expiry, CVC) from the isolated frame", "CardFieldFrame.tokenise"),
        M(2, "CardFieldFrame", "VaultController", "tokenise(card)", "VaultController.tokenise"),
        M(3, "VaultController", "VaultController", "validate_card(): Luhn + test-BIN check", "VaultController.validate_card", "self"),
        M(4, "VaultController", "VaultController", "encrypt_card(): new data key, AES-256-GCM, key wrapped by master key", "VaultController.encrypt_card", "self"),
        M(5, "VaultController", "CardToken", "create(token, ciphertext, wrapped key, last 4, fingerprint)", "CardToken.create"),
        R(6, "VaultController", "CardFieldFrame", "card token + last 4 + brand (CVC kept in memory 60 s)"),
        M(7, "CardFieldFrame", "CheckoutPage", "card token (postMessage to the checkout page)", None, "call", False),
    ],
    12: [
        M(1, "Customer", "CheckoutPage", "press Pay (email, card token)", "CheckoutPage.confirm"),
        M(2, "CheckoutPage", "PaymentController", "confirm(session, card token, email)", "PaymentController.confirm"),
        M(3, "PaymentController", "VaultController", "card_info(card token)", "VaultController.card_info"),
        M(4, "VaultController", "CardToken", "load(card token)", "CardToken.load"),
        R(5, "VaultController", "PaymentController", "last 4, brand, fingerprint (never the card number)"),
        M(6, "PaymentController", "Payment", "attach_card(token, last 4, brand, email)", "Payment.attach_card"),
        M(7, "PaymentController", "FraudController", "score(amount, card history)", "FraudController.score"),
        M(8, "FraudController", "RiskAssessment", "create(score, band, reasons)", "RiskAssessment.create"),
        R(9, "FraudController", "PaymentController", "score {score} ({band}) + reasons"),
        M(10, "PaymentController", "Payment", "set_state(PROCESSING)", "Payment.set_state"),
        M(11, "PaymentController", "VaultController", "authorise(card token, amount, nonce)", "VaultController.authorise"),
        M(12, "VaultController", "CardToken", "mark_used(card token, payment)", "CardToken.mark_used"),
        M(13, "VaultController", "VaultController", "decrypt_card(): unwrap key, decrypt in memory only", "VaultController.decrypt_card", "self"),
        M(14, "VaultController", "AcquirerGateway", "authorise(card no., CVC, amount, nonce)", "AcquirerGateway.authorise"),
        M(15, "AcquirerGateway", "Simulated Acquirer", "authorisation request", None, "call", True),
        R(16, "Simulated Acquirer", "AcquirerGateway", "approved, auth code, ECDSA P-256 signature"),
        R(17, "AcquirerGateway", "VaultController", "signed reply"),
        M(18, "VaultController", "VaultController", "verify_reply(): signature + nonce, then wipe card number and CVC", "VaultController.verify_reply", "self"),
        R(19, "VaultController", "PaymentController", "approved, auth code"),
        M(20, "PaymentController", "Payment", "set_state(SUCCEEDED, auth code): integrity MAC", "Payment.set_state"),
        M(21, "PaymentController", "AuditEvent", "append(payment.succeeded): hash of previous event", "AuditEvent.append"),
        M(22, "PaymentController", "IntegrityController", "issue_receipt(payment)", "IntegrityController.issue_receipt"),
        M(23, "IntegrityController", "Receipt", "create(receipt, Ed25519 signature, key id)", "Receipt.create"),
        R(24, "PaymentController", "CheckoutPage", "payment SUCCEEDED"),
        M(25, "CheckoutPage", "OutcomePage", "redirect to the outcome page", "OutcomePage.show"),
        M(26, "OutcomePage", "PaymentController", "get_status(session)", "PaymentController.get_status"),
        R(27, "PaymentController", "OutcomePage", "state, fraud check, steps, receipt"),
        R(28, "OutcomePage", "Customer", "outcome page + signed receipt"),
    ],
    13: [
        M(1, "CheckoutPage", "PaymentController", "confirm(session, card token, email)", "PaymentController.confirm"),
        M(2, "PaymentController", "FraudController", "score(amount, card history)", "FraudController.score"),
        M(3, "FraudController", "RiskAssessment", "create(score, band, reasons)", "RiskAssessment.create"),
        R(4, "FraudController", "PaymentController", "score {score} (Step-up) + reasons"),
        M(5, "PaymentController", "Payment", "set_state(REQUIRES_ACTION)", "Payment.set_state"),
        M(6, "PaymentController", "StepUpController", "start_challenge(payment)", "StepUpController.start_challenge"),
        M(7, "StepUpController", "Payment", "store_code_hash(SHA-256, 5 min expiry)", "Payment.store_code_hash"),
        M(8, "StepUpController", "EmailGateway", "send_code(email, 6-digit code)", "EmailGateway.send_code"),
        R(9, "EmailGateway", "Customer", "email with the 6-digit code"),
        R(10, "PaymentController", "CheckoutPage", "step-up required"),
        M(11, "CheckoutPage", "StepUpPage", "show the verification screen", None, "call", False),
        R(12, "StepUpPage", "Customer", "verification screen (detection logic not shown)", False),
        M(13, "Customer", "StepUpPage", "enter the 6-digit code", "StepUpPage.verify_code"),
        M(14, "StepUpPage", "StepUpController", "verify_code(session, code)", "StepUpController.verify_code"),
        M(15, "StepUpController", "Payment", "load(session)", "Payment.load"),
        M(16, "StepUpController", "StepUpController", "compare_code(): hashed, within 5 min", "StepUpController.compare_code", "self"),
        M(17, "StepUpController", "Payment", "record_attempt(): counter + 1 (3 tries)", "Payment.record_attempt"),
        R(18, "StepUpController", "PaymentController", "code correct", True, "[code correct]"),
        M(19, "PaymentController", "Payment", "set_state(PROCESSING)", "Payment.set_state"),
        Msg(20, "PaymentController", "StepUpPage", "authorise as Figure 12, steps 11 to 20, then the outcome", None, "note", False),
        R(21, "StepUpController", "PaymentController", "code wrong 3 times, or expired", True, "[3 wrong codes, or 5 minutes passed]"),
        M(22, "PaymentController", "Payment", "set_state(BLOCKED)", "Payment.set_state"),
        M(23, "PaymentController", "ReviewCase", "create(opened for step-up failure)", "ReviewCase.create"),
        R(24, "StepUpPage", "Customer", "payment could not be verified", False),
    ],
    14: [
        M(1, "Account Holder", "LoginPage", "enter email + password", "LoginPage.submit_credentials"),
        M(2, "LoginPage", "IdentityAccessController", "sign_in(email, password)", "IdentityAccessController.sign_in"),
        M(3, "IdentityAccessController", "IdentityAccessController", "check_lockout(email): rate limit", "IdentityAccessController.check_lockout", "self"),
        M(4, "IdentityAccessController", "User", "load(email): Argon2id hash", "User.load"),
        M(5, "IdentityAccessController", "IdentityAccessController", "verify_password(hash): Argon2id", "IdentityAccessController.verify_password", "self"),
        M(6, "IdentityAccessController", "User", "record_failure(): count + 1, lock after 5", "User.record_failure"),
        R(7, "IdentityAccessController", "LoginPage", "generic error (wrong password)", True, "[password wrong]"),
        M(8, "IdentityAccessController", "Session", "create_pending(user): MFA required", "Session.create_pending", "call", True, "[password correct]"),
        R(9, "IdentityAccessController", "LoginPage", "MFA required"),
        M(10, "Account Holder", "LoginPage", "enter the 6-digit code", "LoginPage.submit_code"),
        M(11, "LoginPage", "IdentityAccessController", "verify_mfa(pending session, code)", "IdentityAccessController.verify_mfa"),
        M(12, "IdentityAccessController", "IdentityAccessController", "verify_totp(code): RFC 6238, each code once", "IdentityAccessController.verify_totp", "self"),
        M(13, "IdentityAccessController", "Session", "activate(user): new signed-in session", "Session.activate"),
        M(14, "IdentityAccessController", "AuditEvent", "append(login.success)", "AuditEvent.append"),
        R(15, "IdentityAccessController", "LoginPage", "HttpOnly cookie + role home page"),
        R(16, "LoginPage", "Account Holder", "back-office home page", False),
    ],
    15: [
        M(1, "Fraud Analyst", "ReviewConsole", "open the review queue", "ReviewConsole.open_queue"),
        M(2, "ReviewConsole", "IdentityAccessController", "require_analyst(session): ANALYST role + MFA session", "IdentityAccessController.require_analyst"),
        M(3, "ReviewConsole", "ReviewController", "list_held(status HELD)", "ReviewController.list_held"),
        M(4, "ReviewController", "ReviewCase", "find_open(HELD)", "ReviewCase.find_open"),
        M(5, "ReviewController", "Payment", "load(payment): masked card only", "Payment.load"),
        M(6, "ReviewController", "RiskAssessment", "latest(payment): score and reasons", "RiskAssessment.latest"),
        R(7, "ReviewController", "ReviewConsole", "held payments with score and reasons"),
        R(8, "ReviewConsole", "Fraud Analyst", "queue (masked card only)", False),
        M(9, "Fraud Analyst", "ReviewConsole", "Approve + written reason", "ReviewConsole.decide"),
        M(10, "ReviewConsole", "IdentityAccessController", "require_analyst(session): checked again", "IdentityAccessController.require_analyst"),
        M(11, "ReviewConsole", "ReviewController", "decide(review, APPROVE, reason)", "ReviewController.decide"),
        M(12, "ReviewController", "AuditEvent", "append(review.approve, actor, reason): written first", "AuditEvent.append"),
        M(13, "ReviewController", "ReviewCase", "record_decision(analyst, decision, reason)", "ReviewCase.record_decision"),
        M(14, "ReviewController", "PaymentController", "release_held(payment)", "PaymentController.release_held", "call", True, "[decision is APPROVE]"),
        M(15, "PaymentController", "Payment", "set_state(PROCESSING)", "Payment.set_state"),
        Msg(16, "PaymentController", "Payment", "authorise as Figure 12, steps 11 to 20: SUCCEEDED, audit event, receipt", None, "note", False),
        R(17, "ReviewController", "ReviewConsole", "case closed"),
    ],
    16: [
        M(1, "PaymentController", "WebhookDelivery", "create(payment.succeeded): queued for spg-worker", "WebhookDelivery.create"),
        M(2, "WebhookController", "WebhookDelivery", "take_job(): only one worker can take it", "WebhookDelivery.take_job", "call", True, "[spg-worker finds a pending webhook]"),
        M(3, "WebhookController", "WebhookController", "sign(): HMAC-SHA256 over timestamp + body", "WebhookController.sign", "self"),
        M(4, "WebhookController", "WebhookGateway", "post(merchant URL, body, SPG-Signature)", "WebhookGateway.post"),
        M(5, "WebhookGateway", "Merchant Server", "POST payment.succeeded (signed)", None, "call", True),
        R(6, "Merchant Server", "WebhookGateway", "200 OK"),
        R(7, "WebhookGateway", "WebhookController", "delivered"),
        M(8, "WebhookController", "WebhookDelivery", "mark_delivered()", "WebhookDelivery.mark_delivered", "call", True, "[merchant answers 200]"),
        M(9, "WebhookController", "WebhookDelivery", "schedule_retry(): 1 min, 5 min, 30 min, 2 h, 6 h", "WebhookDelivery.schedule_retry", "call", True, "[no 200: retry]"),
        M(10, "ReconciliationController", "Payment", "find_unknown(older than 1 min)", "Payment.find_unknown", "call", True, "[reconcile: a payment is UNKNOWN for more than 1 min]"),
        M(11, "ReconciliationController", "AcquirerGateway", "status(payment ref, nonce)", "AcquirerGateway.status"),
        M(12, "AcquirerGateway", "Simulated Acquirer", "status request", None, "call", True),
        R(13, "Simulated Acquirer", "AcquirerGateway", "final result + ECDSA signature"),
        R(14, "AcquirerGateway", "ReconciliationController", "signed final result"),
        M(15, "ReconciliationController", "ReconciliationController", "verify_reply(): signature + nonce", "ReconciliationController.verify_reply", "self"),
        M(16, "ReconciliationController", "PaymentController", "apply_final_result(payment, result)", "PaymentController.apply_final_result"),
        M(17, "PaymentController", "Payment", "set_state(SUCCEEDED or FAILED): never re-submitted", "Payment.set_state"),
    ],
    17: [
        M(1, "Customer", "CheckoutPage", "choose PayNow (email)", "CheckoutPage.choose_paynow"),
        M(2, "CheckoutPage", "PayNowController", "start_paynow(session, email)", "PayNowController.start_paynow"),
        M(3, "PayNowController", "FraudController", "score(amount)", "FraudController.score"),
        M(4, "FraudController", "RiskAssessment", "create(score, band, reasons)", "RiskAssessment.create"),
        R(5, "FraudController", "PayNowController", "score {score} (Allow): PayNow only when Allow"),
        M(6, "PayNowController", "PayNowController", "build_qr(): SGQR payload, CRC-16, signed reference, 10 min expiry", "PayNowController.build_qr", "self"),
        M(7, "PayNowController", "Payment", "attach_paynow(QR expiry)", "Payment.attach_paynow"),
        R(8, "PayNowController", "CheckoutPage", "QR code + countdown"),
        R(9, "CheckoutPage", "Customer", "QR code + countdown", False),
        M(10, "Customer", "BankingApp", "scan the QR code in the banking app", "BankingApp.scan"),
        M(11, "BankingApp", "BankingApp", "check CRC-16, amount, expiry", "BankingApp.check_qr", "self"),
        M(12, "Customer", "BankingApp", "confirm payment", "BankingApp.pay"),
        M(13, "BankingApp", "BankCallbackApi", "POST /callbacks/paynow {ref, amount, bank txn id} + ECDSA signature", "BankCallbackApi.receive"),
        M(14, "BankCallbackApi", "PayNowController", "handle_callback(body, signature)", "PayNowController.handle_callback"),
        M(15, "PayNowController", "PayNowController", "verify_callback(): bank signature, reference, amount, not already paid", "PayNowController.verify_callback", "self"),
        M(16, "PayNowController", "PaymentController", "complete_paynow(payment, bank txn id)", "PaymentController.complete_paynow"),
        M(17, "PaymentController", "Payment", "set_state(SUCCEEDED): integrity MAC", "Payment.set_state"),
        M(18, "PaymentController", "AuditEvent", "append(payment.succeeded)", "AuditEvent.append"),
        M(19, "PaymentController", "IntegrityController", "issue_receipt(payment)", "IntegrityController.issue_receipt"),
        M(20, "IntegrityController", "Receipt", "create(receipt, Ed25519 signature, key id)", "Receipt.create"),
        R(21, "PayNowController", "BankCallbackApi", "payment SUCCEEDED"),
        R(22, "BankCallbackApi", "BankingApp", "200 OK"),
        M(23, "CheckoutPage", "PaymentController", "get_status(session): the browser polls", "PaymentController.get_status"),
        R(24, "PaymentController", "CheckoutPage", "SUCCEEDED + receipt"),
        R(25, "CheckoutPage", "Customer", "success page", False),
    ],
}


def lifelines_of(fig: int) -> list[str]:
    """The lifelines of a figure in the order they are drawn: actors and boundaries first, then controllers, then entities."""
    seen: list[str] = []
    for m in FIGURES[fig]:
        for name in (m.src, m.dst):
            if name not in seen:
                seen.append(name)
    order = {ACTOR: 0, BOUNDARY: 1, CONTROL: 2, ENTITY: 3}
    return sorted(seen, key=lambda n: (order[LIFELINES[n][0]], seen.index(n)))


def validate() -> list[str]:
    """Problems in the model itself: unknown names, BCE rule breaks, duplicate numbers."""
    errors: list[str] = []
    for fig, msgs in FIGURES.items():
        nums = [m.n for m in msgs]
        if nums != list(range(1, len(msgs) + 1)):
            errors.append(f"Figure {fig}: message numbers are not 1..{len(msgs)}")
        for m in msgs:
            if m.src not in LIFELINES or m.dst not in LIFELINES:
                errors.append(f"Figure {fig} step {m.n}: unknown lifeline")
                continue
            a, b = LIFELINES[m.src][0], LIFELINES[m.dst][0]
            if m.kind in ("note", "return"):
                continue
            ok = (m.src == m.dst
                  or (a == ACTOR and b == BOUNDARY)
                  or (a == BOUNDARY and b in (CONTROL, ACTOR, BOUNDARY))
                  or (a == CONTROL and b in (CONTROL, ENTITY, BOUNDARY))
                  or (a == ACTOR and b == ACTOR and m.src != m.dst))
            if not ok:
                errors.append(f"Figure {fig} step {m.n}: {m.src} ({a}) -> {m.dst} ({b}) breaks the BCE rules")
    return errors


if __name__ == "__main__":
    errs = validate()
    print("\n".join(errs) or "model OK")
    for f, ms in FIGURES.items():
        print(f, len(ms), "messages,", len(lifelines_of(f)), "lifelines")
