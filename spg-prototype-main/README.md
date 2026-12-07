# SPG prototype: Secure Online Payment Gateway (FYP-26-S4-35)

A small, runnable version of our payment gateway that follows the team's *Preliminary Technical Documentation* (TD).
Its routes, states, headers, event names and the order of every step are taken from the TD's sequence diagrams
(Figures 10 to 17) and its state machine (Figure 5). The code is organised as the **Boundary / Control / Entity classes
those diagrams name**, with the same names (`PaymentController`, `CardFieldFrame`, ...). Each payment's outcome page
lists what happened using the **number and text printed on the matching arrow of those diagrams**, so the demo can be
checked against the figures line by line, and each arrow can be found in the code
([table below](#how-the-code-follows-the-technical-documentation-boundary-control-entity)).

It is not the final product (no React/Vite, PostgreSQL, Redis, Nginx or Docker yet; see
[How this differs from the technical documentation](#how-this-differs-from-the-technical-documentation)).
No real money and no real cards: the acquirer and the bank are simulators we wrote, and only the test cards below work.

**Repository:** [github.com/Beh64/FYP](https://github.com/Beh64/FYP), in the `spg-prototype-main/` folder
· [Version history](#version-history)

## Contents

- [Run it](#run-it)
- [The services](#the-services)
- [How a payment works](#how-a-payment-works)
- [Test cards](#test-cards)
- [Demo script](#demo-script-about-10-minutes)
- [Names: the TD and the prototype](#names-the-td-and-the-prototype)
- [How the code follows the technical documentation (Boundary, Control, Entity)](#how-the-code-follows-the-technical-documentation-boundary-control-entity)
- [Security features](#what-each-security-feature-is-and-where-it-is)
- [How this differs from the technical documentation](#how-this-differs-from-the-technical-documentation)
- [Working on the code](#working-on-the-code)
- [Version history](#version-history)

## Run it

You need **Git** and **Python 3.11 or newer** (check with `python --version`; on Mac/Linux it may be `python3`).
It works from any folder: all commands below are run from inside the `spg-prototype-main` folder, wherever you cloned it.

### 1. Get the code (once)

```bash
git clone https://github.com/Beh64/FYP.git
cd FYP/spg-prototype-main
```

No Git? On the [repository page](https://github.com/Beh64/FYP) choose **Code → Download ZIP**, unzip it and open a
terminal in the `spg-prototype-main` folder. (You won't get updates with `git pull` this way.)

### 2. Set up and start

**Windows (PowerShell or Command Prompt)**

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python run.py
```

**Mac / Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run.py
```

**Common mac fix**
```brew install python@3.12
rm -rf .venv
/opt/homebrew/bin/python3.12 -m venv .venv    # on an Intel Mac: /usr/local/bin/python3.12
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run.py
```

The first two lines are only needed once. Next time, just `cd` into the folder and run the last line.

Then open http://127.0.0.1:8000 in your browser. Press Ctrl+C in the terminal to stop.

The terminal also prints the **fraud analyst sign-in** (email `analyst@spg.example`, a random password made on first
run). The back office asks for a 6-digit code as well: open http://127.0.0.1:8000/dev/authenticator (the stand-in for a
phone's authenticator app) or scan the QR code on that page with a real authenticator app. Emails (receipts and
step-up codes) land in http://127.0.0.1:8000/dev/inbox, the stand-in for a mailbox.

### 3. Run the tests

- Windows: `.venv\Scripts\python -m pytest -q`
- Mac / Linux: `.venv/bin/python -m pytest -q`

### Good to know

- Keys (including the analyst's generated password and authenticator secret) are created on first run in `keys/`
  and the databases in `data/`. Each person gets their own. Both folders are in `.gitignore`: **never commit
  them**. Delete both folders to start again with new keys. A `data/` folder from an older version is moved aside
  automatically (`spg.db.before-v2-...`) because the states and tables changed.
- Settings (environment variables, all optional):

  | Variable | Default | What it does |
  |---|---|---|
  | `SPG_DEMO_MODE` | `1` | `0` turns off the security panel, the "attacker" buttons, the data reset, the virtual authenticator and the dev inbox: they answer 404 and disappear from `/docs` |
  | `SPG_COOKIE_SECURE` | `0` | `1` marks the sign-in cookie `Secure` (use when served over HTTPS; browsers refuse a Secure cookie on plain http) |
  | `SPG_ACQUIRER_TIMEOUT` | `10` | Seconds SPG waits for the acquirer before a payment becomes UNKNOWN (tech doc 6.7) |
  | `SPG_UNKNOWN_AFTER` | `60` | Seconds an UNKNOWN payment waits before spg-worker asks the acquirer for the final result (tech doc: "UNKNOWN > 1 min") |
  | `SPG_WEBHOOK_BACKOFF` | `60,300,1800,7200,21600` | Seconds to wait before each webhook retry: 1 m, 5 m, 30 m, 2 h, 6 h |
  | `SPG_HELD_HOURS` | `24` | How long an analyst has to decide a held payment before it expires |
  | `SPG_SWEEP_SECONDS` | `30` | How often the sweeper looks for payments that stopped moving |
  | `SPG_WORKER_POLL` | `0.5` | How often spg-worker looks for jobs |

- Ports 8000, 8001 and 8002 must be free. If one is taken, set a different one before running, for example
  `$env:SPG_API_PORT="9000"` then run as usual (PowerShell), or `SPG_API_PORT=9000 .venv/bin/python run.py` (Mac/Linux).
  Also `SPG_VAULT_PORT`, `SPG_ACQUIRER_PORT`.
- Getting updates from the team: `git pull`, then rerun the pip install line if `requirements.txt` changed.

## The services

| Service | Port | Job | Sees card numbers? |
|---|---|---|---|
| `api/` spg-api | 8000 | Merchant API, hosted checkout, Fraud Engine, review queue, receipts, audit log, staff sign-in, demo shop | **No**, only tokens |
| `vault/` spg-vault | 8001 | Card-field iframe, Key Manager, encrypts cards, asks the acquirer, verifies its signature | Yes, in memory only |
| `acquirer_sim/` Simulated Acquirer + Simulated Bank (PayNow) | 8002 | Approves or declines card payments with a signed reply; the PayNow banking-app page at `/app` | Yes (it plays the acquirer) |
| `worker/` spg-worker | none | Signed webhooks with retries, email, reconciling UNKNOWN payments | No |

Every service is organised in the same three layers, as in the TD's sequence diagrams (the rules are in
[the section below](#how-the-code-follows-the-technical-documentation-boundary-control-entity) and checked by `tests/test_bce.py`):

| Layer | What it may do | Folders |
|---|---|---|
| **Boundary** | What an actor talks to: one screen or one API per class (its HTTP routes), or a gateway for an outbound call. Calls controllers. Never touches the database or an entity | `api/boundary/`, `vault/boundary/`, `worker/boundary/`, `acquirer_sim/boundary/`, `common/boundary/` |
| **Controller** | One use case's logic. Calls other controllers and entities, and may use a gateway. Knows nothing of HTTP (it raises `common.errors.fail`) | `api/controller/`, `vault/controller/`, `worker/controller/` |
| **Entity** | A table of the TD's entity relationship diagram: all of its SQL and the rules of its data (the state machine, the integrity MAC, the hash chain). Never calls a controller | `common/entity/`, `vault/entity/` |

| Folder / file | What's in it |
|---|---|
| `api/app.py` | Wiring only: the app, the sweeper thread, security headers, the error format, static pages, and the boundary routers |
| `api/boundary/` | `MerchantApi`, `CheckoutPage`, `StepUpPage`, `OutcomePage`, `LoginPage`, `ReviewConsole`, `BankCallbackApi`, `EmailGateway`. Also the demo-only modules `demo_shop.py`, `security_panel.py`, `dev_tools.py` and `internal_api.py` (not in the diagrams; plain routers with no class) |
| `api/controller/` | `MerchantApiController`, `PaymentController`, `FraudController`, `StepUpController`, `IntegrityController`, `IdentityAccessController`, `ReviewController`, `PayNowController`, and `demo_controller.py` (functions for the demo pages) |
| `api/fraud.py` | The Fraud Engine's rules: score (0-100), band and reasons. `FraudController` runs them |
| `vault/app.py`, `vault/boundary/`, `vault/controller/`, `vault/entity/` | spg-vault: `CardFieldFrame` (and the internal API `vault_api.py`), `VaultController`, `CardToken` |
| `worker/app.py`, `worker/boundary/`, `worker/controller/` | spg-worker's loop; `WebhookGateway`, `WebhookController`, `ReconciliationController` |
| `acquirer_sim/app.py`, `acquirer_sim/boundary/banking_app.py`, `acquirer_sim/ledger.py` | The Simulated Acquirer (authorise, status, refund) and the Simulated Bank's `BankingApp`; the bank's own records |
| `common/entity/` | `Payment` (with PAYMENT_EVENT and the refunds), `RiskAssessment`, `Receipt`, `AuditEvent`, `ReviewCase`, `WebhookDelivery`, `User`, `Session` |
| `common/boundary/acquirer_gateway.py` | `AcquirerGateway`: SPG's connection to the acquirer (used by the vault and the worker) |
| `common/bce.py` | **The spec: every lifeline, and every arrow of Figures 10 to 17 with its number, text and method** |
| `common/trace.py` | The step list: records an arrow when it happens, as "SRC -> DST: text" |
| `common/schema.py` | Tables, named after the TD's entity relationship diagram |
| `common/keymanager.py` | Key Manager: `newDataKey()`, unwrap by KEK version |
| `common/crypto.py` | All the cryptography, in one place |
| `common/emvqr.py` | PayNow / SGQR (EMVCo) QR payload with CRC-16 |
| `common/acquirer_reply.py` | Checks the acquirer's ECDSA signature and nonce |
| `common/errors.py`, `common/headers.py`, `common/merchants.py`, `common/config.py`, `common/mail_outbox.py`, `common/vault_client.py`, `common/timefmt.py` | One error format, browser security headers, the demo merchant, ports, keys and settings, the mail catcher, the client spg-api uses to call the vault, time format |
| `scripts/bce_report.py` | Prints (and writes into this README) the lifeline and arrow tables below |
| `web/` | HTML pages: shop, checkout, outcome, back office, sign-in, bank app, security panel, dev inbox, receipt verify. The first line of each names its boundary |

## How a payment works

The states and arrows are those of Figure 5:

```
CREATED ──score 0-39──> PROCESSING ──approved──> SUCCEEDED ──refund──> REFUNDED
   │  │                     │  └──declined──> FAILED
   │  │                     └──no reply in 10 s──> UNKNOWN ──reconciled──> SUCCEEDED / FAILED
   │  ├──score 40-59──> REQUIRES_ACTION ──verified──> PROCESSING
   │  │                        └──3 wrong codes or 5 min──> BLOCKED
   │  ├──score 60-84──> HELD ──analyst approves──> PROCESSING
   │  │                   ├──analyst rejects──> BLOCKED
   │  │                   └──abandoned (24 h)──> EXPIRED
   │  └──score 85-100──> BLOCKED
   └──30 min, not paid──> EXPIRED
```

Money is asked for **once**, after the fraud score, as in Figure 12: the checkout confirms the card token, spg-api
asks the Fraud Engine for a score, and only then does spg-vault send one authorisation request to the Simulated
Acquirer. Nothing is reserved or held beforehand, so a HELD, REQUIRES_ACTION or BLOCKED payment has not touched the
acquirer. If the acquirer does not answer in 10 seconds the payment is **UNKNOWN**: SPG never sends it again.
`spg-worker` waits a minute, asks the acquirer for the final result and moves the payment to SUCCEEDED or FAILED.

| Fraud score | Band | What happens |
|---|---|---|
| 0–39 | Allow | PROCESSING, authorised at once |
| 40–59 | Step-up | A 6-digit code is emailed to the checkout email: valid 5 minutes, 3 tries, stored only as a hash |
| 60–84 | Hold | Waits for an analyst in the back office; nothing is charged until they approve |
| 85–100 | Block | BLOCKED; the acquirer is never contacted |

Points (`api/fraud.py`, run by `FraudController`): base 10; amount ≥ S$100 +40, ≥ S$300 +65, ≥ S$800 +85; card with no earlier successful
payment +5; `VELOCITY_CARD_10M` +30 when the card is used four times in ten minutes (declined attempts count: a run of
declines is what card testing looks like). Every reason has a code and a plain-language label. The shop's four prices
land in each band: S$12.90 Allow (10 or 15), S$149 Step-up (50 or 55), S$349 Hold (75 or 80), S$900 Block (100); the lower
number is for a card that has already paid successfully. PayNow is offered only when the band is Allow (Figure 17).

## Test cards

Any future expiry (for example 12/30) and any 3-digit security code. Only these numbers work:

| Card number | What the Simulated Acquirer does |
|---|---|
| 4242 4242 4242 4242 | Approves (Visa) |
| 5555 5555 5555 4444 | Approves up to S$50, then declines with `insufficient_funds` (Mastercard) |
| 4000 0000 0000 0002 | Declines: `do_not_honour` |
| 4000 0000 0000 9995 | Declines: `insufficient_funds` |
| 4000 0000 0000 0119 | **Approves, but answers too late.** SPG sees no reply, so the payment is UNKNOWN; spg-worker later finds the approval |
| 4000 0000 0000 0259 | **Declines, but answers too late.** UNKNOWN, then reconciled to FAILED |

## Demo script (about 10 minutes)

Before you start, open the security panel and press **Reset demo data**. The fraud score counts a card's attempts in
the last 10 minutes, so payments left over from a rehearsal would change the scores below. To see UNKNOWN resolve
quickly, start with `SPG_UNKNOWN_AFTER=5` (see settings above).

On every outcome page, the **"What SPG did, step by step"** card lists the figures that apply, with the TD's own step numbers.

1. **Shop, S$12.90 by card** (Figures 10, 11 and 12). The shop's server signs the request (`SPG-Key`, `SPG-Timestamp`,
   `SPG-Signature`, `Idempotency-Key`) and posts `/v1/payment_sessions`. On the checkout, enter an email and the card
   `4242 4242 4242 4242`: the card box is an iframe from the vault (a different origin), so the number never reaches
   spg-api. Score 15 (a new card), **Allow**, SUCCEEDED. The outcome page shows Figures 10, 11 and 12 step by step, and Figure 16 as
   spg-worker delivers the signed webhook. Click **Verify this receipt** (valid), then **Change the amount, then
   verify** (not genuine).
2. **Step-up, S$149 grinder** (Figure 13). Score 50 (the card has paid before). The page says a code was emailed; open the **dev inbox** to read it.
   Try a wrong code first, then the right one. (Three wrong codes block the payment and put it in the review queue.)
3. **Hold and approve, S$349 machine** (Figure 15). Score 75, **HELD**. Open the security panel, section 2: the acquirer has
   no record of it, so nothing has been charged. Open **Back office**: you are sent to sign in (email and password from
   the terminal, then the code from the virtual authenticator, Figure 14). Approve with a reason. Only now does the
   authorisation go to the acquirer. The audit log shows `review.approve` before `payment.processing`.
4. **Block, S$900 bundle.** Score 95 to 100, BLOCKED, the acquirer is never contacted.
5. **PayNow** (Figure 17). Buy the S$12.90 item, choose **PayNow QR**, **Show PayNow QR**, then **Open mock banking
   app**. The app checks the CRC-16, amount and expiry; confirming sends SPG a signed callback and the checkout moves on
   by itself. (Try PayNow on the S$149 item: it is not offered, because the score is not Allow.)
6. **UNKNOWN and reconciliation** (Figure 16). Pay S$12.90 with card `4000 0000 0000 0119`. After about 10 seconds the page
   says **"Still confirming. Do not pay again."** and refreshes by itself. spg-worker asks the acquirer for the final
   result and the payment becomes SUCCEEDED, with the acquirer showing exactly one authorisation.
7. **Refund.** On the shop's orders table press **Refund**. Try part of an amount, then the rest. The shop's webhook table
   shows each `payment.refunded` event with a verified HMAC signature.
8. **Security panel** (`/security`): edit a payment amount (its checksum turns TAMPERED and SPG refuses to touch it), edit
   the first audit entry (the hash chain shows BROKEN), and watch the webhook queue and the acquirer's records.
9. `/docs` shows every API route (FastAPI generates it).

## Names: the TD and the prototype

These are the names the TD uses, and the prototype uses the same ones.

| | TD name | Where it is in the prototype |
|---|---|---|
| Create a session | `POST /v1/payment_sessions` with `SPG-Key`, `SPG-Timestamp` (Unix seconds), `SPG-Signature` = hex(HMAC-SHA256(secret, timestamp + "." + body)), `Idempotency-Key` | `api/boundary/merchant_api.py` (`MerchantApi`) |
| Checkout | `GET /checkout/{session}`, `POST /checkout/{session}/confirm` (token) | `api/boundary/checkout_page.py` (`CheckoutPage`) |
| Step-up code | `POST /checkout/{session}/verify` | `api/boundary/step_up_page.py` (`StepUpPage`) |
| PayNow | `POST /checkout/{session}/paynow`, `POST /callbacks/paynow` | `api/boundary/checkout_page.py`, `api/boundary/bank_callback_api.py` (`BankCallbackApi`) |
| Sign in | `POST /auth/login`, `POST /auth/mfa` ("MFA required (pending session)") | `api/boundary/login_page.py` (`LoginPage`) |
| Back office | `GET /backoffice/reviews?status=HELD`, `POST /backoffice/reviews/{id}/decision` | `api/boundary/review_console.py` (`ReviewConsole`) |
| Card vault | `POST /tokens`, `authorise(token, amount, nonce)` | `vault/boundary/card_field_frame.py` (`CardFieldFrame`), `vault/boundary/vault_api.py` |
| Other API routes | `GET /v1/payments/{id}`, `GET /v1/payments`, `POST /v1/refunds`, `GET /v1/receipts/{id}/verify` | `api/boundary/merchant_api.py` (`MerchantApi`) |
| States | CREATED, REQUIRES_ACTION, HELD, PROCESSING, SUCCEEDED, FAILED, BLOCKED, UNKNOWN, EXPIRED, REFUNDED | `common/entity/payment.py` `ALLOWED` |
| Events | `payment.succeeded`, `payment.failed`, `payment.held`, `payment.blocked`, `payment.expired`, `payment.refunded`; audit events `payment.created`, `login.success` | `api/controller/payment_controller.py`, `api/controller/identity_access_controller.py` |
| Webhook headers | `SPG-Timestamp`, `SPG-Signature` (HMAC-SHA256 over timestamp + "." + body) | `worker/controller/webhook_controller.py` |
| Errors | `{ "error": { "code", "message", "request_id" } }`, for example `signature_invalid`, `idempotency_conflict` | `common/errors.py` |
| Tables | PAYMENT, PAYMENT_EVENT, RISK_ASSESSMENT, RECEIPT, REFUND, REVIEW_CASE, WEBHOOK_DELIVERY, AUDIT_EVENT | `common/schema.py`, `common/entity/` |
| Lifelines | Merchant server, Customer browser, spg-api, spg-vault, Fraud Engine, Key Manager, Simulated Acquirer, Simulated Bank, spg-worker, Audit Log | the services above |

## How the code follows the technical documentation (Boundary, Control, Entity)

The TD's sequence diagrams (Figures 10 to 17) use three kinds of lifeline, and the code uses the same classes under the
same names:

- **Boundary**: what an actor talks to. One class per screen or API (`CheckoutPage`, `MerchantApi`), or a **gateway** for a
  call that leaves SPG (`AcquirerGateway`, `WebhookGateway`, `EmailGateway`). It turns HTTP into a call on a controller.
  It never reads or writes the database and imports no entity.
- **Control** (controller): the logic of one use case (`PaymentController`, `FraudController`, ...). It calls other
  controllers and entities, and may use a gateway. It knows nothing of HTTP: it raises `common.errors.fail(status, code, message)`.
- **Entity**: a table of the TD's entity relationship diagram (`Payment`, `AuditEvent`, ...). It owns **all** the SQL for its
  table and the rules of its data: `Payment` has the state machine of Figure 5, the integrity MAC and the version number,
  `AuditEvent` the hash chain. It never calls a controller or a boundary.
- **Actors** (the customer, the merchant's server, the analyst, the Simulated Acquirer) are people or outside systems, so
  they are not classes. The demo shop (`api/boundary/demo_shop.py`) and `acquirer_sim` stand in for two of them.

The spec is `common/bce.py`: the lifelines with their file, and every arrow of Figures 10 to 17 with its number, its text and
the `Class.method` that runs it. The diagrams' text, the outcome page and the code all come from that one file.

**Checking it.** `tests/test_bce.py` fails if a lifeline has no class of exactly that name in the file named for it, if a
`Class.method` on an arrow does not exist (or is a stub, or is never called), if a boundary imports `sqlite3` or an entity or
contains SQL, if an entity imports a controller or a boundary, if a controller imports FastAPI, or if a class exists in a
boundary / controller / entity folder that the diagrams do not name.

**The step list.** The outcome page (`/checkout/{id}/outcome`) groups what happened by figure, numbered as in the TD, and each
line reads `SRC -> DST: text`, for example `PaymentController -> FraudController: score(amount, card history)`. A row is
written by `common/trace.py` at the moment the method named on the arrow runs, once per payment, and only for arrows the spec
marks `seen`. So a missing number means that arrow did not happen for that payment. The three services are separate
processes: spg-vault reports the arrows it performed (`flow` and `events` in its replies) and spg-api records them once the
payment exists; spg-worker records its own. When one method serves several figures it records the figure that is running: the
score is Figure 12 for an Allow, Figure 13 for a Step-up and Figure 17 for PayNow, and the authorise steps after a step-up code
or an analyst's approval are Figure 12 steps 11 to 23, as the notes on Figures 13 and 15 say.
`tests/test_e2e.py` ("flow fidelity") runs each figure against the real services and asserts that the recorded arrows equal
the spec's list exactly, with the exact text.

**Steps SPG cannot see** are not listed: what happens in the customer's browser, the merchant's redirect, the analyst's clicks.
The banking app (Figure 17 steps 10 to 12) runs in another process, so spg-api records those three arrows when the bank's
signed callback proves them.

If a figure in the TD changes: change `common/bce.py`, change the code to match, run `python scripts/bce_report.py --write` to
refresh the tables below, and run the tests.

<!-- BCE:BEGIN -->

#### Lifeline -> kind -> file -> class

| Lifeline | Kind | File | Class |
|---|---|---|---|
| Customer | actor | outside SPG | none: an actor is not a class of SPG |
| Merchant Server | actor | `api/boundary/demo_shop.py` (the demo shop stands in for it) | none: an actor is not a class of SPG |
| Fraud Analyst | actor | outside SPG | none: an actor is not a class of SPG |
| Account Holder | actor | outside SPG | none: an actor is not a class of SPG |
| Simulated Acquirer | actor | `acquirer_sim/app.py` | none: an actor is not a class of SPG |
| MerchantApi | boundary | `api/boundary/merchant_api.py` | `MerchantApi` (line 42) |
| CheckoutPage | boundary | `api/boundary/checkout_page.py` | `CheckoutPage` (line 31) |
| CardFieldFrame | boundary | `vault/boundary/card_field_frame.py` | `CardFieldFrame` (line 20) |
| StepUpPage | boundary | `api/boundary/step_up_page.py` | `StepUpPage` (line 16) |
| OutcomePage | boundary | `api/boundary/outcome_page.py` | `OutcomePage` (line 12) |
| LoginPage | boundary | `api/boundary/login_page.py` | `LoginPage` (line 26) |
| ReviewConsole | boundary | `api/boundary/review_console.py` | `ReviewConsole` (line 38) |
| BankingApp | boundary | `acquirer_sim/boundary/banking_app.py` | `BankingApp` (line 32) |
| BankCallbackApi | boundary | `api/boundary/bank_callback_api.py` | `BankCallbackApi` (line 13) |
| AcquirerGateway | boundary | `common/boundary/acquirer_gateway.py` | `AcquirerGateway` (line 17) |
| WebhookGateway | boundary | `worker/boundary/webhook_gateway.py` | `WebhookGateway` (line 10) |
| EmailGateway | boundary | `api/boundary/email_gateway.py` | `EmailGateway` (line 11) |
| MerchantApiController | control | `api/controller/merchant_api_controller.py` | `MerchantApiController` (line 23) |
| PaymentController | control | `api/controller/payment_controller.py` | `PaymentController` (line 71) |
| FraudController | control | `api/controller/fraud_controller.py` | `FraudController` (line 15) |
| StepUpController | control | `api/controller/step_up_controller.py` | `StepUpController` (line 26) |
| VaultController | control | `vault/controller/vault_controller.py` | `VaultController` (line 37) |
| IntegrityController | control | `api/controller/integrity_controller.py` | `IntegrityController` (line 34) |
| IdentityAccessController | control | `api/controller/identity_access_controller.py` | `IdentityAccessController` (line 61) |
| ReviewController | control | `api/controller/review_controller.py` | `ReviewController` (line 20) |
| WebhookController | control | `worker/controller/webhook_controller.py` | `WebhookController` (line 19) |
| ReconciliationController | control | `worker/controller/reconciliation_controller.py` | `ReconciliationController` (line 27) |
| PayNowController | control | `api/controller/pay_now_controller.py` | `PayNowController` (line 52) |
| Payment | entity | `common/entity/payment.py` | `Payment` (line 50) |
| CardToken | entity | `vault/entity/card_token.py` | `CardToken` (line 17) |
| RiskAssessment | entity | `common/entity/risk_assessment.py` | `RiskAssessment` (line 10) |
| Receipt | entity | `common/entity/receipt.py` | `Receipt` (line 10) |
| AuditEvent | entity | `common/entity/audit_event.py` | `AuditEvent` (line 17) |
| ReviewCase | entity | `common/entity/review_case.py` | `ReviewCase` (line 11) |
| WebhookDelivery | entity | `common/entity/webhook_delivery.py` | `WebhookDelivery` (line 16) |
| User | entity | `common/entity/user.py` | `User` (line 16) |
| Session | entity | `common/entity/session.py` | `Session` (line 30) |

#### Figure -> where in the code each arrow runs

**Figure 10: Create a payment session and open the checkout**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | Merchant Server -> MerchantApi: POST /v1/payment_sessions (HMAC, Idempotency-Key) | `MerchantApi.create_payment_session` | `api/boundary/merchant_api.py:54` | yes |
| 2 | MerchantApi -> MerchantApiController: authenticate(request) | `MerchantApiController.authenticate` | `api/controller/merchant_api_controller.py:27` | yes |
| 3 | MerchantApiController -> MerchantApiController: verify_signature(): key, HMAC, timestamp within 5 min | `MerchantApiController.verify_signature` | `api/controller/merchant_api_controller.py:38` | yes |
| 4 | MerchantApiController -> MerchantApi: merchant | - | a reply to the arrow before it | yes |
| 5 | MerchantApi -> PaymentController: create_session(merchant, order, idempotency key) | `PaymentController.create_session` | `api/controller/payment_controller.py:77` | yes |
| 6 | PaymentController -> Payment: create(state CREATED, integrity MAC) | `Payment.create` | `common/entity/payment.py:71` | yes |
| 7 | PaymentController -> AuditEvent: append(payment.created) | `AuditEvent.append` | `common/entity/audit_event.py:25` | yes |
| 8 | PaymentController -> MerchantApi: session id + checkout URL | - | a reply to the arrow before it | yes |
| 9 | MerchantApi -> Merchant Server: 201 session id + checkout URL | - | a reply to the arrow before it | yes |
| 10 | Customer -> CheckoutPage: GET /checkout/{session} (after the merchant's redirect) | `CheckoutPage.show` | `api/boundary/checkout_page.py:38` | yes |
| 11 | CheckoutPage -> PaymentController: open_checkout(session) | `PaymentController.open_checkout` | `api/controller/payment_controller.py:120` | yes |
| 12 | PaymentController -> Payment: load(session): integrity MAC checked | `Payment.load` | `common/entity/payment.py:95` | yes |
| 13 | PaymentController -> CheckoutPage: amount from the server + signed session token | - | a reply to the arrow before it | yes |
| 14 | CheckoutPage -> Customer: checkout page (amount bound in signed token) | - | a reply to the arrow before it | yes |

**Figure 11: Enter card details and tokenise the card**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | Customer -> CardFieldFrame: POST /tokens (card no., expiry, CVC) from the isolated frame | `CardFieldFrame.tokenise` | `vault/boundary/card_field_frame.py:31` | yes |
| 2 | CardFieldFrame -> VaultController: tokenise(card) | `VaultController.tokenise` | `vault/controller/vault_controller.py:46` | yes |
| 3 | VaultController -> VaultController: validate_card(): Luhn + test-BIN check | `VaultController.validate_card` | `vault/controller/vault_controller.py:62` | yes |
| 4 | VaultController -> VaultController: encrypt_card(): new data key, AES-256-GCM, key wrapped by master key | `VaultController.encrypt_card` | `vault/controller/vault_controller.py:75` | yes |
| 5 | VaultController -> CardToken: create(token, ciphertext, wrapped key, last 4, fingerprint) | `CardToken.create` | `vault/entity/card_token.py:36` | yes |
| 6 | VaultController -> CardFieldFrame: card token + last 4 + brand (CVC kept in memory 60 s) | - | a reply to the arrow before it | yes |
| 7 | CardFieldFrame -> CheckoutPage: card token (postMessage to the checkout page) | - | not recorded (the browser or an outside party) | no |

**Figure 12: Confirm, score, authorise and issue the receipt (low-risk card payment)**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | Customer -> CheckoutPage: press Pay (email, card token) | `CheckoutPage.confirm` | `api/boundary/checkout_page.py:47` | yes |
| 2 | CheckoutPage -> PaymentController: confirm(session, card token, email) | `PaymentController.confirm` | `api/controller/payment_controller.py:174` | yes |
| 3 | PaymentController -> VaultController: card_info(card token) | `VaultController.card_info` | `vault/controller/vault_controller.py:87` | yes |
| 4 | VaultController -> CardToken: load(card token) | `CardToken.load` | `vault/entity/card_token.py:43` | yes |
| 5 | VaultController -> PaymentController: last 4, brand, fingerprint (never the card number) | - | a reply to the arrow before it | yes |
| 6 | PaymentController -> Payment: attach_card(token, last 4, brand, email) | `Payment.attach_card` | `common/entity/payment.py:151` | yes |
| 7 | PaymentController -> FraudController: score(amount, card history) | `FraudController.score` | `api/controller/fraud_controller.py:17` | yes |
| 8 | FraudController -> RiskAssessment: create(score, band, reasons) | `RiskAssessment.create` | `common/entity/risk_assessment.py:12` | yes |
| 9 | FraudController -> PaymentController: score {score} ({band}) + reasons | - | a reply to the arrow before it | yes |
| 10 | PaymentController -> Payment: set_state(PROCESSING) | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 11 | PaymentController -> VaultController: authorise(card token, amount, nonce) | `VaultController.authorise` | `vault/controller/vault_controller.py:100` | yes |
| 12 | VaultController -> CardToken: mark_used(card token, payment) | `CardToken.mark_used` | `vault/entity/card_token.py:48` | yes |
| 13 | VaultController -> VaultController: decrypt_card(): unwrap key, decrypt in memory only | `VaultController.decrypt_card` | `vault/controller/vault_controller.py:130` | yes |
| 14 | VaultController -> AcquirerGateway: authorise(card no., CVC, amount, nonce) | `AcquirerGateway.authorise` | `common/boundary/acquirer_gateway.py:19` | yes |
| 15 | AcquirerGateway -> Simulated Acquirer: authorisation request | - | outside SPG: recorded by the caller | yes |
| 16 | Simulated Acquirer -> AcquirerGateway: approved, auth code, ECDSA P-256 signature | - | a reply to the arrow before it | yes |
| 17 | AcquirerGateway -> VaultController: signed reply | - | a reply to the arrow before it | yes |
| 18 | VaultController -> VaultController: verify_reply(): signature + nonce, then wipe card number and CVC | `VaultController.verify_reply` | `vault/controller/vault_controller.py:141` | yes |
| 19 | VaultController -> PaymentController: approved, auth code | - | a reply to the arrow before it | yes |
| 20 | PaymentController -> Payment: set_state(SUCCEEDED, auth code): integrity MAC | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 21 | PaymentController -> AuditEvent: append(payment.succeeded): hash of previous event | `AuditEvent.append` | `common/entity/audit_event.py:25` | yes |
| 22 | PaymentController -> IntegrityController: issue_receipt(payment) | `IntegrityController.issue_receipt` | `api/controller/integrity_controller.py:36` | yes |
| 23 | IntegrityController -> Receipt: create(receipt, Ed25519 signature, key id) | `Receipt.create` | `common/entity/receipt.py:12` | yes |
| 24 | PaymentController -> CheckoutPage: payment SUCCEEDED | - | a reply to the arrow before it | yes |
| 25 | CheckoutPage -> OutcomePage: redirect to the outcome page | `OutcomePage.show` | `api/boundary/outcome_page.py:25` | yes |
| 26 | OutcomePage -> PaymentController: get_status(session) | `PaymentController.get_status` | `api/controller/payment_controller.py:368` | yes |
| 27 | PaymentController -> OutcomePage: state, fraud check, steps, receipt | - | a reply to the arrow before it | yes |
| 28 | OutcomePage -> Customer: outcome page + signed receipt | - | a reply to the arrow before it | yes |

**Figure 13: Step-up verification**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | CheckoutPage -> PaymentController: confirm(session, card token, email) | `PaymentController.confirm` | `api/controller/payment_controller.py:174` | yes |
| 2 | PaymentController -> FraudController: score(amount, card history) | `FraudController.score` | `api/controller/fraud_controller.py:17` | yes |
| 3 | FraudController -> RiskAssessment: create(score, band, reasons) | `RiskAssessment.create` | `common/entity/risk_assessment.py:12` | yes |
| 4 | FraudController -> PaymentController: score {score} (Step-up) + reasons | - | a reply to the arrow before it | yes |
| 5 | PaymentController -> Payment: set_state(REQUIRES_ACTION) | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 6 | PaymentController -> StepUpController: start_challenge(payment) | `StepUpController.start_challenge` | `api/controller/step_up_controller.py:30` | yes |
| 7 | StepUpController -> Payment: store_code_hash(SHA-256, 5 min expiry) | `Payment.store_code_hash` | `common/entity/payment.py:159` | yes |
| 8 | StepUpController -> EmailGateway: send_code(email, 6-digit code) | `EmailGateway.send_code` | `api/boundary/email_gateway.py:13` | yes |
| 9 | EmailGateway -> Customer: email with the 6-digit code | - | a reply to the arrow before it | yes |
| 10 | PaymentController -> CheckoutPage: step-up required | - | a reply to the arrow before it | yes |
| 11 | CheckoutPage -> StepUpPage: show the verification screen | - | not recorded (the browser or an outside party) | no |
| 12 | StepUpPage -> Customer: verification screen (detection logic not shown) | - | a reply to the arrow before it | no |
| 13 | Customer -> StepUpPage: enter the 6-digit code | `StepUpPage.verify_code` | `api/boundary/step_up_page.py:21` | yes |
| 14 | StepUpPage -> StepUpController: verify_code(session, code) | `StepUpController.verify_code` | `api/controller/step_up_controller.py:43` | yes |
| 15 | StepUpController -> Payment: load(session) | `Payment.load` | `common/entity/payment.py:95` | yes |
| 16 | StepUpController -> StepUpController: compare_code(): hashed, within 5 min | `StepUpController.compare_code` | `api/controller/step_up_controller.py:78` | yes |
| 17 | StepUpController -> Payment: record_attempt(): counter + 1 (3 tries) | `Payment.record_attempt` | `common/entity/payment.py:164` | yes |
| 18 | StepUpController -> PaymentController: code correct [code correct] | - | a reply to the arrow before it | yes |
| 19 | PaymentController -> Payment: set_state(PROCESSING) | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 20 | PaymentController -> StepUpPage: authorise as Figure 12, steps 11 to 20, then the outcome | - | note | no |
| 21 | StepUpController -> PaymentController: code wrong 3 times, or expired [3 wrong codes, or 5 minutes passed] | - | a reply to the arrow before it | yes |
| 22 | PaymentController -> Payment: set_state(BLOCKED) | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 23 | PaymentController -> ReviewCase: create(opened for step-up failure) | `ReviewCase.create` | `common/entity/review_case.py:13` | yes |
| 24 | StepUpPage -> Customer: payment could not be verified | - | a reply to the arrow before it | no |

**Figure 14: Sign in with MFA**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | Account Holder -> LoginPage: enter email + password | `LoginPage.submit_credentials` | `api/boundary/login_page.py:39` | yes |
| 2 | LoginPage -> IdentityAccessController: sign_in(email, password) | `IdentityAccessController.sign_in` | `api/controller/identity_access_controller.py:79` | yes |
| 3 | IdentityAccessController -> IdentityAccessController: check_lockout(email): rate limit | `IdentityAccessController.check_lockout` | `api/controller/identity_access_controller.py:98` | yes |
| 4 | IdentityAccessController -> User: load(email): Argon2id hash | `User.load` | `common/entity/user.py:37` | yes |
| 5 | IdentityAccessController -> IdentityAccessController: verify_password(hash): Argon2id | `IdentityAccessController.verify_password` | `api/controller/identity_access_controller.py:105` | yes |
| 6 | IdentityAccessController -> User: record_failure(): count + 1, lock after 5 | `User.record_failure` | `common/entity/user.py:50` | yes |
| 7 | IdentityAccessController -> LoginPage: generic error (wrong password) [password wrong] | - | a reply to the arrow before it | yes |
| 8 | IdentityAccessController -> Session: create_pending(user): MFA required [password correct] | `Session.create_pending` | `common/entity/session.py:40` | yes |
| 9 | IdentityAccessController -> LoginPage: MFA required | - | a reply to the arrow before it | yes |
| 10 | Account Holder -> LoginPage: enter the 6-digit code | `LoginPage.submit_code` | `api/boundary/login_page.py:43` | yes |
| 11 | LoginPage -> IdentityAccessController: verify_mfa(pending session, code) | `IdentityAccessController.verify_mfa` | `api/controller/identity_access_controller.py:127` | yes |
| 12 | IdentityAccessController -> IdentityAccessController: verify_totp(code): RFC 6238, each code once | `IdentityAccessController.verify_totp` | `api/controller/identity_access_controller.py:150` | yes |
| 13 | IdentityAccessController -> Session: activate(user): new signed-in session | `Session.activate` | `common/entity/session.py:60` | yes |
| 14 | IdentityAccessController -> AuditEvent: append(login.success) | `AuditEvent.append` | `common/entity/audit_event.py:25` | yes |
| 15 | IdentityAccessController -> LoginPage: HttpOnly cookie + role home page | - | a reply to the arrow before it | yes |
| 16 | LoginPage -> Account Holder: back-office home page | - | a reply to the arrow before it | no |

**Figure 15: Analyst approves a held payment**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | Fraud Analyst -> ReviewConsole: open the review queue | `ReviewConsole.open_queue` | `api/boundary/review_console.py:53` | yes |
| 2 | ReviewConsole -> IdentityAccessController: require_analyst(session): ANALYST role + MFA session | `IdentityAccessController.require_analyst` | `api/controller/identity_access_controller.py:174` | yes |
| 3 | ReviewConsole -> ReviewController: list_held(status HELD) | `ReviewController.list_held` | `api/controller/review_controller.py:22` | yes |
| 4 | ReviewController -> ReviewCase: find_open(HELD) | `ReviewCase.find_open` | `common/entity/review_case.py:20` | yes |
| 5 | ReviewController -> Payment: load(payment): masked card only | `Payment.load` | `common/entity/payment.py:95` | yes |
| 6 | ReviewController -> RiskAssessment: latest(payment): score and reasons | `RiskAssessment.latest` | `common/entity/risk_assessment.py:19` | yes |
| 7 | ReviewController -> ReviewConsole: held payments with score and reasons | - | a reply to the arrow before it | yes |
| 8 | ReviewConsole -> Fraud Analyst: queue (masked card only) | - | a reply to the arrow before it | no |
| 9 | Fraud Analyst -> ReviewConsole: Approve + written reason | `ReviewConsole.decide` | `api/boundary/review_console.py:58` | yes |
| 10 | ReviewConsole -> IdentityAccessController: require_analyst(session): checked again | `IdentityAccessController.require_analyst` | `api/controller/identity_access_controller.py:174` | yes |
| 11 | ReviewConsole -> ReviewController: decide(review, APPROVE, reason) | `ReviewController.decide` | `api/controller/review_controller.py:46` | yes |
| 12 | ReviewController -> AuditEvent: append(review.approve, actor, reason): written first | `AuditEvent.append` | `common/entity/audit_event.py:25` | yes |
| 13 | ReviewController -> ReviewCase: record_decision(analyst, decision, reason) | `ReviewCase.record_decision` | `common/entity/review_case.py:37` | yes |
| 14 | ReviewController -> PaymentController: release_held(payment) [decision is APPROVE] | `PaymentController.release_held` | `api/controller/payment_controller.py:235` | yes |
| 15 | PaymentController -> Payment: set_state(PROCESSING) | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 16 | PaymentController -> Payment: authorise as Figure 12, steps 11 to 20: SUCCEEDED, audit event, receipt | - | note | no |
| 17 | ReviewController -> ReviewConsole: case closed | - | a reply to the arrow before it | yes |

**Figure 16: Webhook delivery and UNKNOWN reconciliation**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | PaymentController -> WebhookDelivery: create(payment.succeeded): queued for spg-worker | `WebhookDelivery.create` | `common/entity/webhook_delivery.py:18` | yes |
| 2 | WebhookController -> WebhookDelivery: take_job(): only one worker can take it [spg-worker finds a pending webhook] | `WebhookDelivery.take_job` | `common/entity/webhook_delivery.py:37` | yes |
| 3 | WebhookController -> WebhookController: sign(): HMAC-SHA256 over timestamp + body | `WebhookController.sign` | `worker/controller/webhook_controller.py:54` | yes |
| 4 | WebhookController -> WebhookGateway: post(merchant URL, body, SPG-Signature) | `WebhookGateway.post` | `worker/boundary/webhook_gateway.py:12` | yes |
| 5 | WebhookGateway -> Merchant Server: POST payment.succeeded (signed) | - | outside SPG: recorded by the caller | yes |
| 6 | Merchant Server -> WebhookGateway: 200 OK | - | a reply to the arrow before it | yes |
| 7 | WebhookGateway -> WebhookController: delivered | - | a reply to the arrow before it | yes |
| 8 | WebhookController -> WebhookDelivery: mark_delivered() [merchant answers 200] | `WebhookDelivery.mark_delivered` | `common/entity/webhook_delivery.py:47` | yes |
| 9 | WebhookController -> WebhookDelivery: schedule_retry(): 1 min, 5 min, 30 min, 2 h, 6 h [no 200: retry] | `WebhookDelivery.schedule_retry` | `common/entity/webhook_delivery.py:53` | yes |
| 10 | ReconciliationController -> Payment: find_unknown(older than 1 min) [reconcile: a payment is UNKNOWN for more than 1 min] | `Payment.find_unknown` | `common/entity/payment.py:174` | yes |
| 11 | ReconciliationController -> AcquirerGateway: status(payment ref, nonce) | `AcquirerGateway.status` | `common/boundary/acquirer_gateway.py:29` | yes |
| 12 | AcquirerGateway -> Simulated Acquirer: status request | - | outside SPG: recorded by the caller | yes |
| 13 | Simulated Acquirer -> AcquirerGateway: final result + ECDSA signature | - | a reply to the arrow before it | yes |
| 14 | AcquirerGateway -> ReconciliationController: signed final result | - | a reply to the arrow before it | yes |
| 15 | ReconciliationController -> ReconciliationController: verify_reply(): signature + nonce | `ReconciliationController.verify_reply` | `worker/controller/reconciliation_controller.py:63` | yes |
| 16 | ReconciliationController -> PaymentController: apply_final_result(payment, result) | `PaymentController.apply_final_result` | `api/controller/payment_controller.py:333` | yes |
| 17 | PaymentController -> Payment: set_state(SUCCEEDED or FAILED): never re-submitted | `Payment.set_state` | `common/entity/payment.py:127` | yes |

**Figure 17: PayNow QR payment with signed bank callback**

| # | Arrow (source -> target: text) | Class.method | File:line | In the step list |
|---|---|---|---|---|
| 1 | Customer -> CheckoutPage: choose PayNow (email) | `CheckoutPage.choose_paynow` | `api/boundary/checkout_page.py:52` | yes |
| 2 | CheckoutPage -> PayNowController: start_paynow(session, email) | `PayNowController.start_paynow` | `api/controller/pay_now_controller.py:56` | yes |
| 3 | PayNowController -> FraudController: score(amount) | `FraudController.score` | `api/controller/fraud_controller.py:17` | yes |
| 4 | FraudController -> RiskAssessment: create(score, band, reasons) | `RiskAssessment.create` | `common/entity/risk_assessment.py:12` | yes |
| 5 | FraudController -> PayNowController: score {score} (Allow): PayNow only when Allow | - | a reply to the arrow before it | yes |
| 6 | PayNowController -> PayNowController: build_qr(): SGQR payload, CRC-16, signed reference, 10 min expiry | `PayNowController.build_qr` | `api/controller/pay_now_controller.py:80` | yes |
| 7 | PayNowController -> Payment: attach_paynow(QR expiry) | `Payment.attach_paynow` | `common/entity/payment.py:169` | yes |
| 8 | PayNowController -> CheckoutPage: QR code + countdown | - | a reply to the arrow before it | yes |
| 9 | CheckoutPage -> Customer: QR code + countdown | - | a reply to the arrow before it | no |
| 10 | Customer -> BankingApp: scan the QR code in the banking app | `BankingApp.scan` | `acquirer_sim/boundary/banking_app.py:42` | yes |
| 11 | BankingApp -> BankingApp: check CRC-16, amount, expiry | `BankingApp.check_qr` | `acquirer_sim/boundary/banking_app.py:46` | yes |
| 12 | Customer -> BankingApp: confirm payment | `BankingApp.pay` | `acquirer_sim/boundary/banking_app.py:56` | yes |
| 13 | BankingApp -> BankCallbackApi: POST /callbacks/paynow {ref, amount, bank txn id} + ECDSA signature | `BankCallbackApi.receive` | `api/boundary/bank_callback_api.py:18` | yes |
| 14 | BankCallbackApi -> PayNowController: handle_callback(body, signature) | `PayNowController.handle_callback` | `api/controller/pay_now_controller.py:88` | yes |
| 15 | PayNowController -> PayNowController: verify_callback(): bank signature, reference, amount, not already paid | `PayNowController.verify_callback` | `api/controller/pay_now_controller.py:105` | yes |
| 16 | PayNowController -> PaymentController: complete_paynow(payment, bank txn id) | `PaymentController.complete_paynow` | `api/controller/payment_controller.py:348` | yes |
| 17 | PaymentController -> Payment: set_state(SUCCEEDED): integrity MAC | `Payment.set_state` | `common/entity/payment.py:127` | yes |
| 18 | PaymentController -> AuditEvent: append(payment.succeeded) | `AuditEvent.append` | `common/entity/audit_event.py:25` | yes |
| 19 | PaymentController -> IntegrityController: issue_receipt(payment) | `IntegrityController.issue_receipt` | `api/controller/integrity_controller.py:36` | yes |
| 20 | IntegrityController -> Receipt: create(receipt, Ed25519 signature, key id) | `Receipt.create` | `common/entity/receipt.py:12` | yes |
| 21 | PayNowController -> BankCallbackApi: payment SUCCEEDED | - | a reply to the arrow before it | yes |
| 22 | BankCallbackApi -> BankingApp: 200 OK | - | a reply to the arrow before it | yes |
| 23 | CheckoutPage -> PaymentController: get_status(session): the browser polls | `PaymentController.get_status` | `api/controller/payment_controller.py:368` | yes |
| 24 | PaymentController -> CheckoutPage: SUCCEEDED + receipt | - | a reply to the arrow before it | yes |
| 25 | CheckoutPage -> Customer: success page | - | a reply to the arrow before it | no |

<!-- BCE:END -->

### Screens and the wireframes

Every screen of the prototype has a wireframe in the technical documentation (section 8) and is served by the boundary class named here.
Section 8.1 of the TD (Figure 24) draws how the screens connect.

| Screen | Address (127.0.0.1:8000 unless shown) | Boundary class | TD wireframe |
|---|---|---|---|
| Demo shop | `/` | `api/boundary/demo_shop.py` (the merchant's own site) | Figure 25 |
| Hosted checkout, card tab | `/checkout/{session}` | `CheckoutPage`, `CardFieldFrame` | Figure 26 |
| Hosted checkout, PayNow QR tab | `/checkout/{session}` | `CheckoutPage` | Figure 27 |
| Step-up verification | `/checkout/{session}` after Pay | `StepUpPage` | Figure 28 |
| Payment outcome | `/checkout/{session}/outcome` | `OutcomePage` | Figure 29 |
| Simulated banking app | `127.0.0.1:8002/app` | `BankingApp` | Figure 30 |
| Sign in with MFA | `/login` | `LoginPage` | Figure 31 |
| Fraud analyst review console | `/backoffice` | `ReviewConsole` | Figure 32 |
| Public receipt verifier | `/verify` | `MerchantApi` | Figure 33 |
| Security panel (demo only) | `/security` | `api/boundary/security_panel.py` | Figure 34 |
| Virtual authenticator, dev inbox (demo only) | `/dev/authenticator`, `/dev/inbox` | `api/boundary/dev_tools.py`, `EmailGateway` | Figure 35 |

The TD also holds five planned wireframes (Figures 36 to 40: customer portal, merchant dashboard, API keys and webhooks, fraud rules, admin console).
The prototype does not have those screens yet.


## What each security feature is, and where it is

| Feature | How | File |
|---|---|---|
| Card encryption | `newDataKey` from the Key Manager (a fresh 256-bit key per card, wrapped with the master key by AES key wrap, RFC 3394), then AES-256-GCM. The token is the AAD, so a ciphertext cannot be moved to another row | `common/keymanager.py`, `vault/controller/vault_controller.py` |
| Tokenisation | Card swapped for `tok_...`; spg-api only stores the token and last 4 digits. The vault, not the browser, tells spg-api the last 4 and brand, so a receipt cannot be forged | `vault/controller/vault_controller.py`, `api/controller/payment_controller.py` |
| One token, one payment | The vault refuses to use a token for a second payment | `vault/entity/card_token.py` `mark_used` |
| Security code | Never written to disk; kept in memory for 60 seconds | `vault/controller/vault_controller.py` |
| Acquirer reply authenticity | The acquirer signs every reply with ECDSA P-256; spg-vault checks the signature and that its nonce is echoed, then wipes the card number. A bad or late reply means UNKNOWN, never a guess | `acquirer_sim/app.py`, `common/acquirer_reply.py`, `vault/controller/vault_controller.py` |
| Never charged twice | The acquirer returns the stored answer for a repeated payment; UNKNOWN payments are reconciled by asking, never re-submitted | `acquirer_sim/app.py`, `worker/controller/reconciliation_controller.py` |
| Merchant authentication | `SPG-Key` + HMAC-SHA256 over `timestamp.body`, 5-minute window | `api/controller/merchant_api_controller.py` `authenticate` |
| Duplicate protection | Idempotency-Key: the same request twice gives the same session or refund, even sent at the same moment (the key is reserved before any money moves); the same key with a different request is refused (409 `idempotency_conflict`) | `api/controller/payment_controller.py` |
| Amount cannot be changed in the browser | The amount is always read from the server's record, never from the browser. The checkout session token (HMAC) also binds payment, merchant, amount and expiry | `api/controller/payment_controller.py` `check_session_token` |
| Transaction checksum | HMAC-SHA256 over `id, merchant_id, amount_cents, currency, state, card_token, version`, checked before every change | `common/entity/payment.py` `Payment.mac` |
| State machine | Figure 5; illegal moves refused; every change is a PAYMENT_EVENT and an audit event | `common/entity/payment.py` `ALLOWED`, `Payment.set_state`; audited by `PaymentController.move` |
| Fraud scoring and step-up | Bands Allow / Step-up / Hold / Block; emailed code stored as a hash, 3 tries, 5 minutes | `api/fraud.py`, `api/controller/fraud_controller.py`, `api/controller/step_up_controller.py` |
| PayNow QR | EMVCo / SGQR payload with CRC-16; the reference carries an HMAC; the bank's callback is ECDSA-signed; reference, amount, expiry and "not already paid" are re-checked | `common/emvqr.py`, `api/controller/pay_now_controller.py` |
| Digital receipt | Ed25519 signature; public verify endpoints and public key | `api/controller/integrity_controller.py`, `api/boundary/merchant_api.py` |
| Signed webhooks | HMAC-SHA256 over timestamp + body with the merchant's secret, retried 1 m, 5 m, 30 m, 2 h, 6 h; the demo shop verifies before trusting | `worker/controller/webhook_controller.py`, `api/boundary/demo_shop.py` `demo_webhook` |
| Tamper-evident audit log | Each entry stores the SHA-256 of the previous entry; appending takes the write lock first so two writers cannot fork the chain | `common/entity/audit_event.py` `AuditEvent.append`, `verify_chain` |
| Staff sign-in | Argon2id password (19 MiB, 2 iterations), then TOTP (RFC 6238, a code works once); session in an HttpOnly, SameSite=Strict cookie, 15-minute idle timeout; 5 failures lock the email for 15 minutes; generic errors; TOTP secret stored encrypted; `login.success` and `login.failed` are audited | `api/controller/identity_access_controller.py`, `common/entity/user.py`, `common/entity/session.py` |
| Role check | The server checks the ANALYST role and an MFA-backed session on every back-office call; the decision is audited before the payment moves | `IdentityAccessController.require_analyst`, `ReviewController.decide` |
| No payment stuck | The sweeper moves interrupted PROCESSING payments to UNKNOWN, blocks abandoned step-ups, expires unreviewed holds and unpaid sessions | `api/controller/payment_controller.py` `sweep_once` |
| Browser headers | No page can be framed; the card fields can be framed only by the checkout origin; `nosniff`, no referrer | `common/headers.py` |
| Service-to-service trust | A shared internal token header (stand-in for mutual TLS) | `vault/boundary/vault_api.py`, `acquirer_sim/app.py` |
| Hashing | SHA-256 / HMAC-SHA256 only. No MD5 or SHA-1 anywhere | all |

## How this differs from the technical documentation

The prototype shows the payment core and its security. It is not a build of every module in the TD. Be ready to say this
when asked.

| Topic | TD | Prototype |
|---|---|---|
| Stack | React, Vite, FastAPI, PostgreSQL, Redis, Docker, Nginx | Plain HTML pages, FastAPI, SQLite, four local processes. The Redis queue is a table (`webhook_delivery`); sessions, lockout counters and attempt counters are rows too |
| Customers | Registered customers (TOTP or passkey step-up) and guests (emailed code) | **Guests only.** The emailed-code step-up of Figure 13 (the guest path) is built; the registered-customer TOTP or passkey step-up is not |
| Accounts and login | Registration, Argon2id, mandatory TOTP or passkeys, RBAC, customer, merchant, analyst and admin portals | One seeded fraud analyst with Argon2id + TOTP and a server-side session. No registration, passkeys, recovery codes, other roles or portals; the merchant is a fixed demo shop |
| Mutual TLS, TLS 1.3, private CA | Part of the TD's security design | Not built. Plain http on localhost; services trust a shared internal token; the PayNow callback is verified by an ECDSA signature, not mutual TLS |
| Key Manager | A service with key rotation | A class (`common/keymanager.py`) with `newDataKey()` and unwrap by version. No rotation |
| Cookie | `HttpOnly Secure` | `HttpOnly`, `SameSite=Strict`; `Secure` only with `SPG_COOKIE_SECURE=1`, because browsers refuse it on http |
| Security code | Kept in memory 60 s (Figure 11 step 6) | Same. A payment authorised later (after a step-up code or an analyst's approval) is therefore sent **without a CVC**, as a stored-credential payment. The TD does not say how it handles this |
| Acquirer and bank | Two boxes | One process plays both |
| Fraud engine | Velocity per card, email, IP and device; country mismatch; blocklists; Isolation Forest | Amount, new card and card velocity (declines counted). No model, device, IP, country or blocklists |
| Merchant API | Also `POST /v1/webhook_endpoints` and its test route | Not built: one fixed demo webhook endpoint and secret |
| Review queue | HELD cases | HELD cases, plus step-up failures as a read-only list (Figure 13 step 23: `ReviewCase.create`) |
| Webhook status | Worker "marks delivered" on spg-api | The worker updates the queue table directly |
| Tamper protection | Integrity MAC on payments and refunds, hash-chained audit log | Same for payments; refunds have no MAC |

## Working on the code

1. Make a branch for the change: `git switch -c fix/short-name`.
2. Commit small steps. Run the tests before pushing.
3. `git push -u origin fix/short-name`, then open a **pull request** into `main` on GitHub and describe what changed
   and how you checked it.
4. Review and merge it. Don't push straight to `main`.

Rules for this repo:
- Never commit `keys/`, `data/`, `.venv/` or real card numbers.
- Keep all cryptography in `common/crypto.py` and `common/keymanager.py`; don't add MD5, SHA-1 or home-made crypto.
- Add or update a test in `tests/` for every security feature you change.
- The spec of every arrow is `common/bce.py`: change it only to follow a change in the TD's figures. Keep the layers (boundary, controller, entity) as `tests/test_bce.py` checks them, and run `python scripts/bce_report.py --write` after moving code, so the line numbers in this README stay right.

## Version history

Earlier versions were built by the team in their own working repository. This repository holds the finalised prototype.

| Version | Date | What's in it |
|---|---|---|
| Unreleased | 5 Dec 2026 | Flow, routes, states, headers, event names and step order aligned to the TD's sequence diagrams: score before authorise, UNKNOWN and reconciliation, spg-worker (signed webhooks with retries, email), emailed step-up code, analyst approval triggers authorisation, `/v1/payment_sessions`, `SPG-*` headers, HMAC webhooks, per-step trace in the TD's wording; analyst sign-in with Argon2id + TOTP; code reorganised as Boundary / Control / Entity classes named as in the TD's sequence diagrams (Figures 10 to 17) and checked by `tests/test_bce.py`; idempotent refunds that cannot race; receipt card details taken from the vault; demo-only routes switchable off; security headers; virtualenvs removed from the repo |
| v0.2.0 | 4 Dec 2026 | Follows the team technical documentation: double-entry ledger bank, fraud scoring with step-up and analyst review, PayNow QR with a mock banking app, refunds, Ed25519 webhooks, refreshed page design, 49 tests |
| v0.1.0 | 4 Dec 2026 | First security prototype: card vault, signed requests, checksums, signed receipts, audit log, security panel, 20 tests |
