# SPG prototype: Secure Online Payment Gateway (FYP-26-S4-35)

A small, runnable version of our payment gateway that follows the team's *Preliminary Technical Documentation* (TD).
Its routes, states, headers, event names and the order of every step are taken from the TD's sequence diagrams
(Figures 10 to 14, 20 and 21) and its state machine (Figure 5). Each payment's outcome page lists what happened
using the **label and number printed on the matching arrow of those diagrams**, so the demo can be checked against
the figures line by line.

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
- [Checking the prototype against the sequence diagrams](#checking-the-prototype-against-the-sequence-diagrams)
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

| Folder / file | What's in it |
|---|---|
| `api/app.py` | All spg-api routes, the payment state machine (Figure 5), the step list, audit chain, sweeper |
| `api/staff.py` | Back-office sign-in, Figure 12: Argon2id password, TOTP code, sessions, lockout |
| `api/fraud.py` | Fraud Engine: score (0–100), band and reasons |
| `acquirer_sim/app.py` | Simulated Acquirer (authorise, status, refund) and the Simulated Bank's banking-app page |
| `vault/app.py` | Card iframe, tokenisation, authorisation through the acquirer |
| `worker/app.py` | Webhook delivery, email, UNKNOWN reconciliation (Figure 14) |
| `common/flows.py` | **The text and number of every arrow in the TD's sequence diagrams** |
| `common/schema.py` | Tables, named after the TD's entity relationship diagram |
| `common/keymanager.py` | Key Manager: `newDataKey()`, unwrap by KEK version |
| `common/crypto.py` | All the cryptography, in one place |
| `common/emvqr.py` | PayNow / SGQR (EMVCo) QR payload with CRC-16 |
| `common/acquirer_reply.py` | Checks the acquirer's ECDSA signature and nonce |
| `common/errors.py`, `common/headers.py`, `common/merchants.py`, `common/config.py` | One error format, browser security headers, the demo merchant, ports, keys and settings |
| `web/` | HTML pages: shop, checkout, outcome, back office, sign-in, bank app, security panel, dev inbox, receipt verify |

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

Money is asked for **once**, after the fraud score, as in Figure 10: the checkout confirms the card token, spg-api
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

Points (`api/fraud.py`): base 10; amount ≥ S$100 +40, ≥ S$300 +65, ≥ S$800 +85; card with no earlier successful
payment +5; `VELOCITY_CARD_10M` +30 when the card is used four times in ten minutes (declined attempts count: a run of
declines is what card testing looks like). Every reason has a code and a plain-language label. The shop's four prices
land in each band: S$12.90 Allow (10 or 15), S$149 Step-up (50 or 55), S$349 Hold (75 or 80), S$900 Block (100); the lower
number is for a card that has already paid successfully. PayNow is offered only when the band is Allow (tech doc 7.11.6).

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

1. **Shop, S$12.90 by card** (Figure 10, 20). The shop's server signs the request (`SPG-Key`, `SPG-Timestamp`,
   `SPG-Signature`, `Idempotency-Key`) and posts `/v1/payment_sessions`. On the checkout, enter an email and the card
   `4242 4242 4242 4242`: the card box is an iframe from the vault (a different origin), so the number never reaches
   spg-api. Score 15 (a new card), **Allow**, SUCCEEDED. The outcome page shows Figures 10 and 20 step by step, and Figure 14 as
   spg-worker delivers the signed webhook. Click **Verify this receipt** (valid), then **Change the amount, then
   verify** (not genuine).
2. **Step-up, S$149 grinder** (Figure 11). Score 50 (the card has paid before). The page says a code was emailed; open the **dev inbox** to read it.
   Try a wrong code first, then the right one. (Three wrong codes block the payment and put it in the review queue.)
3. **Hold and approve, S$349 machine** (Figure 13). Score 75, **HELD**. Open the security panel, section 2: the acquirer has
   no record of it, so nothing has been charged. Open **Back office**: you are sent to sign in (email and password from
   the terminal, then the code from the virtual authenticator, Figure 12). Approve with a reason. Only now does the
   authorisation go to the acquirer. The audit log shows `review.approve` before `payment.processing`.
4. **Block, S$900 bundle.** Score 95 to 100, BLOCKED, the acquirer is never contacted.
5. **PayNow** (Figure 21). Buy the S$12.90 item, choose **PayNow QR**, **Show PayNow QR**, then **Open mock banking
   app**. The app checks the CRC-16, amount and expiry; confirming sends SPG a signed callback and the checkout moves on
   by itself. (Try PayNow on the S$149 item: it is not offered, because the score is not Allow.)
6. **UNKNOWN and reconciliation** (Figure 14). Pay S$12.90 with card `4000 0000 0000 0119`. After about 10 seconds the page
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
| Create a session | `POST /v1/payment_sessions` with `SPG-Key`, `SPG-Timestamp` (Unix seconds), `SPG-Signature` = hex(HMAC-SHA256(secret, timestamp + "." + body)), `Idempotency-Key` | `api/app.py` |
| Checkout | `GET /checkout/{session}`, `POST /checkout/{session}/confirm` (token) | `api/app.py` |
| Step-up code | `POST /checkout/{session}/verify` | `api/app.py` |
| PayNow | `POST /checkout/{session}/paynow`, `POST /callbacks/paynow` | `api/app.py` |
| Sign in | `POST /auth/login`, `POST /auth/mfa` ("MFA required (pending session)") | `api/staff.py` |
| Back office | `GET /backoffice/reviews?status=HELD`, `POST /backoffice/reviews/{id}/decision` | `api/app.py` |
| Card vault | `POST /tokens`, `authorise(token, amount, nonce)` | `vault/app.py` |
| Other API routes | `GET /v1/payments/{id}`, `GET /v1/payments`, `POST /v1/refunds`, `GET /v1/receipts/{id}/verify` | `api/app.py` |
| States | CREATED, REQUIRES_ACTION, HELD, PROCESSING, SUCCEEDED, FAILED, BLOCKED, UNKNOWN, EXPIRED, REFUNDED | `api/app.py` `ALLOWED` |
| Events | `payment.succeeded`, `payment.failed`, `payment.held`, `payment.blocked`, `payment.expired`, `payment.refunded`; audit events `payment.created`, `login.success` | `api/app.py`, `api/staff.py` |
| Webhook headers | `SPG-Timestamp`, `SPG-Signature` (HMAC-SHA256 over timestamp + "." + body) | `worker/app.py` |
| Errors | `{ "error": { "code", "message", "request_id" } }`, for example `signature_invalid`, `idempotency_conflict` | `common/errors.py` |
| Tables | PAYMENT, PAYMENT_EVENT, RISK_ASSESSMENT, RECEIPT, REFUND, REVIEW_CASE, WEBHOOK_DELIVERY, AUDIT_EVENT | `common/schema.py` |
| Lifelines | Merchant server, Customer browser, spg-api, spg-vault, Fraud Engine, Key Manager, Simulated Acquirer, Simulated Bank, spg-worker, Audit Log | the services above |

## Checking the prototype against the sequence diagrams

- **On screen:** the outcome page (`/checkout/{id}/outcome`) groups the steps by figure, numbered as in the TD.
- **In code:** `common/flows.py` holds the label of every arrow, word for word. Each step is recorded only when it really
  happens, so a missing number means that arrow did not happen for that payment.
- **In tests:** `tests/test_e2e.py` ("flow fidelity") runs each scenario against the real services and asserts which
  steps are recorded, their wording, and the order of states (for example CREATED → PROCESSING → SUCCEEDED).
- **Steps SPG cannot see** are not listed: Figure 10 step 4 (the merchant redirecting the browser). Figure 13's steps 1 to 5
  (the analyst opening the queue and clicking Approve) are recorded when the decision arrives, as proof they happened.
- If a figure in the TD changes, change the matching lines in `common/flows.py`; the tests then show what no longer fits.
  The strings were typed from the diagrams, so a typo there would not be caught by the tests: read them against the
  figures once.

## What each security feature is, and where it is

| Feature | How | File |
|---|---|---|
| Card encryption | `newDataKey()` from the Key Manager (a fresh 256-bit key per card, wrapped with the master key by AES key wrap, RFC 3394), then AES-256-GCM. The token is the AAD, so a ciphertext cannot be moved to another row | `common/keymanager.py`, `vault/app.py` |
| Tokenisation | Card swapped for `tok_...`; spg-api only stores the token and last 4 digits. The vault, not the browser, tells spg-api the last 4 and brand, so a receipt cannot be forged | `vault/app.py`, `api/app.py` |
| One token, one payment | The vault refuses to use a token for a second payment | `vault/app.py` |
| Security code | Never written to disk; kept in memory for 60 seconds | `vault/app.py` |
| Acquirer reply authenticity | The acquirer signs every reply with ECDSA P-256; spg-vault checks the signature and that its nonce is echoed, then wipes the card number. A bad or late reply means UNKNOWN, never a guess | `acquirer_sim/app.py`, `common/acquirer_reply.py`, `vault/app.py` |
| Never charged twice | The acquirer returns the stored answer for a repeated payment; UNKNOWN payments are reconciled by asking, never re-submitted | `acquirer_sim/app.py`, `worker/app.py` |
| Merchant authentication | `SPG-Key` + HMAC-SHA256 over `timestamp.body`, 5-minute window | `api/app.py` `check_merchant` |
| Duplicate protection | Idempotency-Key: the same request twice gives the same session or refund, even sent at the same moment (the key is reserved before any money moves); the same key with a different request is refused (409 `idempotency_conflict`) | `api/app.py` |
| Amount cannot be changed in the browser | The amount is always read from the server's record, never from the browser. The checkout session token (HMAC) also binds payment, merchant, amount and expiry | `api/app.py` `check_session_token` |
| Transaction checksum | HMAC-SHA256 over `id, merchant_id, amount_cents, currency, state, card_token, version`, checked before every change | `api/app.py` `payment_mac` |
| State machine | Figure 5; illegal moves refused; every change is a PAYMENT_EVENT and an audit event | `api/app.py` `ALLOWED`, `save` |
| Fraud scoring and step-up | Bands Allow / Step-up / Hold / Block; emailed code stored as a hash, 3 tries, 5 minutes | `api/fraud.py`, `api/app.py` |
| PayNow QR | EMVCo / SGQR payload with CRC-16; the reference carries an HMAC; the bank's callback is ECDSA-signed; reference, amount, expiry and "not already paid" are re-checked | `common/emvqr.py`, `api/app.py` |
| Digital receipt | Ed25519 signature; public verify endpoints and public key | `api/app.py` |
| Signed webhooks | HMAC-SHA256 over timestamp + body with the merchant's secret, retried 1 m, 5 m, 30 m, 2 h, 6 h; the demo shop verifies before trusting | `worker/app.py`, `api/app.py` `demo_webhook` |
| Tamper-evident audit log | Each entry stores the SHA-256 of the previous entry; appending takes the write lock first so two writers cannot fork the chain | `api/app.py` `audit`, `verify_chain` |
| Staff sign-in | Argon2id password (19 MiB, 2 iterations), then TOTP (RFC 6238, a code works once); session in an HttpOnly, SameSite=Strict cookie, 15-minute idle timeout; 5 failures lock the email for 15 minutes; generic errors; TOTP secret stored encrypted; `login.success` and `login.failed` are audited | `api/staff.py` |
| Role check | The server checks the ANALYST role and an MFA-backed session on every back-office call; the decision is audited before the payment moves | `api/app.py` |
| No payment stuck | The sweeper moves interrupted PROCESSING payments to UNKNOWN, blocks abandoned step-ups, expires unreviewed holds and unpaid sessions | `api/app.py` `sweep_once` |
| Browser headers | No page can be framed; the card fields can be framed only by the checkout origin; `nosniff`, no referrer | `common/headers.py` |
| Service-to-service trust | A shared internal token header (stand-in for mutual TLS) | `vault/app.py`, `acquirer_sim/app.py` |
| Hashing | SHA-256 / HMAC-SHA256 only. No MD5 or SHA-1 anywhere | all |

## How this differs from the technical documentation

The prototype shows the payment core and its security. It is not a build of every module in the TD. Be ready to say this
when asked.

| Topic | TD | Prototype |
|---|---|---|
| Stack | React, Vite, FastAPI, PostgreSQL, Redis, Docker, Nginx | Plain HTML pages, FastAPI, SQLite, four local processes. The Redis queue is a table (`webhook_delivery`); sessions, lockout counters and attempt counters are rows too |
| Customers | Registered customers (TOTP or passkey step-up) and guests (emailed code) | **Guests only.** The Figure 11 `[Guest]` branch is built; the `[Registered customer]` branch is not |
| Accounts and login | Registration, Argon2id, mandatory TOTP or passkeys, RBAC, customer, merchant, analyst and admin portals | One seeded fraud analyst with Argon2id + TOTP and a server-side session. No registration, passkeys, recovery codes, other roles or portals; the merchant is a fixed demo shop |
| Mutual TLS, TLS 1.3, private CA | Drawn as notes on Figures 20 and 21 | Not built. Plain http on localhost; services trust a shared internal token; the PayNow callback is verified by an ECDSA signature, not mutual TLS |
| Key Manager | A service with key rotation | A class (`common/keymanager.py`) with `newDataKey()` and unwrap by version. No rotation |
| Cookie | `HttpOnly Secure` | `HttpOnly`, `SameSite=Strict`; `Secure` only with `SPG_COOKIE_SECURE=1`, because browsers refuse it on http |
| Security code | Kept in memory 60 s (Figure 20 step 7) | Same. A payment authorised later (after a step-up code or an analyst's approval) is therefore sent **without a CVC**, as a stored-credential payment. The TD does not say how it handles this |
| Acquirer and bank | Two boxes | One process plays both |
| Fraud engine | Velocity per card, email, IP and device; country mismatch; blocklists; Isolation Forest | Amount, new card and card velocity (declines counted). No model, device, IP, country or blocklists |
| Merchant API | Also `POST /v1/webhook_endpoints` and its test route | Not built: one fixed demo webhook endpoint and secret |
| Review queue | HELD cases | HELD cases, plus step-up failures as a read-only list (Figure 11 step 16 "add to review queue") |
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
- A step's wording comes from the TD: change `common/flows.py` only to follow a change in the TD's figures.

## Version history

Earlier versions were built by the team in their own working repository. This repository holds the finalised prototype.

| Version | Date | What's in it |
|---|---|---|
| Unreleased | 5 Dec 2026 | Flow, routes, states, headers, event names and step order aligned to the TD's sequence diagrams: score before authorise, UNKNOWN and reconciliation, spg-worker (signed webhooks with retries, email), emailed step-up code, analyst approval triggers authorisation, `/v1/payment_sessions`, `SPG-*` headers, HMAC webhooks, per-step trace in the TD's wording; analyst sign-in with Argon2id + TOTP; idempotent refunds that cannot race; receipt card details taken from the vault; demo-only routes switchable off; security headers; virtualenvs removed from the repo |
| v0.2.0 | 4 Dec 2026 | Follows the team technical documentation: double-entry ledger bank, fraud scoring with step-up and analyst review, PayNow QR with a mock banking app, refunds, Ed25519 webhooks, refreshed page design, 49 tests |
| v0.1.0 | 4 Dec 2026 | First security prototype: card vault, signed requests, checksums, signed receipts, audit log, security panel, 20 tests |
