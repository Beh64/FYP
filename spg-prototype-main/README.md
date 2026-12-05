# SPG prototype: Secure Online Payment Gateway (FYP-26-S4-35)

A small, runnable version of our payment gateway that follows the team's *Preliminary Technical Documentation*:
card and PayNow QR payments, a simulated bank with a double-entry ledger, fraud scoring with step-up, analyst
review, refunds and signed webhooks. On top of that it shows the security the supervisor asked about, running for
real: encryption, keys, hashing, digital signatures, checksums and service authentication.

It is not the final product (no React/Vite, PostgreSQL, Redis or Docker yet; see
[How this differs from the technical documentation](#how-this-differs-from-the-technical-documentation)).
No real money and no real cards: the bank is a simulator we wrote, and only the test cards below work.

**Current version:** [v0.2.0 – Follows the team technical documentation](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases/tag/v0.2.0)
· [All releases](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases)
· [Task board](https://github.com/users/yeeeeeeeeeeettt/projects/2)

## Contents

- [Run it](#run-it)
- [The three services](#the-three-services)
- [How a payment works](#how-a-payment-works)
- [Test cards and accounts](#test-cards-and-accounts)
- [Demo script](#demo-script-about-8-minutes)
- [API routes](#api-routes)
- [Security features](#what-each-security-feature-is-and-where-it-is)
- [How this differs from the technical documentation](#how-this-differs-from-the-technical-documentation)
- [Working on the code](#working-on-the-code)
- [Releases](#releases)

## Run it

You need **Git** and **Python 3.11 or newer** (check with `python --version`; on Mac/Linux it may be `python3`).
It works from any folder: all commands below are run from inside the project folder, wherever you cloned it.

### 1. Get the code (once)

```bash
git clone https://github.com/yeeeeeeeeeeettt/spg-prototype.git
cd spg-prototype
```

No Git? Download the **Source code (zip)** from the [latest release](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases/latest),
unzip it and open a terminal in that folder. (You won't get updates with `git pull` this way.)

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

The terminal also prints the **fraud analyst sign-in** (user `analyst`, a random password made on first run).
The analyst page asks for a 6-digit code as well: open http://127.0.0.1:8000/dev/authenticator (the stand-in for a
phone's authenticator app) or scan the QR code on that page with a real authenticator app.

### 3. Run the tests

- Windows: `.venv\Scripts\python -m pytest -q`
- Mac / Linux: `.venv/bin/python -m pytest -q`

### Good to know

- Keys (including the analyst's generated password and authenticator secret) are created on first run in `keys/`
  and the databases in `data/`. Each person gets their own. Both folders are in `.gitignore`: **never commit
  them**. Delete both folders to start again with new keys.
- Settings (environment variables, all optional):

  | Variable | Default | What it does |
  |---|---|---|
  | `SPG_DEMO_MODE` | `1` | `0` turns off the security panel, the "attacker" buttons, the data reset and the virtual authenticator: they answer 404 and disappear from `/docs` |
  | `SPG_COOKIE_SECURE` | `0` | `1` marks the sign-in cookie `Secure` (use when served over HTTPS) |
  | `SPG_HELD_HOURS` | `24` | How long an analyst has to decide a held payment before it expires and the hold is released |
  | `SPG_SWEEP_SECONDS` | `30` | How often the sweeper looks for payments to expire |
- Ports 8000, 8001 and 8002 must be free. If one is taken, set a different one before running, for example
  `$env:SPG_API_PORT="9000"` then run as usual (PowerShell), or `SPG_API_PORT=9000 .venv/bin/python run.py` (Mac/Linux). Also `SPG_VAULT_PORT`, `SPG_BANK_PORT`.
- Getting updates from the team: `git pull`, then rerun the pip install line if `requirements.txt` changed.

## The three services

| Service | Port | Job | Sees card numbers? |
|---|---|---|---|
| `api/` spg-api | 8000 | Payments API, checkout, fraud scoring, refunds, webhooks, receipts, audit log, analyst sign-in and review page, expiry sweeper, demo shop | **No**, only tokens |
| `vault/` spg-vault | 8001 | Card-field iframe, encrypts cards, forwards the card to the bank | Yes, in memory only |
| `bank_sim/` Simulated Bank | 8002 | Accounts, holds, double-entry ledger; the mock banking app at `/app` | Yes (it is the bank) |

| Folder / file | What's in it |
|---|---|
| `api/app.py` | All spg-api routes, the payment state machine, webhooks, audit chain, expiry sweeper |
| `api/staff.py` | Back-office sign-in: Argon2id password, TOTP code, sessions, lockout |
| `api/fraud.py` | Fraud score (0–100), band and plain-language reasons |
| `bank_sim/app.py` | Ledger engine: authorise (hold), capture, release, refund, ledger check; PayNow bank app |
| `vault/app.py` | Card iframe, tokenisation, envelope encryption |
| `common/crypto.py` | All the cryptography, in one place |
| `common/emvqr.py` | PayNow / SGQR (EMVCo) QR payload with CRC-16 |
| `common/bank_reply.py` | Checks the bank's ECDSA signature and nonce |
| `common/headers.py` | Browser security headers (frame and content rules) |
| `common/config.py` | Ports, keys, settings, demo merchant |
| `web/` | HTML pages: shop, checkout, result, analyst, bank app, security panel, receipt verify |

## How a payment works

Money moves in two steps, like a real card payment: the bank first puts a **hold** on the payer's funds
(reserved, not taken), SPG scores the payment for fraud, then the hold is either **captured** (money moves) or
**released** (nothing is charged).

```
created ──> authorised ──> captured ──> settled ──> refunded
   │            │  ├─> requires_action (OTP) ──> captured / blocked
   │            │  ├─> held (analyst) ──────────> captured / blocked / expired
   │            │  └─> blocked
   ├─> declined (bank said no)
   └─> expired
```

A partial refund keeps the payment `settled`; refunding the rest makes it `refunded`. Any other change is refused.

Money never stays reserved for ever. A sweeper checks every 30 seconds and releases the hold of a payment that
stopped moving: a step-up code not entered within **5 minutes** (payment `blocked`), a held payment nobody reviewed
within **24 hours** (`expired`), a payment stuck in `authorised` for 2 minutes after an interrupted request
(`blocked`), and a checkout session left unpaid for 30 minutes (`expired`).

| Fraud score | Band | What happens |
|---|---|---|
| 0–39 | allow | Captured at once |
| 40–59 | stepup | Card: one-time code needed (shown on screen in the sandbox). PayNow skips it, the bank app already authenticated the payer |
| 60–84 | hold | Waits for an analyst on `/analyst` |
| 85+ | block | Hold released, nothing charged |

Points: base 5; amount ≥ S$100 +40, ≥ S$300 +65, ≥ S$800 +85; new payer +10; 4 or more earlier attempts from the
same payer in 10 minutes +35 (`api/fraud.py`). Declined attempts count too, because a run of declines is what card
testing looks like. Every reason has a plain-language label, shown to analysts and on the result page. The shop's
four prices land in each band: S$12.90 allow, S$149 stepup, S$349 hold, S$900 block. Buy the S$12.90 item five
times in a row to see the velocity rule ask for a code on the fifth.

## Test cards and accounts

Each card belongs to an account at the Simulated Bank. The same accounts log in to the mock banking app for PayNow.

| Card number | Account | Starting balance | Result |
|---|---|---|---|
| 4242 4242 4242 4242 | Alice Tan | S$5,000 | Approved (Visa) |
| 5555 5555 5555 4444 | Bob Lim | S$50 | Approved up to S$50, then `insufficient_funds` |
| 4000 0000 0000 0002 | Carol Ng | S$500 | Card blocked by the bank: `do_not_honour` (Carol can still pay by PayNow) |
| 4000 0000 0000 9995 | Dan Lee | S$5 | `insufficient_funds` |

Any future expiry (for example 12/30) and any 3-digit security code. The merchant account `acct_merchant_demo` starts at S$0.
**Reset demo data** on the security panel puts every balance back.

## Demo script (about 8 minutes)

Before you start, open the security panel and press **Reset demo data**. The fraud score counts a payer's attempts in
the last 10 minutes, so payments left over from a rehearsal would change the scores below.

1. **Shop** (`/`): buy the **S$12.90** house blend. The shop's server signs the request (HMAC-SHA256 with timestamp
   and Idempotency-Key) and SPG checks it before creating the payment.
2. **Checkout, card**: the card box is an iframe from the vault (port 8001, a different origin), so the card
   number never reaches spg-api. Pay with 4242 4242 4242 4242: score 5, **allow**, settled at once.
3. **Result page**: the fraud check card, the step-by-step trace, and the Ed25519-signed receipt. Click
   **Verify this receipt** (valid), then **Change the amount, then verify** (not genuine).
4. **Step-up**: buy the **S$149** grinder, pay by card. Score 55, the page asks for a one-time code (the sandbox
   shows it). Enter it and the hold is captured.
5. **PayNow QR**: buy the S$12.90 item again, choose **PayNow QR**, **Show PayNow QR**, then **Open mock banking app**.
   The app reads the QR, shows the CRC-16 check, and you confirm as a customer. The bank sends SPG a signed callback
   and the checkout moves to the result page by itself.
6. **Analyst**: buy the **S$349** machine by card. It is **held**; the money is reserved, not taken. Open
   **Fraud analyst** (`/analyst`): without signing in you are sent to the sign-in page. Sign in as `analyst` with the
   password from the terminal, then the code from `/dev/authenticator`. Approve (captured) or Reject (released) with a
   reason. The audit log records the decision under `analyst:analyst`.
7. **Block**: the **S$900** bundle scores 85+ and is blocked; Alice's hold is released.
8. **Refund**: back on the shop, the merchant's orders table has **Refund**. Try part of an amount, then the rest.
   The shop's webhook table shows each event with a verified Ed25519 signature.
9. **Security panel** (`/security`):
   - Bank: balances, reserved funds and the ledger. Every transaction's entries sum to zero; **Add S$500 to Alice**
     edits the bank DB directly and the ledger check shows MISMATCH.
   - Card vault: only ciphertext and a wrapped key are stored.
   - **Edit amount in DB** on a payment: its checksum turns TAMPERED and SPG refuses to touch it.
   - **Edit the first audit entry**: the hash chain shows BROKEN at that entry.
10. `/docs` shows every API route (FastAPI generates it).

## API routes

Merchant routes need `X-Api-Key`, `X-Timestamp` (ISO 8601, 5-minute window) and
`X-Signature = HMAC-SHA256(secret, timestamp + "." + body)`; POSTs also need `Idempotency-Key`.

| Route | Who calls it | What it does |
|---|---|---|
| `POST /v1/payments` | Merchant server | Create a payment; returns `payment_id`, `checkout_url`, `expires_at` |
| `GET /v1/payments/{id}` | Merchant server | Payment status |
| `POST /v1/refunds` | Merchant server | Full or partial refund |
| `POST /v1/payments/{id}/card` | Checkout page | Pay with a vault card token (session token required) |
| `POST /v1/payments/{id}/stepup` | Checkout page | One-time code for the stepup band (3 tries) |
| `POST /v1/paynow/{id}/qr` | Checkout page | PayNow QR payload and image |
| `POST /v1/paynow/callback` | Simulated Bank | Payer confirmed in the bank app (HMAC-signed by the bank) |
| `POST /v1/auth/login`, `POST /v1/auth/mfa`, `POST /v1/auth/logout`, `GET /api/auth/me` | Sign-in page | Analyst sign-in in two steps (password, then code) and sign-out |
| `GET /api/reviews`, `POST /v1/reviews/{id}/decision` | Analyst page (**signed-in analyst only**) | Held payments; approve or reject with a reason |
| `POST /v1/receipts/verify`, `GET /v1/keys/signing` | Anyone | Check a receipt; SPG's Ed25519 public key |

Webhooks to the merchant (`payment.settled`, `payment.held`, `payment.blocked`, `payment.declined`,
`payment.refunded`, ...) carry `SPG-Timestamp`, `SPG-Key-Id` and `SPG-Signature` (Ed25519 over `timestamp.body`).

## What each security feature is, and where it is

| Feature | How | File |
|---|---|---|
| Card details on receipts | The vault reports the last 4 digits and brand for a token; the browser's claim is ignored, so a receipt cannot be forged | `vault/app.py`, `api/app.py` |
| Card encryption | AES-256-GCM, a new data key per card, data key wrapped with the master key (AES key wrap, RFC 3394). Token used as AAD so ciphertext cannot be moved to another row | `common/crypto.py`, `vault/app.py` |
| Tokenisation | Card swapped for `tok_...`; spg-api only stores the token and last 4 digits | `vault/app.py` |
| Security code | Never written to disk; kept in memory for 2 minutes then deleted | `vault/app.py` |
| Merchant authentication | API key + HMAC-SHA256 over `timestamp.body`, 5-minute window | `api/app.py` `check_merchant` |
| Duplicate protection | Idempotency-Key: the same request twice gives the same payment or refund, even when sent at the same moment (the key is reserved before any money moves); the same key with a different request is refused (409) | `api/app.py` |
| Staff sign-in | Argon2id password (19 MiB, 2 iterations), then TOTP (RFC 6238, a code works once); session in an HttpOnly, SameSite=Strict cookie, 15-minute idle timeout; 5 failures lock the username for 15 minutes; generic errors; TOTP secret stored encrypted; every sign-in and failure is audited | `api/staff.py` |
| No money stuck on hold | Sweeper releases abandoned step-ups, unreviewed held payments and interrupted requests | `api/app.py` `sweep_once` |
| Browser headers | No page can be framed; the card fields can be framed only by the checkout origin; `nosniff`, no referrer | `common/headers.py` |
| Amount cannot be changed in the browser | The amount is always read from the server's record, never from the browser. The checkout session token (HMAC) also binds payment, merchant, amount and expiry | `api/app.py` `check_session_token` |
| Transaction checksum | HMAC-SHA256 over each payment row, checked before every change | `api/app.py` `payment_mac` |
| State machine | The doc's states (created … refunded, see above); illegal moves refused | `api/app.py` `ALLOWED` |
| Bank reply authenticity | Bank signs every reply with ECDSA P-256; spg-api checks the signature and that its nonce is echoed | `bank_sim/app.py`, `common/bank_reply.py` |
| Double-entry ledger | Every money movement is two entries that sum to zero; balances are replayed from the ledger to catch direct edits | `bank_sim/app.py` `ledger` |
| Fraud scoring and step-up | Score bands allow / stepup / hold / block; one-time code stored as a hash, 3 tries, valid 5 minutes | `api/fraud.py`, `api/app.py` |
| PayNow QR | EMVCo / SGQR payload with CRC-16/CCITT-FALSE; bank callback signed with HMAC-SHA256; amount and reference re-checked | `common/emvqr.py`, `api/app.py` |
| Digital receipt | Ed25519 signature; public verify endpoint and public key | `api/app.py` |
| Signed webhooks | Ed25519 over `timestamp.body`; the demo shop verifies before trusting | `api/app.py` `send_webhook`, `demo_webhook` |
| Tamper-evident audit log | Each entry stores SHA-256 of the previous entry | `api/app.py` `audit`, `verify_chain` |
| Service-to-service trust | Shared internal token header (stand-in for mutual TLS) | `vault/app.py`, `bank_sim/app.py` |
| Bank card data | The bank stores an HMAC fingerprint of each card number, not the number | `bank_sim/app.py` |
| Hashing | SHA-256 / HMAC-SHA256 only. No MD5 or SHA-1 anywhere | all |

## How this differs from the technical documentation

The prototype shows the payment core and its security. It is not a build of every module in the technical
documentation (TD). Be ready to say this when asked.

| Topic | TD | Prototype |
|---|---|---|
| Stack | React, Vite, FastAPI, PostgreSQL, Redis, Docker, Nginx | Plain HTML pages, FastAPI, SQLite, three local processes |
| Accounts and login | Registration, Argon2id, mandatory TOTP or passkeys, RBAC, customer, merchant, analyst and admin portals | One seeded fraud analyst with Argon2id + TOTP and a server-side session. No registration, passkeys, recovery codes, other roles or portals; the merchant is a fixed demo shop |
| Payment states | CREATED, REQUIRES_ACTION, HELD, PROCESSING, SUCCEEDED, FAILED, BLOCKED, **UNKNOWN**, EXPIRED, REFUNDED | created, authorised, requires_action, held, captured, settled, refunded, declined, blocked, expired. **No UNKNOWN state or reconciliation yet**: a bank reply that is lost after the bank acted is not resolved automatically (the sweeper records it in the audit log and retries) |
| Bank | Simulated Acquirer (approve or decline) | Simulated Bank with accounts, holds and a double-entry ledger, which goes further than the TD |
| Service trust | Mutual TLS with a private CA | A shared internal token header (stand-in) |
| Merchant API | `POST /v1/payment_sessions`; headers `SPG-Key`, `SPG-Timestamp` (Unix), `SPG-Signature` | `POST /v1/payments`; headers `X-Api-Key`, `X-Timestamp` (ISO 8601), `X-Signature` |
| Webhooks | HMAC-SHA256 per merchant secret, retried by a worker | Ed25519 with one SPG key, one attempt, sent inside the request |
| Fraud engine | Velocity per card, email, IP and device; country mismatch; blocklists; Isolation Forest | Amount, new payer and per-account velocity (declines counted). No model, device, IP, country or blocklists |
| Tamper protection | Integrity MAC on payments, hash-chained audit log | Same. The MAC covers the main fields (not risk fields or receipts) |

## Working on the code

1. Pick an issue on the board, assign yourself and move it to **In Progress**.
2. Make a branch for it: `git switch -c 6-paynow` (issue number + short name).
3. Commit small steps. Run the tests before pushing.
4. `git push -u origin 6-paynow`, then open a **pull request** on GitHub. Write `Closes #6` in the description
   so the issue closes when it is merged.
5. Someone else in the team reviews and merges it. Don't push straight to `main`.

Rules for this repo:
- Never commit `keys/`, `data/`, `.venv/` or real card numbers.
- Keep all cryptography in `common/crypto.py`; don't add MD5, SHA-1 or home-made crypto.
- Add or update a test in `tests/` for every security feature you change.

## Releases

Each working milestone gets a release so we can show progress and anyone can download that exact version.

| Version | Date | What's in it |
|---|---|---|
| Unreleased | 5 Dec 2026 | Analyst sign-in with Argon2id + TOTP; expiry sweeper and 5-minute step-up code; idempotent refunds that cannot race; receipt card details taken from the vault; declined attempts count towards velocity; plain-language fraud reasons; demo-only routes switchable off; security headers; virtualenvs removed from the repo; 77 tests |
| [v0.2.0](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases/tag/v0.2.0) | 4 Dec 2026 | Follows the team technical documentation: double-entry ledger bank, fraud scoring with step-up and analyst review, PayNow QR with a mock banking app, refunds, Ed25519 webhooks, refreshed page design, 49 tests |
| [v0.1.0](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases/tag/v0.1.0) | 4 Dec 2026 | First security prototype: card vault, signed requests, checksums, signed receipts, audit log, security panel, 20 tests |

To make the next release: on GitHub open **Releases → Draft a new release**, create a new tag (for example `v0.2.0`),
click **Generate release notes**, then **Publish**. Add a row to the table above.
