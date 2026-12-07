# SPG prototype: Secure Online Payment Gateway (FYP-26-S4-35)

A small, runnable version of our payment gateway that follows the team's *Preliminary Technical Documentation*:
card and PayNow QR payments, a simulated bank with a double-entry ledger, fraud scoring with step-up, analyst
review, refunds and signed webhooks. On top of that it shows the security the supervisor asked about, running for
real: encryption, keys, hashing, digital signatures, checksums and service authentication.

It is not the final product (no Next.js, PostgreSQL or Docker yet). No real money and no real cards: the bank is a
simulator we wrote, and only the test cards below work.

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

**Common mac fix**
```brew install python@3.12
rm -rf .venv
/opt/homebrew/bin/python3.12 -m venv .venv    # on an Intel Mac: /usr/local/bin/python3.12
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python run.py
```

The first two lines are only needed once. Next time, just `cd` into the folder and run the last line.

Then open http://127.0.0.1:8000 in your browser. Press Ctrl+C in the terminal to stop.

### 3. Run the tests

- Windows: `.venv\Scripts\python -m pytest -q`
- Mac / Linux: `.venv/bin/python -m pytest -q`

### Good to know

- Keys are created on first run in `keys/` and the databases in `data/`. Each person gets their own.
  Both folders are in `.gitignore`: **never commit them**. Delete both folders to start again with new keys.
- Ports 8000, 8001 and 8002 must be free. If one is taken, set a different one before running, for example
  `$env:SPG_API_PORT="9000"` then run as usual (PowerShell), or `SPG_API_PORT=9000 .venv/bin/python run.py` (Mac/Linux). Also `SPG_VAULT_PORT`, `SPG_BANK_PORT`.
- Getting updates from the team: `git pull`, then rerun the pip install line if `requirements.txt` changed.

## The three services

| Service | Port | Job | Sees card numbers? |
|---|---|---|---|
| `api/` spg-api | 8000 | Payments API, checkout, fraud scoring, refunds, webhooks, receipts, audit log, analyst page, demo shop | **No**, only tokens |
| `vault/` spg-vault | 8001 | Card-field iframe, encrypts cards, forwards the card to the bank | Yes, in memory only |
| `bank_sim/` Simulated Bank | 8002 | Accounts, holds, double-entry ledger; the mock banking app at `/app` | Yes (it is the bank) |

| Folder / file | What's in it |
|---|---|
| `api/app.py` | All spg-api routes, the payment state machine, webhooks, audit chain |
| `api/fraud.py` | Fraud score (0–100) and band |
| `bank_sim/app.py` | Ledger engine: authorise (hold), capture, release, refund, ledger check; PayNow bank app |
| `vault/app.py` | Card iframe, tokenisation, envelope encryption |
| `common/crypto.py` | All the cryptography, in one place |
| `common/emvqr.py` | PayNow / SGQR (EMVCo) QR payload with CRC-16 |
| `common/bank_reply.py` | Checks the bank's ECDSA signature and nonce |
| `common/config.py` | Ports, keys, demo merchant |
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

| Fraud score | Band | What happens |
|---|---|---|
| 0–39 | allow | Captured at once |
| 40–59 | stepup | Card: one-time code needed (shown on screen in the sandbox). PayNow skips it, the bank app already authenticated the payer |
| 60–84 | hold | Waits for an analyst on `/analyst` |
| 85+ | block | Hold released, nothing charged |

Points: base 5; amount ≥ S$100 +40, ≥ S$300 +65, ≥ S$800 +85; new payer +10; 3 or more payments in 10 minutes +30
(`api/fraud.py`). The shop's four prices land in each band: S$12.90 allow, S$149 stepup, S$349 hold, S$900 block.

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
   **Fraud analyst** (`/analyst`) and Approve (captured) or Reject (released) with a reason.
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
| `GET /api/reviews`, `POST /v1/reviews/{id}/decision` | Analyst page | Held payments; approve or reject with a reason |
| `POST /v1/receipts/verify`, `GET /v1/keys/signing` | Anyone | Check a receipt; SPG's Ed25519 public key |

Webhooks to the merchant (`payment.settled`, `payment.held`, `payment.blocked`, `payment.declined`,
`payment.refunded`, ...) carry `SPG-Timestamp`, `SPG-Key-Id` and `SPG-Signature` (Ed25519 over `timestamp.body`).

## What each security feature is, and where it is

| Feature | How | File |
|---|---|---|
| Card encryption | AES-256-GCM, a new data key per card, data key wrapped with the master key (AES key wrap, RFC 3394). Token used as AAD so ciphertext cannot be moved to another row | `common/crypto.py`, `vault/app.py` |
| Tokenisation | Card swapped for `tok_...`; spg-api only stores the token and last 4 digits | `vault/app.py` |
| Security code | Never written to disk; kept in memory for 2 minutes then deleted | `vault/app.py` |
| Merchant authentication | API key + HMAC-SHA256 over `timestamp.body`, 5-minute window | `api/app.py` `check_merchant` |
| Duplicate protection | Idempotency-Key: the same request twice gives the same payment | `api/app.py` |
| Amount cannot be changed in the browser | Checkout session token signed with HMAC; amount always read from the server | `api/app.py` `check_session_token` |
| Transaction checksum | HMAC-SHA256 over each payment row, checked before every change | `api/app.py` `payment_mac` |
| State machine | The doc's states (created … refunded, see above); illegal moves refused | `api/app.py` `ALLOWED` |
| Bank reply authenticity | Bank signs every reply with ECDSA P-256; spg-api checks the signature and that its nonce is echoed | `bank_sim/app.py`, `common/bank_reply.py` |
| Double-entry ledger | Every money movement is two entries that sum to zero; balances are replayed from the ledger to catch direct edits | `bank_sim/app.py` `ledger` |
| Fraud scoring and step-up | Score bands allow / stepup / hold / block; one-time code stored as a hash, 3 tries | `api/fraud.py`, `api/app.py` |
| PayNow QR | EMVCo / SGQR payload with CRC-16/CCITT-FALSE; bank callback signed with HMAC-SHA256; amount and reference re-checked | `common/emvqr.py`, `api/app.py` |
| Digital receipt | Ed25519 signature; public verify endpoint and public key | `api/app.py` |
| Signed webhooks | Ed25519 over `timestamp.body`; the demo shop verifies before trusting | `api/app.py` `send_webhook`, `demo_webhook` |
| Tamper-evident audit log | Each entry stores SHA-256 of the previous entry | `api/app.py` `audit`, `verify_chain` |
| Service-to-service trust | Shared internal token header (stand-in for mutual TLS) | `vault/app.py`, `bank_sim/app.py` |
| Bank card data | The bank stores an HMAC fingerprint of each card number, not the number | `bank_sim/app.py` |
| Hashing | SHA-256 / HMAC-SHA256 only. No MD5 or SHA-1 anywhere | all |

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
| [v0.2.0](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases/tag/v0.2.0) | 4 Dec 2026 | Follows the team technical documentation: double-entry ledger bank, fraud scoring with step-up and analyst review, PayNow QR with a mock banking app, refunds, Ed25519 webhooks, refreshed page design, 49 tests |
| [v0.1.0](https://github.com/yeeeeeeeeeeettt/spg-prototype/releases/tag/v0.1.0) | 4 Dec 2026 | First security prototype: card vault, signed requests, checksums, signed receipts, audit log, security panel, 20 tests |

To make the next release: on GitHub open **Releases → Draft a new release**, create a new tag (for example `v0.2.0`),
click **Generate release notes**, then **Publish**. Add a row to the table above.
