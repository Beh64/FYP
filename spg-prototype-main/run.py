"""Start all four services with one command:  python run.py

  spg-api    http://127.0.0.1:8000   checkout, payments, fraud engine, review queue, audit log, demo shop
  spg-vault  http://127.0.0.1:8001   card fields iframe, encryption, tokens, talks to the acquirer
  acquirer   http://127.0.0.1:8002   Simulated Acquirer (cards) and Simulated Bank (the PayNow banking-app page, /app)
  spg-worker (no port)               signed webhooks with retries, email, reconciling UNKNOWN payments

Ctrl+C stops everything.
"""
import subprocess
import sys
import time
from pathlib import Path

from common import config

ROOT = Path(__file__).resolve().parent
SERVICES = [("acquirer", ["-m", "uvicorn", "acquirer_sim.app:app", "--host", config.HOST, "--port",
                          str(config.ACQUIRER_PORT), "--log-level", "warning"], f"port {config.ACQUIRER_PORT}"),
            ("spg-vault", ["-m", "uvicorn", "vault.app:app", "--host", config.HOST, "--port",
                           str(config.VAULT_PORT), "--log-level", "warning"], f"port {config.VAULT_PORT}"),
            ("spg-api", ["-m", "uvicorn", "api.app:app", "--host", config.HOST, "--port",
                         str(config.API_PORT), "--log-level", "warning"], f"port {config.API_PORT}"),
            ("spg-worker", ["-m", "worker.app"], "background jobs")]


def main() -> None:
    config.ensure_keys()   # create keys once, before the services read them
    procs = []
    for name, args, where in SERVICES:
        procs.append(subprocess.Popen([sys.executable, *args], cwd=ROOT))
        print(f"  started {name:<10} {where}")
    print(f"\nOpen {config.API_ORIGIN}  (security panel: {config.API_ORIGIN}/security)")
    print(f"\nFraud analyst sign-in ({config.API_ORIGIN}/backoffice):  email '{config.DEMO_ANALYST_EMAIL}'  "
          f"password '{config.staff_secret('analyst_password')}'")
    print(f"Its 6-digit code: {config.API_ORIGIN}/dev/authenticator (demo mode), or scan the QR there with a phone app.")
    print(f"Emails (receipts, step-up codes) appear in {config.API_ORIGIN}/dev/inbox (demo mode).")
    print("\nCtrl+C to stop.\n")
    try:
        while all(p.poll() is None for p in procs):
            time.sleep(0.5)
        print("A service stopped unexpectedly; shutting down the others.")
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            p.wait()


if __name__ == "__main__":
    main()
