"""Start all three services with one command:  python run.py

  spg-api    http://127.0.0.1:8000   payments API, checkout, fraud, analyst, shop, audit log
  spg-vault  http://127.0.0.1:8001   card fields iframe, encryption, tokens
  bank_sim   http://127.0.0.1:8002   simulated bank: ledger, holds, mock banking app at /app

Ctrl+C stops everything.
"""
import subprocess
import sys
import time
from pathlib import Path

from common import config

ROOT = Path(__file__).resolve().parent
SERVICES = [("bank_sim", "bank_sim.app:app", config.BANK_PORT),
            ("spg-vault", "vault.app:app", config.VAULT_PORT),
            ("spg-api", "api.app:app", config.API_PORT)]


def main() -> None:
    config.ensure_keys()   # create keys once, before the services read them
    procs = []
    for name, target, port in SERVICES:
        procs.append(subprocess.Popen([sys.executable, "-m", "uvicorn", target, "--host", config.HOST,
                                       "--port", str(port), "--log-level", "warning"], cwd=ROOT))
        print(f"  started {name:<9} on port {port}")
    print(f"\nOpen {config.API_ORIGIN}  (security panel: {config.API_ORIGIN}/security)")
    print(f"\nFraud analyst sign-in ({config.API_ORIGIN}/analyst):  user '{config.DEMO_ANALYST_USER}'  "
          f"password '{config.staff_secret('analyst_password')}'")
    print(f"Its 6-digit code: {config.API_ORIGIN}/dev/authenticator (demo mode), or scan the QR there with a phone app.")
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
