#!/usr/bin/env python3
"""Installs what PhishHunter needs and writes a first config.json."""

import json
import subprocess
import sys
from pathlib import Path

CONFIG = {
    "api_keys": {"virustotal": ""},
    "detection_settings": {"confidence_threshold": 0.3, "max_workers": 5, "timeout": 10},
}


def main():
    if sys.version_info < (3, 7):
        sys.exit(f"Python 3.7 or later is needed, this is {sys.version.split()[0]}")

    here = Path(__file__).resolve().parent
    subprocess.run([sys.executable, '-m', 'pip', 'install', '-r', str(here / 'requirements.txt')], check=True)

    config = here / 'config.json'
    if config.exists():
        print("config.json is already there, so it stays as it is.")
    else:
        config.write_text(json.dumps(CONFIG, indent=2) + "\n")
        print(f"Wrote {config}. Put your VirusTotal key in it to add reputation to the check.")

    print("\nTry it:  python phishhunter.py https://secure-login-verify.bank.example/account")


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(1)
    except subprocess.CalledProcessError as error:
        sys.exit(f"The install stopped: {error}")
