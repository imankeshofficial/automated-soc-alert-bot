#!/usr/bin/env python3
"""
SIEM Alert Automation - Splunk + Python
=======================================

Purpose
-------
Queries Splunk through its REST API for repeated failed Windows logons
(EventCode 4625), classifies each finding by severity and network scope,
records it in a CSV incident log and sends an alert to Telegram
(and, optionally, by e-mail).

Data flow
---------
Windows 10 (Universal Forwarder) -> Splunk indexer (index "windows")
    -> Splunk REST API (port 8089) -> this script
    -> Telegram alert / e-mail alert / incidents.csv

Requirements
------------
* Python 3.8 or later
* The "requests" package:  py -m pip install requests

Setup (one time)
----------------
1. Fill in the three values marked PASTE_... in the CONFIGURATION section below.
   Replace ONLY the text between the quotation marks and keep the quotation marks.

       Before:  SPLUNK_PASSWORD = "PASTE_YOUR_SPLUNK_PASSWORD_HERE"
       After:   SPLUNK_PASSWORD = "MySplunkPassword"

2. Save the file.

Usage (Windows PowerShell, run from the folder that contains this file)
-----------------------------------------------------------------------
    py splunk_alert_bot_v3.py test     Send a test alert (verifies the Telegram settings)
    py splunk_alert_bot_v3.py          Run a single detection cycle against Splunk
    py splunk_alert_bot_v3.py loop     Run a detection cycle every CHECK_INTERVAL seconds

Security note
-------------
Once configured, this file contains credentials. Do not share it, and crop the
CONFIGURATION section out of any screenshot used in the project report.
"""

import csv
import ipaddress
import json
import os
import smtplib
import sys
import time
from datetime import datetime
from email.message import EmailMessage

import requests
import urllib3

# The lab uses Splunk's default self-signed certificate, so TLS certificate
# verification is disabled for the REST calls and the related warning is
# suppressed. This is acceptable for an isolated lab only, not for production.
urllib3.disable_warnings()

# =============================================================================
# CONFIGURATION
# =============================================================================

# --- Splunk server ------------------------------------------------------------
# IP address of the Ubuntu VM that runs Splunk (run "hostname -I" on that VM).
# Port 8089 is Splunk's management (REST API) port.
SPLUNK_URL = "https://192.168.1.100:8089"

# Splunk administrator account created during installation.
SPLUNK_USER = "admin"

# REQUIRED. Password of the Splunk administrator account.
SPLUNK_PASSWORD = "PASTE_YOUR_SPLUNK_PASSWORD_HERE"

# --- Telegram -----------------------------------------------------------------
# REQUIRED. Bot token issued by @BotFather when the bot was created.
TELEGRAM_BOT_TOKEN = "PASTE_YOUR_TELEGRAM_BOT_TOKEN_HERE"

# REQUIRED. Numeric chat ID of the account that should receive alerts.
# Keep it inside the quotation marks, for example: "123456789".
# Note: that account must have pressed START in the bot's chat at least once.
TELEGRAM_CHAT_ID = "PASTE_YOUR_CHAT_ID_HERE"

# --- E-mail (optional) ---------------------------------------------------------
# Leave all three values empty ("") to disable e-mail alerts.
# For Gmail, EMAIL_APP_PASSWORD must be an "App Password" (2-Step Verification
# has to be enabled on the account); the normal account password will not work.
EMAIL_FROM = ""
EMAIL_APP_PASSWORD = ""
EMAIL_TO = ""

# --- Detection settings ---------------------------------------------------------
CHECK_INTERVAL = 30     # Seconds between detection cycles in "loop" mode.
LOOKBACK = "-60m"        # Time window analysed by Splunk (last 60 minutes).
THRESHOLD = 5            # Minimum number of failed logons that raises an alert.
HIGH_THRESHOLD = 20      # Failed logon count at or above which severity is HIGH.

# =============================================================================
# END OF CONFIGURATION - no changes are needed below this line
# =============================================================================

# The incident log is stored next to this script.
CSV_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "incidents.csv")

# Splunk search used for detection.
# In a 4625 event, Account_Name is a multivalue field (the first value is the
# subject account, usually "-", and the last value is the targeted account).
# mvindex(Account_Name, -1) therefore extracts the account that was attacked.
SPL = (
    'search index=windows sourcetype="WinEventLog:Security" EventCode=4625 '
    f"earliest={LOOKBACK} "
    "| eval target_user=mvindex(Account_Name, -1) "
    '| where isnotnull(target_user) AND target_user!="-" '
    "| stats count by Source_Network_Address, target_user "
    f"| where count >= {THRESHOLD}"
)


def validate_config(mode):
    """Stop with a clear message if a required setting has not been filled in."""
    required = {
        "TELEGRAM_BOT_TOKEN": TELEGRAM_BOT_TOKEN,
        "TELEGRAM_CHAT_ID": TELEGRAM_CHAT_ID,
    }
    if mode != "test":
        # The Splunk password is only needed when Splunk is actually queried.
        required["SPLUNK_PASSWORD"] = SPLUNK_PASSWORD

    missing = [
        name for name, value in required.items()
        if not value.strip() or value.startswith("PASTE_")
    ]
    if missing:
        print("[!] Configuration incomplete. Please set the following in the CONFIGURATION section:")
        for name in missing:
            print(f"    - {name}")
        sys.exit(1)


def run_search(spl):
    """Run a search through the Splunk REST API and return a list of result rows."""
    response = requests.post(
        f"{SPLUNK_URL}/services/search/jobs/export",
        auth=(SPLUNK_USER, SPLUNK_PASSWORD),
        verify=False,
        data={"search": spl, "output_mode": "json"},
        timeout=60,
    )
    response.raise_for_status()

    results = []
    # The export endpoint streams one JSON object per line.
    for line in response.text.splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        if "result" in obj:
            results.append(obj["result"])
    return results


def get_severity(count):
    """Map the number of failed logons to a severity level."""
    if count >= HIGH_THRESHOLD:
        return "HIGH"
    if count >= THRESHOLD:
        return "MEDIUM"
    return "LOW"


def get_scope(ip):
    """Classify the source address as Internal (private range) or External."""
    try:
        return "Internal" if ipaddress.ip_address(ip).is_private else "External"
    except ValueError:
        return "Unknown"


def send_telegram(message):
    """Send a text message through the Telegram Bot API."""
    try:
        response = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage",
            data={"chat_id": TELEGRAM_CHAT_ID, "text": message},
            timeout=15,
        )
        if response.status_code == 200:
            print("[+] Telegram alert sent.")
        else:
            print(f"[!] Telegram API returned an error: {response.text}")
    except requests.RequestException as err:
        print(f"[!] Telegram alert could not be sent: {err}")


def send_email(subject, body):
    """Send an e-mail alert through Gmail SMTP. Skipped if e-mail is not configured."""
    if not (EMAIL_FROM and EMAIL_APP_PASSWORD and EMAIL_TO):
        return
    try:
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = EMAIL_FROM
        message["To"] = EMAIL_TO
        message.set_content(body)
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as server:
            server.login(EMAIL_FROM, EMAIL_APP_PASSWORD)
            server.send_message(message)
        print("[+] E-mail alert sent.")
    except Exception as err:  # Lab script: report any failure and carry on.
        print(f"[!] E-mail alert could not be sent: {err}")


def notify(subject, body):
    """Deliver an alert on every configured channel."""
    send_telegram(f"{subject}\n{body}")
    send_email(subject, body)


def check_once(seen):
    """Run one detection cycle: query Splunk, log new findings and send alerts."""
    try:
        rows = run_search(SPL)
    except requests.RequestException as err:
        print("[!] Could not complete the Splunk search. Check SPLUNK_URL, the Splunk "
              f"password and that port 8089 is reachable. Details: {err}")
        return

    print(f"[*] Detection cycle complete: {len(rows)} finding(s).")

    file_exists = os.path.exists(CSV_FILE)
    with open(CSV_FILE, "a", newline="", encoding="utf-8") as csv_file:
        writer = csv.writer(csv_file)
        if not file_exists:
            writer.writerow(["timestamp", "source_ip", "target_user", "count", "severity", "scope"])

        for row in rows:
            ip = row.get("Source_Network_Address", "-")
            user = row.get("target_user", "-")
            count = int(row.get("count", 0))

            if ip in ("-", "", None):
                continue

            # Skip findings that were already reported in this session.
            key = (ip, user, count)
            if key in seen:
                continue
            seen.add(key)

            severity = get_severity(count)
            scope = get_scope(ip)
            now = datetime.now().isoformat(timespec="seconds")

            writer.writerow([now, ip, user, count, severity, scope])
            notify(
                f"[{severity}] Possible brute-force attack",
                f"Source IP: {ip} ({scope})\n"
                f"Target account: {user}\n"
                f"Failed logons: {count}\n"
                f"Detected at: {now}",
            )
            print(f"[+] Alert raised: {severity} | {ip} -> {user} | {count} failed logons")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "once"
    validate_config(mode)

    if mode == "test":
        notify(
            "[TEST] SIEM alert bot connected",
            f"Test message sent at {datetime.now():%Y-%m-%d %H:%M:%S}.",
        )
    elif mode == "loop":
        seen = set()
        print(f"[*] Loop mode started. Checking Splunk every {CHECK_INTERVAL} seconds. Press Ctrl+C to stop.")
        while True:
            check_once(seen)
            time.sleep(CHECK_INTERVAL)
    else:
        check_once(set())


if __name__ == "__main__":
    main()