#!/usr/bin/env python3
"""
DoxReach - Discover. Analyze. Connect.
A free-first OSINT CLI.

Modules:
1. Email breach checking (Have I Been Pwned API v3)
2. Password breach checking (Pwned Passwords k-anonymity)
3. Username OSINT (Sherlock and Maigret)

Author: MR-SHERA-H4CK3RS
"""

from __future__ import annotations

import concurrent.futures
import getpass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time

try:
    import requests
except ImportError:
    print("Missing dependency: requests")
    print("Install with: pip install requests")
    sys.exit(1)


APP_NAME = "DoxReach"
VERSION = "1.0.0"
USER_AGENT = "DoxReach/1.0"

HIBP_API = "https://haveibeenpwned.com/api/v3"
PASSWORD_API = "https://api.pwnedpasswords.com/range/"

GREEN = "\033[92m"
CYAN = "\033[96m"
RED = "\033[91m"
YELLOW = "\033[93m"
RESET = "\033[0m"
BOLD = "\033[1m"

TIMEOUT = 20


def color(text, code):
    return f"{code}{text}{RESET}"


def clear():
    os.system("cls" if os.name == "nt" else "clear")


def banner():
    clear()
    print(color(r"""
 ____             ____                 _
|  _ \  _____  __|  _ \ ___  __ _  ___| |__
| | | |/ _ \ \/ /| |_) / _ \/ _` |/ __| '_ \
| |_| | (_) >  < |  _ <  __/ (_| | (__| | | |
|____/ \___/_/\_\|_| \_\___|\__,_|\___|_| |_|

       DISCOVER. ANALYZE. CONNECT.
""", GREEN))
    print(color(f" DoxReach v{VERSION} | OSINT Toolkit", CYAN))
    print(color(" Authorized security research only\n", YELLOW))


def pause():
    input(color("\nPress ENTER to continue...", CYAN))


def load_config():
    path = "config.json"
    example = "config.example.json"

    config = {
        "hibp_api_key": "",
        "timeout": TIMEOUT
    }

    if os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as file:
                data = json.load(file)

            if isinstance(data, dict):
                config.update(data)

        except (OSError, json.JSONDecodeError):
            print(color("[!] Could not read config.json", RED))

    elif os.path.exists(example):
        try:
            with open(example, "r", encoding="utf-8") as file:
                data = json.load(file)

            if isinstance(data, dict):
                config.update(data)

        except (OSError, json.JSONDecodeError):
            pass

    try:
        config["timeout"] = max(
            5, min(int(config.get("timeout", TIMEOUT)), 120)
        )
    except (TypeError, ValueError):
        config["timeout"] = TIMEOUT

    return config


CONFIG = load_config()


def make_session():
    session = requests.Session()
    session.headers.update({
        "User-Agent": USER_AGENT,
        "Accept": "application/json"
    })
    return session


SESSION = make_session()


def request_error(response):
    if response.status_code == 401:
        return "Invalid or missing HIBP API key."

    if response.status_code == 403:
        return "Access forbidden. Check your API plan and User-Agent."

    if response.status_code == 404:
        return "No publicly disclosable breach results found."

    if response.status_code == 429:
        return "Rate limited. Wait before retrying."

    if response.status_code >= 500:
        return "The remote service is temporarily unavailable."

    return f"HTTP error: {response.status_code}"


# ==========================================
# MODULE 1: EMAIL BREACH CHECKER
# ==========================================

def valid_email(email):
    pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    return bool(re.match(pattern, email))


def email_breach_check():
    print(color("\n[ EMAIL BREACH CHECKER ]", CYAN))

    email = input("Enter email address: ").strip()

    if not valid_email(email):
        print(color("[!] Invalid email format.", RED))
        return

    api_key = str(CONFIG.get("hibp_api_key", "")).strip()

    if not api_key:
        api_key = getpass.getpass("Enter your HIBP API key: ").strip()

    if not api_key:
        print(color("[!] HIBP API key required.", RED))
        return

    headers = {
        "hibp-api-key": api_key,
        "User-Agent": USER_AGENT
    }

    print(color("\n[*] Querying Have I Been Pwned...", YELLOW))

    try:
        response = SESSION.get(
            f"{HIBP_API}/breachedaccount/{requests.utils.quote(email, safe='')}",
            headers=headers,
            params={"truncateResponse": "false"},
            timeout=CONFIG["timeout"]
        )

        if response.status_code == 404:
            print(color("\n[+] No publicly disclosable breaches found.", GREEN))
            return

        if response.status_code != 200:
            print(color(f"\n[!] {request_error(response)}", RED))
            return

        breaches = response.json()

        if not isinstance(breaches, list):
            print(color("[!] Unexpected API response.", RED))
            return

        print(color(f"\n[!] Found in {len(breaches)} breach(es).", RED))

        for index, breach in enumerate(breaches, 1):
            print(color(f"\n{index}. {breach.get('Name', 'Unknown')}", CYAN))
            print("   Domain:", breach.get("Domain", "Unknown"))
            print("   Date:", breach.get("BreachDate", "Unknown"))
            print("   Verified:", breach.get("IsVerified", "Unknown"))
            print("   Data classes:")

            for item in breach.get("DataClasses", []):
                print("    -", item)

        print(color(
            "\nSource: Have I Been Pwned (haveibeenpwned.com)",
            YELLOW
        ))

    except requests.RequestException as error:
        print(color(f"\n[!] Network error: {error}", RED))
    except (ValueError, TypeError):
        print(color("\n[!] Could not parse API response.", RED))


# ==========================================
# MODULE 2: PASSWORD BREACH CHECKER
# ==========================================

def password_breach_check():
    print(color("\n[ PASSWORD BREACH CHECKER ]", CYAN))
    print(color(
        "[*] Password is never transmitted to the API.",
        YELLOW
    ))

    password = getpass.getpass("Enter password to check: ")

    if not password:
        print(color("[!] Empty password.", RED))
        return

    sha1 = hashlib.sha1(
        password.encode("utf-8")
    ).hexdigest().upper()

    prefix = sha1[:5]
    suffix = sha1[5:]

    # Clear the original reference as soon as hashing is complete.
    password = None

    print(color("\n[*] Checking Pwned Passwords database...", YELLOW))

    try:
        response = SESSION.get(
            PASSWORD_API + prefix,
            headers={"Add-Padding": "true"},
            timeout=CONFIG["timeout"]
        )

        if response.status_code != 200:
            print(color(
                f"[!] API error: HTTP {response.status_code}",
                RED
            ))
            return

        found_count = 0

        for line in response.text.splitlines():
            parts = line.strip().split(":")

            if len(parts) != 2:
                continue

            hash_suffix, count = parts

            if hash_suffix.upper() == suffix:
                try:
                    found_count = int(count)
                except ValueError:
                    found_count = 0
                break

        if found_count:
            print(color("\n[!] PASSWORD FOUND IN BREACH DATABASE!", RED))
            print(color(f"[!] Exposure count: {found_count:,}", RED))
            print(color(
                "[!] Change this password anywhere it is used.",
                YELLOW
            ))
        else:
            print(color("\n[+] No match found in this database.", GREEN))
            print(color(
                "[*] This does not guarantee the password is safe.",
                YELLOW
            ))

        print(color(
            "\nSource: Have I Been Pwned Pwned Passwords",
            CYAN
        ))

    except requests.RequestException as error:
        print(color(f"\n[!] Network error: {error}", RED))


# ==========================================
# MODULE 3: USERNAME OSINT
# ==========================================

def find_tool(name):
    return shutil.which(name)


def run_username_tool(command, tool_name):
    print(color(f"\n[*] Starting {tool_name}...", YELLOW))

    try:
        result = subprocess.run(
            command,
            timeout=600,
            check=False
        )

        if result.returncode == 0:
            print(color(f"\n[+] {tool_name} completed.", GREEN))
        else:
            print(color(
                f"\n[!] {tool_name} exited with code {result.returncode}",
                YELLOW
            ))

    except FileNotFoundError:
        print(color(f"[!] {tool_name} is not installed.", RED))

    except subprocess.TimeoutExpired:
        print(color(f"[!] {tool_name} timed out.", RED))

    except KeyboardInterrupt:
        print(color("\n[!] Scan interrupted.", YELLOW))


def username_osint():
    print(color("\n[ USERNAME OSINT ]", CYAN))

    username = input("Enter username: ").strip()

    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", username):
        print(color("[!] Invalid username format.", RED))
        return

    print("\nAvailable engines:")
    print("1. Sherlock")
    print("2. Maigret")
    print("3. Both")

    choice = input("\nSelect engine: ").strip()

    sherlock = find_tool("sherlock")
    maigret = find_tool("maigret")

    if choice in ("1", "3"):
        if sherlock:
            run_username_tool(
                [sherlock, "--timeout", "15", username],
                "Sherlock"
            )
        else:
            print(color("[!] Sherlock not found in PATH.", RED))

    if choice in ("2", "3"):
        if maigret:
            run_username_tool(
                [maigret, "--timeout", "15", username],
                "Maigret"
            )
        else:
            print(color("[!] Maigret not found in PATH.", RED))

    if choice not in ("1", "2", "3"):
        print(color("[!] Invalid selection.", RED))


# ==========================================
# APPLICATION MENU
# ==========================================

def show_menu():
    print(color("\n+--------------------------------------+", GREEN))
    print(color("|              MAIN MENU               |", GREEN))
    print(color("+--------------------------------------+", GREEN))

    print(color("[1]", CYAN), "Email Breach Checker")
    print(color("[2]", CYAN), "Password Breach Checker")
    print(color("[3]", CYAN), "Username OSINT")
    print(color("[4]", CYAN), "Configuration")
    print(color("[5]", CYAN), "About DoxReach")
    print(color("[0]", RED), "Exit")

    print(color("+--------------------------------------+", GREEN))


def configuration():
    print(color("\n[ CONFIGURATION ]", CYAN))

    print("1. Set HIBP API key")
    print("2. Show current timeout")
    print("3. Return")

    choice = input("\nSelect: ").strip()

    if choice == "1":
        key = getpass.getpass("Enter HIBP API key: ").strip()

        if not re.fullmatch(r"[a-fA-F0-9]{32}", key):
            print(color("[!] Invalid key format.", RED))
            return

        CONFIG["hibp_api_key"] = key

        print(color(
            "[+] Key loaded for this session only.",
            GREEN
        ))
        print("To persist it, add it to config.json locally.")

    elif choice == "2":
        print("Timeout:", CONFIG["timeout"], "seconds")


def about():
    print(color("\n[ ABOUT DOXREACH ]", CYAN))
    print("Name:", APP_NAME)
    print("Version:", VERSION)
    print("Purpose: OSINT and breach awareness.")
    print("Platform: Linux / Android Termux")
    print("Author: MR-SHERA-H4CK3RS")
    print("\nUse only on accounts and usernames you are")
    print("authorized to investigate.")


def main():
    while True:
        banner()
        show_menu()

        choice = input(color("\nDoxReach > ", GREEN)).strip()

        if choice == "1":
            email_breach_check()
            pause()

        elif choice == "2":
            password_breach_check()
            pause()

        elif choice == "3":
            username_osint()
            pause()

        elif choice == "4":
            configuration()
            pause()

        elif choice == "5":
            about()
            pause()

        elif choice == "0":
            print(color("\n[*] Exiting DoxReach. Goodbye!", GREEN))
            break

        else:
            print(color("[!] Invalid option.", RED))
            time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(color("\n\n[!] DoxReach stopped by user.", YELLOW))
        sys.exit(0)
