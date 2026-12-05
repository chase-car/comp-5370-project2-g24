#!/usr/bin/env python3
"""
Command-line password manager.

Features
  1. Secure login system  - master password -> Scrypt-derived key; vault is
                            authenticated-encrypted (Fernet), lockout on failures.
  2. Password generation  - cryptographically secure (secrets module).
  3. Secure storage       - entire vault encrypted at rest, atomic writes, 0600 perms.
  4. Strength analysis    - entropy, patterns, common passwords, reuse, age.

Requires:  pip install cryptography
Usage:     python password_manager.py [--vault PATH]
"""

import argparse
import base64
import getpass
import json
import math
import os
import secrets
import string
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
except ImportError:
    sys.exit("Missing dependency. Install it with:  pip install cryptography")

DEFAULT_VAULT = Path.home() / ".pwmanager" / "vault.json"
KDF_PARAMS = {"n": 2**15, "r": 8, "p": 1}  # Scrypt cost parameters (~32 MB RAM)
MAX_LOGIN_ATTEMPTS = 3
OLD_PASSWORD_DAYS = 180

# ----------------------------------------------------------------------------
# Password strength analysis
# ----------------------------------------------------------------------------

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "12345", "1234567",
    "qwerty", "qwerty123", "abc123", "password1", "password123", "iloveyou",
    "admin", "welcome", "letmein", "monkey", "dragon", "football", "baseball",
    "login", "master", "sunshine", "princess", "trustno1", "111111", "000000",
    "passw0rd", "p@ssw0rd", "p@ssword", "1q2w3e4r", "zaq12wsx", "changeme",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890"]


def _has_sequence(pw: str, length: int = 3) -> bool:
    """Detect runs like abc, 321, or qwe (forward/backward, alphabet/keyboard)."""
    lower = pw.lower()
    runs = [string.ascii_lowercase, string.digits] + KEYBOARD_ROWS
    for run in runs:
        for src in (run, run[::-1]):
            for i in range(len(src) - length + 1):
                if src[i:i + length] in lower:
                    return True
    return False


def _has_repeats(pw: str, length: int = 3) -> bool:
    return any(len(set(pw[i:i + length])) == 1 for i in range(len(pw) - length + 1))


def analyze_password(pw: str, context: tuple = ()) -> dict:
    """
    Return {'bits', 'score', 'label', 'issues'}.
    `context` is a tuple of strings (site, username) that shouldn't appear in the password.
    """
    issues = []
    if not pw:
        return {"bits": 0.0, "score": 0, "label": "Very weak", "issues": ["Empty password"]}

    # Character pool -> naive entropy upper bound
    pool = 0
    pool += 26 if any(c.islower() for c in pw) else 0
    pool += 26 if any(c.isupper() for c in pw) else 0
    pool += 10 if any(c.isdigit() for c in pw) else 0
    pool += 33 if any(not c.isalnum() for c in pw) else 0
    bits = len(pw) * math.log2(max(pool, 2))

    # Penalties for predictable structure
    if len(set(pw)) < len(pw) / 2:
        bits *= 0.7
        issues.append("Many repeated characters")
    if _has_repeats(pw):
        bits -= 8
        issues.append("Contains a repeated run (e.g. 'aaa')")
    if _has_sequence(pw):
        bits -= 10
        issues.append("Contains a sequence (e.g. 'abc', '123', 'qwe')")

    lowered = pw.lower()
    for item in context:
        if item and len(item) >= 3 and item.lower() in lowered:
            bits -= 15
            issues.append("Contains the site name or username")
            break

    stripped = lowered.rstrip(string.digits + string.punctuation)
    if lowered in COMMON_PASSWORDS or stripped in COMMON_PASSWORDS:
        bits = min(bits, 10)
        issues.append("Based on a very common password")

    if len(pw) < 8:
        issues.append("Shorter than 8 characters")
    elif len(pw) < 12:
        issues.append("Shorter than 12 characters")
    if pool < 62 and len(pw) < 16:
        issues.append("Limited character variety")

    bits = max(bits, 0.0)
    score = min(100, int(bits / 100 * 100))
    if bits < 28:
        label = "Very weak"
    elif bits < 40:
        label = "Weak"
    elif bits < 60:
        label = "Fair"
    elif bits < 80:
        label = "Strong"
    else:
        label = "Very strong"
    return {"bits": round(bits, 1), "score": score, "label": label, "issues": issues}


# ----------------------------------------------------------------------------
# Password generation
# ----------------------------------------------------------------------------

AMBIGUOUS = set("Il1O0o")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"


def generate_password(length=20, lower=True, upper=True, digits=True,
                      symbols=True, avoid_ambiguous=False) -> str:
    pools = []
    if lower:
        pools.append(string.ascii_lowercase)
    if upper:
        pools.append(string.ascii_uppercase)
    if digits:
        pools.append(string.digits)
    if symbols:
        pools.append(SYMBOLS)
    if avoid_ambiguous:
        pools = ["".join(c for c in p if c not in AMBIGUOUS) for p in pools]
    if not pools:
        raise ValueError("Select at least one character type.")
    if length < len(pools):
        raise ValueError(f"Length must be at least {len(pools)}.")

    # Guarantee one of each chosen class, fill the rest from the combined pool
    chars = [secrets.choice(p) for p in pools]
    combined = "".join(pools)
    chars += [secrets.choice(combined) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


# ----------------------------------------------------------------------------
# Encrypted vault storage
# ----------------------------------------------------------------------------

class VaultError(Exception):
    pass


class Vault:
    """Encrypted file holding a list of credential entries."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.entries: list[dict] = []
        self._key: bytes | None = None
        self._salt: bytes | None = None
        self._kdf = dict(KDF_PARAMS)

    # --- key derivation ---
    @staticmethod
    def _derive_key(master: str, salt: bytes, kdf: dict) -> bytes:
        raw = Scrypt(salt=salt, length=32, n=kdf["n"], r=kdf["r"], p=kdf["p"]).derive(
            master.encode("utf-8"))
        return base64.urlsafe_b64encode(raw)  # Fernet expects url-safe base64

    # --- lifecycle ---
    def exists(self) -> bool:
        return self.path.exists()

    def create(self, master: str) -> None:
        self._salt = os.urandom(16)
        self._kdf = dict(KDF_PARAMS)
        self._key = self._derive_key(master, self._salt, self._kdf)
        self.entries = []
        self.save()

    def unlock(self, master: str) -> None:
        try:
            doc = json.loads(self.path.read_text())
            self._salt = base64.b64decode(doc["salt"])
            self._kdf = doc["kdf"]
            key = self._derive_key(master, self._salt, self._kdf)
            plaintext = Fernet(key).decrypt(doc["data"].encode())
        except InvalidToken:
            raise VaultError("Incorrect master password.")
        except (OSError, KeyError, ValueError):
            raise VaultError("Vault file is missing or corrupted.")
        self._key = key
        self.entries = json.loads(plaintext)["entries"]

    def save(self) -> None:
        if self._key is None:
            raise VaultError("Vault is locked.")
        payload = json.dumps({"entries": self.entries}).encode()
        doc = {
            "version": 1,
            "kdf": self._kdf,
            "salt": base64.b64encode(self._salt).decode(),
            "data": Fernet(self._key).encrypt(payload).decode(),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        # Create with owner-only permissions, then atomically replace the vault
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
        os.replace(tmp, self.path)

    def change_master(self, new_master: str) -> None:
        self._salt = os.urandom(16)  # fresh salt for the new password
        self._kdf = dict(KDF_PARAMS)
        self._key = self._derive_key(new_master, self._salt, self._kdf)
        self.save()

    # --- entry operations ---
    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    def add(self, site: str, username: str, password: str) -> None:
        now = self._now()
        self.entries.append({"site": site, "username": username, "password": password,
                             "created": now, "updated": now})
        self.save()

    def update(self, index: int, **fields) -> None:
        entry = self.entries[index]
        for k, v in fields.items():
            if v:
                entry[k] = v
        entry["updated"] = self._now()
        self.save()

    def delete(self, index: int) -> None:
        del self.entries[index]
        self.save()

    def search(self, term: str) -> list[int]:
        term = term.lower()
        return [i for i, e in enumerate(self.entries)
                if term in e["site"].lower() or term in e["username"].lower()]


# ----------------------------------------------------------------------------
# Command-line interface
# ----------------------------------------------------------------------------

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    return input(f"{prompt}{suffix}: ").strip() or default


def ask_yes_no(prompt: str, default: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    answer = input(f"{prompt} ({hint}): ").strip().lower()
    return default if not answer else answer.startswith("y")


def ask_int(prompt: str, default: int) -> int:
    while True:
        raw = ask(prompt, str(default))
        try:
            return int(raw)
        except ValueError:
            print("  Please enter a whole number.")


def show_strength(result: dict) -> None:
    print(f"  Strength: {result['label']} ({result['bits']} bits, score {result['score']}/100)")
    for issue in result["issues"]:
        print(f"   - {issue}")


def age_days(iso: str) -> int:
    return (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).days


def pick_entry(vault: Vault, term: str = "") -> int | None:
    """Let the user select an entry by search term/number. Returns index or None."""
    if not vault.entries:
        print("  The vault is empty.")
        return None
    term = term or ask("Search (site/username, blank = all)")
    matches = vault.search(term) if term else list(range(len(vault.entries)))
    if not matches:
        print("  No matches.")
        return None
    for n, i in enumerate(matches, 1):
        e = vault.entries[i]
        print(f"  {n}. {e['site']}  ({e['username']})")
    if len(matches) == 1:
        return matches[0]
    choice = ask("Select number")
    if choice.isdigit() and 1 <= int(choice) <= len(matches):
        return matches[int(choice) - 1]
    print("  Invalid selection.")
    return None


def prompt_generate() -> str:
    print("Password generator")
    length = ask_int("  Length", 20)
    lower = ask_yes_no("  Lowercase letters?", True)
    upper = ask_yes_no("  Uppercase letters?", True)
    digits = ask_yes_no("  Digits?", True)
    symbols = ask_yes_no("  Symbols?", True)
    ambiguous = ask_yes_no("  Avoid look-alike characters (I, l, 1, O, 0)?", False)
    return generate_password(length, lower, upper, digits, symbols, ambiguous)


def new_password_prompt(site: str, username: str) -> str:
    """Offer to generate or type a password; show its strength."""
    if ask_yes_no("Generate a password for this account?", True):
        while True:
            try:
                pw = prompt_generate()
            except ValueError as err:
                print(f"  {err}")
                continue
            print(f"  Generated: {pw}")
            show_strength(analyze_password(pw, (site, username)))
            if ask_yes_no("  Use this password?", True):
                return pw
    while True:
        pw = getpass.getpass("Password: ")
        show_strength(analyze_password(pw, (site, username)))
        if not pw:
            continue
        if ask_yes_no("Use this password?", True):
            return pw


# --- menu actions ---

def action_add(vault: Vault) -> None:
    site = ask("Site / service")
    username = ask("Username / email")
    if not site:
        print("  Site is required.")
        return
    vault.add(site, username, new_password_prompt(site, username))
    print("  Saved.")


def action_list(vault: Vault) -> None:
    if not vault.entries:
        print("  The vault is empty.")
        return
    print(f"  {'#':<4}{'Site':<28}{'Username':<30}{'Strength'}")
    for n, e in enumerate(vault.entries, 1):
        label = analyze_password(e["password"], (e["site"], e["username"]))["label"]
        print(f"  {n:<4}{e['site'][:26]:<28}{e['username'][:28]:<30}{label}")


def action_view(vault: Vault) -> None:
    i = pick_entry(vault)
    if i is None:
        return
    e = vault.entries[i]
    print(f"\n  Site:     {e['site']}\n  Username: {e['username']}")
    print(f"  Updated:  {e['updated']} ({age_days(e['updated'])} days ago)")
    if ask_yes_no("  Reveal password?", False):
        print(f"  Password: {e['password']}")
    show_strength(analyze_password(e["password"], (e["site"], e["username"])))


def action_update(vault: Vault) -> None:
    i = pick_entry(vault)
    if i is None:
        return
    e = vault.entries[i]
    site = ask("New site (blank = keep)")
    username = ask("New username (blank = keep)")
    password = ""
    if ask_yes_no("Change password?", False):
        password = new_password_prompt(site or e["site"], username or e["username"])
    vault.update(i, site=site, username=username, password=password)
    print("  Updated.")


def action_delete(vault: Vault) -> None:
    i = pick_entry(vault)
    if i is None:
        return
    e = vault.entries[i]
    if ask_yes_no(f"  Permanently delete '{e['site']}' ({e['username']})?", False):
        vault.delete(i)
        print("  Deleted.")


def action_generate(_vault: Vault) -> None:
    try:
        pw = prompt_generate()
    except ValueError as err:
        print(f"  {err}")
        return
    print(f"\n  Generated: {pw}")
    show_strength(analyze_password(pw))


def action_analyze(vault: Vault) -> None:
    if not vault.entries:
        print("  The vault is empty.")
        return
    print("\nPassword health report\n" + "=" * 24)
    counts: dict[str, int] = {}
    flagged = 0
    for e in vault.entries:
        r = analyze_password(e["password"], (e["site"], e["username"]))
        counts[r["label"]] = counts.get(r["label"], 0) + 1
        problems = list(r["issues"])
        if age_days(e["updated"]) > OLD_PASSWORD_DAYS:
            problems.append(f"Not changed in {age_days(e['updated'])} days")
        if r["label"] in ("Very weak", "Weak", "Fair") or problems:
            flagged += 1
            print(f"\n{e['site']} ({e['username']}): {r['label']} - {r['bits']} bits")
            for p in problems:
                print(f"   - {p}")

    # Reuse detection
    groups: dict[str, list[str]] = {}
    for e in vault.entries:
        groups.setdefault(e["password"], []).append(f"{e['site']} ({e['username']})")
    reused = [g for g in groups.values() if len(g) > 1]
    if reused:
        print("\nReused passwords:")
        for g in reused:
            print("   - Same password on: " + ", ".join(g))

    print("\nSummary")
    for label in ("Very strong", "Strong", "Fair", "Weak", "Very weak"):
        if label in counts:
            print(f"   {label:<12}{counts[label]}")
    print(f"   Reused groups: {len(reused)}")
    if not flagged and not reused:
        print("   Everything looks healthy.")


def action_change_master(vault: Vault) -> None:
    new = prompt_new_master()
    if new:
        vault.change_master(new)
        print("  Master password changed and vault re-encrypted.")


def prompt_new_master() -> str | None:
    while True:
        pw = getpass.getpass("New master password: ")
        result = analyze_password(pw)
        show_strength(result)
        if len(pw) < 12 or result["label"] in ("Very weak", "Weak"):
            print("  Choose something stronger (12+ characters, a long passphrase works well).")
            continue
        if getpass.getpass("Confirm master password: ") != pw:
            print("  Passwords did not match. Try again.")
            continue
        return pw


# --- start-up / login ---

def setup_vault(vault: Vault) -> None:
    print("No vault found. Let's create one.")
    print("Your master password cannot be recovered if you forget it.\n")
    master = prompt_new_master()
    vault.create(master)
    print(f"\nVault created at {vault.path}\n")


def login(vault: Vault) -> None:
    for attempt in range(1, MAX_LOGIN_ATTEMPTS + 1):
        master = getpass.getpass("Master password: ")
        try:
            vault.unlock(master)
            return
        except VaultError as err:
            if "corrupted" in str(err):
                sys.exit(f"Error: {err}")
            remaining = MAX_LOGIN_ATTEMPTS - attempt
            print(f"  {err} ({remaining} attempt(s) left)")
            time.sleep(2 ** attempt)  # growing delay slows guessing
    sys.exit("Too many failed attempts.")


MENU = [
    ("Add a login", action_add),
    ("List logins", action_list),
    ("View a login", action_view),
    ("Update a login", action_update),
    ("Delete a login", action_delete),
    ("Generate a password", action_generate),
    ("Analyze password strength", action_analyze),
    ("Change master password", action_change_master),
]


def main() -> None:
    parser = argparse.ArgumentParser(description="Command-line password manager")
    parser.add_argument("--vault", type=Path, default=DEFAULT_VAULT,
                        help=f"vault file path (default: {DEFAULT_VAULT})")
    args = parser.parse_args()

    vault = Vault(args.vault)
    print("=== Password Manager ===")
    try:
        if vault.exists():
            login(vault)
        else:
            setup_vault(vault)

        while True:
            print("\nMenu")
            for n, (name, _) in enumerate(MENU, 1):
                print(f"  {n}. {name}")
            print("  0. Quit")
            choice = input("> ").strip()
            if choice == "0":
                break
            if choice.isdigit() and 1 <= int(choice) <= len(MENU):
                print()
                MENU[int(choice) - 1][1](vault)
            else:
                print("  Invalid choice.")
    except (KeyboardInterrupt, EOFError):
        print()
    finally:
        vault.entries = []  # drop decrypted data from memory
        print("Vault locked. Goodbye.")


if __name__ == "__main__":
    main()
