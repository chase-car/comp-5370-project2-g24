# Password Manager (CLI)

A command-line password manager written in Python. It provides a master-password login, secure password generation, encrypted storage of saved logins, and password strength analysis.

## Features

- **Secure login system:** a master password protects the vault. It is never stored; it is used to derive the encryption key.
- **Password generation:** cryptographically secure random passwords with configurable length and character types.
- **Encrypted storage:** the entire vault is encrypted at rest and tamper-evident.
- **Strength analysis:** per-password scoring plus a vault-wide health report (weak, reused, and old passwords).

## Requirements

- Python 3.10 or newer
- The [`cryptography`](https://pypi.org/project/cryptography/) package

```bash
pip install cryptography
```

## Usage

```bash
python password_manager.py
```

By default the vault is stored at `~/.pwmanager/vault.json`. To use a different location:

```bash
python password_manager.py --vault /path/to/my_vault.json
```

On first run you will be prompted to create a master password. On later runs you log in with it.

> **There is no password recovery.** If you forget your master password, the vault cannot be decrypted.

### Menu options

| Option | Description |
|--------|-------------|
| Add a login | Save a site, username, and password. You can generate the password or type your own, and see its strength before saving. |
| List logins | Show all saved entries with a strength label (passwords are not displayed). |
| View a login | Search for an entry and optionally reveal its password. |
| Update a login | Change the site, username, or password of an entry. |
| Delete a login | Permanently remove an entry (with confirmation). |
| Generate a password | Create a password without saving it. |
| Analyze password strength | Run a health report across the whole vault. |
| Change master password | Re-encrypt the vault under a new master password. |

## How it works

### Login and key derivation

The master password is run through **Scrypt** (`n=2^15`, `r=8`, `p=1`) with a random 16-byte salt to produce a 256-bit key. Scrypt is deliberately slow and memory-hard, which makes offline guessing expensive. The salt and Scrypt parameters are stored in the vault file; they are not secret.

There is no stored password hash. Logging in means successfully decrypting the vault: if the derived key is wrong, authenticated decryption fails and access is denied.

After 3 failed attempts the program exits, with a growing delay between attempts.

### Encryption

The vault contents are serialized to JSON and encrypted with **Fernet** (AES-128-CBC with an HMAC-SHA256 integrity check, from the `cryptography` library). Any modification of the file is detected on decryption.

Vault file layout:

```json
{
  "version": 1,
  "kdf": {"n": 32768, "r": 8, "p": 1},
  "salt": "<base64>",
  "data": "<Fernet token>"
}
```

### Safe file handling

- The vault file is created with owner-only permissions (`0600`).
- Saves are atomic: data is written to a temporary file and then moved into place, so a crash mid-save cannot corrupt the vault.
- Changing the master password generates a fresh salt and re-encrypts everything.
- Decrypted entries are cleared from memory when the program exits.

### Password generation

Passwords are generated with Python's `secrets` module (a cryptographically secure source). You can choose:

- Length (default 20)
- Lowercase, uppercase, digits, and symbols
- Whether to avoid look-alike characters (`I`, `l`, `1`, `O`, `0`)

At least one character from each selected type is always included.

### Strength analysis

Each password receives an estimated entropy (in bits), a 0-100 score, and a label: **Very weak**, **Weak**, **Fair**, **Strong**, or **Very strong**.

The estimate starts from length and character variety, then applies penalties for:

- Repeated characters or runs (e.g. `aaa`)
- Sequences (e.g. `abc`, `123`, `qwe`, forward or backward)
- Containing the site name or username
- Being based on a very common password

The **health report** also flags:

- Passwords reused across multiple accounts
- Passwords not changed in over 180 days
- A summary count per strength level

## Project structure

```
password_manager.py   # the entire application
README.md             # this file
```
