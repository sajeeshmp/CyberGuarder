import getpass
import hashlib
import secrets
import re

from pathlib import Path


password = getpass.getpass(
    "Choose your admin password: "
)

if len(password) < 16:
    raise ValueError(
        "Choose a memorable password of at least 16 characters."
    )

confirmation = getpass.getpass(
    "Confirm your admin password: "
)

if password != confirmation:
    raise ValueError("Passwords do not match.")

salt = secrets.token_bytes(16)

digest = hashlib.pbkdf2_hmac(
    "sha256",
    password.encode("utf-8"),
    salt,
    600000
).hex()

path = Path(".streamlit/secrets.toml")

path.parent.mkdir(exist_ok=True)

existing = (
    path.read_text(encoding="utf-8")
    if path.exists()
    else ""
)

existing = re.sub(
    r"(?ms)^\[admin\][ \t]*\n.*?(?=^\[|\Z)",
    "",
    existing
)

path.write_text(
    existing
    + "\n[admin]\n"
    + f'password_salt = "{salt.hex()}"\n'
    + f'password_hash = "{digest}"\n',
    encoding="utf-8"
)

print("Admin password configured successfully.")