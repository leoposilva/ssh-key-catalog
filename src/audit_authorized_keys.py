#!/usr/bin/env python3
import argparse
import getpass
import os
import subprocess
import sys
from pathlib import Path


def detect_default_user() -> str:
    """Detect the current system username."""
    return (
        os.environ.get("USER")
        or os.environ.get("USERNAME")
        or getpass.getuser()
        or ""
    )


def detect_default_host() -> str:
    """Detect the current system hostname."""
    return os.environ.get("HOSTNAME") or os.uname().nodename or ""


def sanitize_tsv_field(value: str) -> str:
    """Remove tabs and newlines so TSV columns stay intact."""
    return " ".join(value.replace("\t", " ").splitlines()).strip()


def format_target(user: str, host: str) -> str:
    """Format target as user@host when both are available."""
    clean_user = sanitize_tsv_field(user)
    clean_host = sanitize_tsv_field(host)
    if clean_user and clean_host:
        return f"{clean_user}@{clean_host}"
    return clean_user or clean_host


def fingerprint_from_pubkey_line(pub_line: str) -> str | None:
    """Compute the SHA256:... fingerprint of an SSH public key line via stdin."""
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-lf", "-"],
            input=pub_line + "\n",
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        print(
            "Error: 'ssh-keygen' was not found in PATH.",
            file=sys.stderr,
        )
        sys.exit(1)
    except subprocess.CalledProcessError:
        return None

    parts = proc.stdout.strip().split()
    # Expected format: <bits> SHA256:<hash> <comment> (<type>)
    if len(parts) >= 2 and parts[1].startswith("SHA256:"):
        return parts[1]
    return None


def summarize_auth_line(line: str) -> tuple[str, str]:
    """
    Extract (clean_key_for_ssh_keygen, context_summary) from a non-empty,
    non-comment authorized_keys line, supporting leading key options.
    """
    stripped = line.strip()
    tokens = stripped.split()
    if not tokens:
        return "", ""

    key_types = {
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
        "ssh-rsa",
        "rsa-sha2-256",
        "rsa-sha2-512",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-dss",
    }

    key_idx = None
    for i, tok in enumerate(tokens):
        if tok in key_types and i + 1 < len(tokens):
            key_idx = i
            break

    if key_idx is None:
        return stripped, "unrecognized format"

    options = tokens[:key_idx]
    key_type = tokens[key_idx]
    key_b64 = tokens[key_idx + 1]
    comment = " ".join(tokens[key_idx + 2 :]).strip()

    clean_key_line = f"{key_type} {key_b64}"
    if comment:
        clean_key_line += f" {comment}"

    details = []
    if comment:
        details.append(f"comment={comment}")
    if options:
        details.append(f"opts={' '.join(options)}")

    return clean_key_line, " | ".join(details) if details else "no comment"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit an authorized_keys file and output SHA256 fingerprints in TSV."
    )
    parser.add_argument(
        "-f",
        "--file",
        default=str(Path.home() / ".ssh" / "authorized_keys"),
        help="Path to the authorized_keys file (default: ~/.ssh/authorized_keys).",
    )
    parser.add_argument(
        "-H",
        "--host",
        default=detect_default_host(),
        help="Target host name (default: current hostname).",
    )
    parser.add_argument(
        "-u",
        "--user",
        default=detect_default_user(),
        help="Target user ID/name (default: current user).",
    )
    parser.add_argument(
        "--header",
        action="store_true",
        help="Print the TSV header row before results.",
    )

    args = parser.parse_args()
    auth_path = Path(os.path.expanduser(args.file)).resolve()

    if not auth_path.exists() or not auth_path.is_file():
        print(f"Error: file '{auth_path}' not found.", file=sys.stderr)
        sys.exit(1)

    target = format_target(args.user, args.host)

    if args.header:
        print("Fingerprint\tTarget\tLine\tDetails")

    with auth_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue

            clean_key, details = summarize_auth_line(line)
            clean_details = sanitize_tsv_field(details or line[:60])
            fp = fingerprint_from_pubkey_line(clean_key) if clean_key else None

            fp_col = fp if fp else "INVALID"
            print(f"{fp_col}\t{target}\t{line_no}\t{clean_details}")


if __name__ == "__main__":
    main()
