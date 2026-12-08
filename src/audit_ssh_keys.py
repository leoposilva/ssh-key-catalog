#!/usr/bin/env python3
import argparse
import datetime
import os
import re
import subprocess
import sys
from pathlib import Path


TSV_HEADER = "FileName\tAlgorithm\tSize\tFingerprint\tComment\tOrigin\tDate\tGoal"


def parse_ssh_keygen_line(line: str) -> tuple[str, str, str, str]:
    """Extract size, fingerprint, comment, and algorithm from ssh-keygen output."""
    parts = line.strip().split(None, 2)
    if len(parts) < 2:
        raise ValueError(f"Unexpected ssh-keygen output: {line!r}")

    size = parts[0]
    fingerprint = parts[1]
    remainder = parts[2] if len(parts) == 3 else ""

    match = re.search(r"\(([^()]+)\)\s*$", remainder)
    if match:
        algorithm = match.group(1).strip()
        comment = remainder[: match.start()].strip()
    else:
        algorithm = ""
        comment = remainder.strip()

    return size, fingerprint, comment, algorithm


def get_file_date(path: Path) -> str:
    """Return the file modification date in YYYY-MM-DD format."""
    ts = path.stat().st_mtime
    dt = datetime.datetime.fromtimestamp(ts)
    return dt.strftime("%Y-%m-%d")


def inspect_pub_key(pub_path: Path, origin: str) -> str | None:
    try:
        proc = subprocess.run(
            ["ssh-keygen", "-lf", str(pub_path)],
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        print(
            "Error: 'ssh-keygen' was not found in PATH. "
            "Install the OpenSSH client.",
            file=sys.stderr,
        )
        sys.exit(1)
    except subprocess.CalledProcessError as exc:
        print(f"Warning: could not read '{pub_path}': {exc.stderr.strip()}", file=sys.stderr)
        return None

    first_line = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else ""
    if not first_line:
        return None

    size, fingerprint, comment, algorithm = parse_ssh_keygen_line(first_line)

    filename = pub_path.stem

    priv_path = pub_path.with_suffix("")
    target_for_date = priv_path if priv_path.is_file() else pub_path
    date = get_file_date(target_for_date)

    return "\t".join([
        filename,
        algorithm,
        size,
        fingerprint,
        comment,
        origin,
        date,
        "",  # Goal (fill in manually)
    ])


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export an SSH public key catalog as TSV."
    )
    parser.add_argument(
        "-p",
        "--path",
        default=str(Path.home() / ".ssh"),
        help="Directory to scan for *.pub files (default: ~/.ssh).",
    )
    parser.add_argument(
        "-o",
        "--origin",
        required=True,
        help="Origin label for the inventory (for example, personal-pc or usb-backup).",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Scan subdirectories as well.",
    )
    parser.add_argument(
        "--header",
        action="store_true",
        help="Print the TSV header before the results.",
    )

    args = parser.parse_args()
    root_dir = Path(os.path.expanduser(args.path)).resolve()

    if not root_dir.exists() or not root_dir.is_dir():
        print(f"Error: '{root_dir}' does not exist or is not a directory.", file=sys.stderr)
        sys.exit(1)

    if args.header:
        print(TSV_HEADER)

    iterator = root_dir.rglob("*.pub") if args.recursive else root_dir.glob("*.pub")
    pub_files = sorted(p for p in iterator if p.is_file())

    for pub_file in pub_files:
        row = inspect_pub_key(pub_file, args.origin)
        if row:
            print(row)


if __name__ == "__main__":
    main()
