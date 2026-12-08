#!/usr/bin/env python3
import argparse
import os
import re
import shlex
import signal
import subprocess
import sys
from pathlib import Path


def sanitize_tsv_field(value: str) -> str:
    """Remove tabs and newlines so TSV columns stay intact."""
    return " ".join(value.replace("\t", " ").splitlines()).strip()


def parse_ssh_config_hosts(config_path: Path) -> list[str]:
    """
    Extract concrete SSH host aliases from ~/.ssh/config, skipping
    wildcard/pattern entries (*, ?, !).
    """
    hosts: list[str] = []
    seen: set[str] = set()

    with config_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            match = re.match(r"^Host\s+(.+)$", line, flags=re.IGNORECASE)
            if not match:
                continue

            for token in match.group(1).split():
                if any(ch in token for ch in ("*", "?", "!")):
                    continue
                if token not in seen:
                    seen.add(token)
                    hosts.append(token)

    return hosts


def parse_ssh_config_identity_files(config_path: Path) -> list[Path]:
    """Extract IdentityFile paths declared in SSH config."""
    paths: list[Path] = []
    seen: set[Path] = set()

    with config_path.open("r", encoding="utf-8", errors="replace") as fh:
        for raw_line in fh:
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue

            match = re.match(r"^IdentityFile\s+(.+)$", line, flags=re.IGNORECASE)
            if not match:
                continue

            raw_val = match.group(1).strip().strip('"').strip("'")
            if any(ch in raw_val for ch in ("*", "?", "%")):
                continue

            resolved = Path(os.path.expanduser(raw_val)).resolve()
            if resolved.is_file() and resolved not in seen:
                seen.add(resolved)
                paths.append(resolved)

    return paths


def ensure_ssh_agent(env: dict[str, str]) -> int | None:
    """
    Ensure SSH_AUTH_SOCK is available in `env`.
    Starts a temporary ssh-agent if needed and returns its PID so it can be stopped later.
    """
    sock = env.get("SSH_AUTH_SOCK", "").strip()
    if sock and Path(sock).exists():
        check = subprocess.run(
            ["ssh-add", "-l"],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # returncode 0 = keys loaded; 1 = no identities; 2 = cannot connect to agent
        if check.returncode in (0, 1):
            return None

    try:
        proc = subprocess.run(
            ["ssh-agent", "-s"],
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        print("[WARN] 'ssh-agent' not found in PATH; continuing without agent.", file=sys.stderr)
        return None
    except subprocess.CalledProcessError as exc:
        print(f"[WARN] Failed to start ssh-agent: {exc.stderr.strip()}", file=sys.stderr)
        return None

    agent_pid: int | None = None
    for match in re.finditer(r"([A-Z0-9_]+)=([^;]+);", proc.stdout):
        var_name, var_val = match.group(1), match.group(2).strip("'\"")
        if var_name in ("SSH_AUTH_SOCK", "SSH_AGENT_PID"):
            env[var_name] = var_val
        if var_name == "SSH_AGENT_PID":
            try:
                agent_pid = int(var_val)
            except ValueError:
                pass

    return agent_pid


def stop_ssh_agent(agent_pid: int | None) -> None:
    """Terminate a temporary ssh-agent started by this script."""
    if agent_pid is None:
        return
    try:
        os.kill(agent_pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    except OSError as exc:
        print(f"[WARN] Could not stop temporary ssh-agent ({agent_pid}): {exc}", file=sys.stderr)


def discover_private_keys(key_dirs: list[Path]) -> list[Path]:
    """
    Find candidate private SSH keys in the given directories
    (files with a matching .pub file or standard id_* names without extensions).
    """
    skip_suffixes = {
        ".pub",
        ".ppk",
        ".pem",
        ".crt",
        ".cer",
        ".config",
        ".bak",
        ".old",
        ".tsv",
        ".csv",
        ".txt",
        ".md",
        ".py",
        ".sh",
    }
    skip_names = {
        "config",
        "authorized_keys",
        "authorized_keys2",
        "known_hosts",
        "known_hosts.old",
    }

    candidates: list[Path] = []
    seen: set[Path] = set()

    for directory in key_dirs:
        if not directory.is_dir():
            continue
        for entry in sorted(directory.iterdir()):
            if not entry.is_file() or entry.is_symlink():
                continue
            if entry.name in skip_names:
                continue
            if entry.suffix.lower() in skip_suffixes:
                continue

            has_pub = entry.with_name(entry.name + ".pub").is_file()
            is_standard_id = entry.name.startswith("id_") and "." not in entry.name

            if has_pub or is_standard_id:
                resolved = entry.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    candidates.append(entry)

    return candidates


def load_keys_into_agent(keys: list[Path], env: dict[str, str]) -> None:
    """Prompt interactively for passphrases and add the given keys into ssh-agent."""
    if not keys:
        return

    print(f"[INFO] Loading {len(keys)} key(s) into ssh-agent...", file=sys.stderr)
    for key_path in keys:
        already = subprocess.run(
            ["ssh-add", "-l"],
            env=env,
            capture_output=True,
            text=True,
        )
        if already.returncode == 0 and str(key_path) in already.stdout:
            continue

        print(f"[AGENT] Adding {key_path} (enter passphrase if prompted, or Ctrl+C to skip):", file=sys.stderr)
        try:
            subprocess.run(
                ["ssh-add", str(key_path)],
                env=env,
                stdin=sys.stdin,
                stdout=sys.stderr,
                stderr=sys.stderr,
            )
        except KeyboardInterrupt:
            print(f"\n[SKIP] Skipped {key_path}", file=sys.stderr)


def run_remote_script(
    host_alias: str,
    config_path: Path,
    script_path: Path,
    remote_cmd: str,
    timeout: int,
    env: dict[str, str],
) -> tuple[bool, str, str]:
    """
    Pipe a local Python script to the SSH command for `host_alias`.
    Allows interactive prompts (BatchMode=no) when keys/auth require them.
    """
    ssh_cmd = [
        "ssh",
        "-F",
        str(config_path),
        "-o",
        "BatchMode=no",
        "-o",
        f"ConnectTimeout={timeout}",
        "--",
        host_alias,
        remote_cmd,
    ]

    try:
        script_bytes = script_path.read_bytes()
        proc = subprocess.run(
            ssh_cmd,
            input=script_bytes,
            capture_output=True,
            env=env,
            timeout=max(timeout + 20, 120),
        )
    except FileNotFoundError:
        return False, "", "'ssh' client not found in PATH."
    except subprocess.TimeoutExpired:
        return False, "", "SSH command timed out."
    except OSError as exc:
        return False, "", str(exc)

    stdout_str = proc.stdout.decode("utf-8", errors="replace")
    stderr_str = proc.stderr.decode("utf-8", errors="replace").strip()

    if proc.returncode != 0:
        return False, stdout_str, stderr_str or f"ssh exited with code {proc.returncode}"

    return True, stdout_str, stderr_str


def main(*, inventory: bool = False) -> None:
    if inventory:
        from audit_ssh_keys import TSV_HEADER

        script_name = "audit_ssh_keys.py"
        description = "Catalog public key files across hosts in your SSH config."
        header = TSV_HEADER
    else:
        script_name = "audit_authorized_keys.py"
        description = "Audit authorized_keys across hosts in your SSH config."
        header = "Fingerprint\tTarget\tLine\tDetails"

    parser = argparse.ArgumentParser(description=description)
    parser.add_argument(
        "-c",
        "--config",
        default=str(Path.home() / ".ssh" / "config"),
        help="Path to SSH config file (default: ~/.ssh/config).",
    )
    parser.add_argument(
        "-s",
        "--script",
        default=str(Path(__file__).with_name(script_name)),
        help=f"Path to the local script (default: {script_name} beside this runner).",
    )
    if inventory:
        parser.add_argument(
            "-p",
            "--path",
            default="~/.ssh",
            help="Remote directory to scan (default: ~/.ssh).",
        )
        parser.add_argument("-r", "--recursive", action="store_true", help="Scan subdirectories as well.")
    else:
        parser.add_argument(
            "-f",
            "--file",
            default="~/.ssh/authorized_keys",
            help="Remote authorized_keys path to audit (default: ~/.ssh/authorized_keys).",
        )
        parser.add_argument(
            "-u",
            "--user",
            default="",
            help="Optional user override passed to remote script (default: detected on remote host).",
        )
    parser.add_argument(
        "--preload-mode",
        choices=["config", "all", "none"],
        default="config",
        help="Which keys to load into ssh-agent at startup: 'config' (IdentityFile entries), 'all' (scan dirs), or 'none' (default: config).",
    )
    parser.add_argument(
        "--keys-dir",
        nargs="+",
        default=[str(Path.home() / ".ssh")],
        help="Directories scanned when --preload-mode=all (default: ~/.ssh).",
    )
    parser.add_argument(
        "--only",
        nargs="+",
        default=None,
        help="Optional subset of host aliases from config to run.",
    )
    parser.add_argument(
        "--skip",
        nargs="+",
        default=[],
        help="Optional host aliases to skip.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="SSH connection timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--header",
        action="store_true",
        help="Print TSV header row before results.",
    )

    args = parser.parse_args()
    config_path = Path(os.path.expanduser(args.config)).resolve()
    script_path = Path(os.path.expanduser(args.script)).resolve()
    key_dirs = [Path(os.path.expanduser(d)).resolve() for d in args.keys_dir]

    if not config_path.is_file():
        print(f"Error: SSH config '{config_path}' not found.", file=sys.stderr)
        sys.exit(1)

    if not script_path.is_file():
        print(f"Error: audit script '{script_path}' not found.", file=sys.stderr)
        sys.exit(1)

    hosts = parse_ssh_config_hosts(config_path)
    if args.only:
        allowed = set(args.only)
        hosts = [h for h in hosts if h in allowed]
    if args.skip:
        skipped = set(args.skip)
        hosts = [h for h in hosts if h not in skipped]

    env = os.environ.copy()
    temp_agent_pid = ensure_ssh_agent(env)

    had_failure = False
    try:
        if args.preload_mode == "config":
            load_keys_into_agent(parse_ssh_config_identity_files(config_path), env)
        elif args.preload_mode == "all":
            load_keys_into_agent(discover_private_keys(key_dirs), env)

        if args.header:
            print(header)

        for host_alias in hosts:
            if inventory:
                remote_cmd = shlex.join(["python3", "-", "--path", args.path])
                if args.recursive:
                    remote_cmd += " --recursive"
                remote_cmd = (
                    'user=$(id -un) && ' + remote_cmd
                    + ' --origin "$user"' + shlex.quote(f"@{host_alias}")
                )
            else:
                remote_args = ["python3", "-", "--file", args.file, "--host", host_alias]
                if args.user:
                    remote_args.extend(["--user", args.user])
                remote_cmd = shlex.join(remote_args)

            ok, out, err = run_remote_script(
                host_alias=host_alias,
                config_path=config_path,
                script_path=script_path,
                remote_cmd=remote_cmd,
                timeout=args.timeout,
                env=env,
            )
            if not ok:
                had_failure = True
                clean_err = sanitize_tsv_field(err)
                print(f"[WARN] {host_alias}: {clean_err}", file=sys.stderr)
                continue

            if err:
                print(f"[WARN] {host_alias}: {sanitize_tsv_field(err)}", file=sys.stderr)

            for line in out.splitlines():
                if line.strip() and line != header:
                    print(line)
    finally:
        stop_ssh_agent(temp_agent_pid)

    if had_failure:
        sys.exit(1)


if __name__ == "__main__":
    main()
