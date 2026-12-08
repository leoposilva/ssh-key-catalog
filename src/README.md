# SSH Key Audit Toolkit

Scripts in Python to inventory local SSH public keys, audit `authorized_keys` files on local or remote hosts, and export results in TSV format for tracking and reconciliation (including in Google Sheets).

## Scripts Overview

| Script | Purpose | Output |
| :--- | :--- | :--- |
| `audit_ssh_keys.py` | Scans a directory for `*.pub` keys and extracts metadata and `SHA256` fingerprints. | TSV (`FileName`, `Algorithm`, `Size`, `Fingerprint`, `Comment`, `Origin`, `Date`, `Goal`) |
| `audit_authorized_keys.py` | Audits an `authorized_keys` file and computes the `SHA256` fingerprint of each entry. | TSV (`Fingerprint`, `Target`, `Line`, `Details`) |
| `run_remote_auth_audit.py` | Reads host aliases from `~/.ssh/config`, manages `ssh-agent` key loading, and runs `audit_authorized_keys.py` remotely over SSH. | TSV (`Fingerprint`, `Target`, `Line`, `Details`) |
| `run_remote_key_catalog.py` | Inventories public key files on SSH hosts and labels each row with the remote account and SSH alias. | Same TSV columns as `audit_ssh_keys.py` |

## Requirements

* **Python 3.10+** (standard library only; no third-party packages required).
* **OpenSSH (`ssh-keygen`, `ssh`, and `ssh-agent`)** available in `PATH` (works on Linux, macOS, and Windows with OpenSSH Client installed).

---

## 1. `audit_ssh_keys.py`

Scans a folder for public key files (`*.pub`), invokes `ssh-keygen -lf` to retrieve key size, fingerprint, comment, and algorithm, and records the file modification date (`YYYY-MM-DD`, preferring the matching private key file if present).

### Key Options

* `-p`, `--path`: Folder to scan for `*.pub` files (default: `~/.ssh`).
* `-o`, `--origin`: Required origin/machine label (e.g., `orion`, `personal-pc`, `usb-backup`).
* `-r`, `--recursive`: Search subdirectories as well (non-recursive by default).
* `--header`: Print the TSV header line before rows.

### Examples

```bash
# Scan ~/.ssh (non-recursive) and write a TSV catalog with header
python3 audit_ssh_keys.py --header --origin orion > ssh_keys_catalog.tsv

# Append keys from another folder on the same machine, including subfolders
python3 audit_ssh_keys.py --path ~/Documents/ssh_backups -r --origin orion >> ssh_keys_catalog.tsv

# Append keys from another machine
python3 audit_ssh_keys.py --path ~/.ssh --origin windows-laptop >> ssh_keys_catalog.tsv
```

---

## 2. `audit_authorized_keys.py`

Reads an `authorized_keys` file (skipping blank lines and `#` comments), parses leading SSH options (`command="..."`, `from="..."`, `no-pty`, etc.) when present, computes each key's `SHA256:...` fingerprint via `ssh-keygen -lf -`, and outputs TSV rows formatted with `user@host` as `Target`.

### Key Options

* `-f`, `--file`: Path to `authorized_keys` (default: `~/.ssh/authorized_keys`).
* `-H`, `--host`: Target host name (default: current hostname).
* `-u`, `--user`: Target user name (default: current user).
* `--header`: Print the TSV header line before rows.

### Examples

```bash
# Audit current user's ~/.ssh/authorized_keys on the current host
python3 audit_authorized_keys.py --header > authorized_keys.tsv

# Audit a copied authorized_keys file for a specific user and host
python3 audit_authorized_keys.py --file ~/tmp/vps_auth_keys --user deploy --host vps-web >> authorized_keys.tsv
```

---

## 3. `run_remote_auth_audit.py`

Parses concrete `Host` entries from `~/.ssh/config` (ignoring wildcards such as `*`, `?`, or `!`), ensures an `ssh-agent` is available (starting a temporary one if needed and stopping it on exit), preloads keys so passphrases can be entered interactively during the run, and pipes `audit_authorized_keys.py` into `python3 -` on each remote host without leaving temporary files behind.

### Key Options

* `-c`, `--config`: SSH config used to discover aliases and configure SSH connections (default: `~/.ssh/config`).
* `-s`, `--script`: Path to local `audit_authorized_keys.py` (defaults to the copy beside the runner).
* `-f`, `--file`: Remote `authorized_keys` path to audit (default: `~/.ssh/authorized_keys`).
* `-u`, `--user`: Optional remote user override passed to `audit_authorized_keys.py`.
* `--preload-mode`: How keys are loaded into `ssh-agent` at startup: `config` (`IdentityFile` entries from SSH config, default), `all` (scan `--keys-dir`), or `none`.
* `--keys-dir`: Directories scanned when `--preload-mode all` is used (default: `~/.ssh`).
* `--only`: Run only for the specified SSH config host aliases.
* `--skip`: Skip the specified SSH config host aliases.
* `--timeout`: SSH connection timeout in seconds (default: `10`).
* `--header`: Print the TSV header line before rows.

### Examples

```bash
# Audit all concrete hosts in ~/.ssh/config and save TSV output
python3 run_remote_auth_audit.py --header > remote_authorized_keys.tsv

# Audit only selected hosts while skipping others
python3 run_remote_auth_audit.py --header --only vps-web nas-home --skip offline-box >> remote_authorized_keys.tsv

# Preload candidate keys from additional directories without prompting for config keys only
python3 run_remote_auth_audit.py --header --preload-mode all --keys-dir ~/.ssh ~/keys > remote_authorized_keys.tsv
```

### Output Streams

* **TSV data** is written to `stdout`, so `>` and `>>` produce clean TSV files ready to import or paste into a spreadsheet.
* **Status messages, warnings, and passphrase prompts** are written to `stderr` so they do not pollute the TSV output.
* **Exit status** is nonzero if any host audit fails. The runner continues auditing the remaining hosts and prints their results.


## 4. `run_remote_key_catalog.py`

Runs `audit_ssh_keys.py` over SSH for each concrete host alias in your SSH config. It scans the login account's `~/.ssh` directory for `*.pub` files and reports `user@alias` in the `Origin` column. Each SSH alias selects the account configured for that connection.

```bash
# Catalog all concrete host aliases
python3 run_remote_key_catalog.py --header > remote_ssh_keys_catalog.tsv

# Include subdirectories on selected hosts
python3 run_remote_key_catalog.py --only web-deploy nas --recursive --header > remote_ssh_keys_catalog.tsv
```

Use `--path` to scan a different remote directory. The runner shares the authorization runner's SSH config, host filters, timeout, and key preload options. If a host fails, it reports the error to stderr, continues with other hosts, and exits with a nonzero status.

## 5. Quick manual shell command for Google Sheets
```bash
key=~/.ssh/id_ed25519_rpi_reverse_tunnel && read -r bits fp rest < <(ssh-keygen -lf "$key") && algo="${rest##*\(}" && algo="${algo%\)}" && comment="${rest% \(*}" && printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n" "$(basename "${key%.pub}")" "$algo" "$bits" "$fp" "$comment" "personal-pc" "$(date -r "$key" +%F)"
```
