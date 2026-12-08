# SSH Key Catalog

Inventory SSH public keys and audit where they are authorized. The scripts export tab-separated values (TSV) for spreadsheets such as Google Sheets. Match rows across the exports using the SHA256 fingerprint.

## Requirements

- Python 3.10 or later
- OpenSSH tools in your `PATH`. Local audits use `ssh-keygen`. Remote audits also use `ssh`, `ssh-agent`, and `ssh-add`, and require Python 3 and `ssh-keygen` on each remote host.

## Quick start

Run these commands from the repository root.

```bash
# Inventory public keys in ~/.ssh. Replace this-machine with your own label.
python3 src/audit_ssh_keys.py -o this-machine --header > ssh_keys_catalog.tsv

# Audit the current user's ~/.ssh/authorized_keys.
python3 src/audit_authorized_keys.py --header > authorized_keys.tsv

# Catalog public key files on selected hosts. Replace my-server with an SSH alias.
python3 src/run_remote_key_catalog.py --only my-server --header > remote_ssh_keys_catalog.tsv

# Audit authorized_keys on selected hosts.
python3 src/run_remote_auth_audit.py --only my-server --header > remote_authorized_keys.tsv
```

The inventory includes each key's filename, algorithm, size, fingerprint, comment, origin label, and file modification date. The authorization audit includes the fingerprint, target account and host, line number, and entry details.

The [script guide](src/README.md) covers the available audit modes and a manual Bash command. For the local inventory, use `--path` to choose a directory and `--origin` to set the origin label. Run any Python script with `--help` to see the flags it accepts.
