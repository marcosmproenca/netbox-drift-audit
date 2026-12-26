# netbox-drift-audit

Read-only script that compares NetBox device records against observed host data and reports inventory drift. It does not write to NetBox.

This complements `netbox-csv-sync`: use `netbox-csv-sync` to import or update devices in NetBox, and run `netbox-drift-audit` on a schedule (cron, CI, or AWX) to catch divergence between NetBox and scan exports or Ansible facts.

## Drift Categories

- `missing_in_netbox`: device exists in the observed source but not in NetBox.
- `missing_in_source`: device exists in NetBox but not in the observed source.
- `ip_mismatch`: primary IP differs between NetBox and the observed source (CIDR prefix lengths are stripped before comparison).
- `status_mismatch`: device status differs between NetBox and the observed source (skipped when the observed source omits `status`).

Hostnames are trimmed and lowercased before matching.

## Input Formats

**NetBox side (pick one):**
- `--netbox-json <file>`: JSON payload from `/api/dcim/devices/` (`{"results": [...]}`) or a plain JSON array of device objects.
- `--netbox-url <url>`: NetBox base URL or `/api/dcim/devices/` endpoint. Reads the API token from `NETBOX_TOKEN` and follows `next` pagination links.

**Observed side (pick one):**
- `--source-csv <file>`: UTF-8 CSV (BOM tolerated) with `name` (or `hostname`) and optional `ip` (`primary_ip`) and `status` columns.
- `--ansible-facts-dir <dir>`: directory of `*.json` files produced by `ansible -m setup --tree` or flat `ansible_facts` dumps. Uses `ansible_hostname` (falling back to `inventory_hostname`, `ansible_nodename`, or filename stem) and `ansible_default_ipv4.address`.

## Usage

```bash
# Compare JSON snapshots in text format (default)
python audit.py --netbox-json samples/netbox_snapshot.json --source-csv samples/observed.csv

# Query live NetBox API and write Markdown report
export NETBOX_TOKEN="your-read-only-token"
python audit.py --netbox-url https://netbox.example.com --ansible-facts-dir ./facts --format md -o report.md

# JSON output without failing the shell step on drift
python audit.py --netbox-json samples/netbox_snapshot.json --source-csv samples/observed.csv --format json --no-fail-on-drift
```

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Example Output

```text
NetBox devices: 6 | Observed devices: 6 | Drift items: 4
Summary: missing_in_netbox=1 missing_in_source=1 ip_mismatch=1 status_mismatch=1

CATEGORY           DEVICE        NETBOX      OBSERVED
-----------------  ------------  ----------  ----------
missing_in_netbox  srv-cache-01  -           10.20.1.60
missing_in_source  sw-access-04  10.20.1.50  -
ip_mismatch        srv-db-01     10.20.1.30  10.20.1.35
status_mismatch    srv-web-02    planned     active
```

## Exit Codes

- `0`: no drift detected, or `--no-fail-on-drift` was passed.
- `1`: input, file, parsing, or API error.
- `2`: drift detected (intended for cron/AWX alerting).

## Requirements and Limitations

- Python 3.10+ using the standard library only.
- Read-only; remediation stays manual or in separate tooling.
- Compares device name, primary IPv4/IP address, and status only (not interfaces, VLANs, or cables).
- Uses default system TLS trust settings for `--netbox-url`; no flag is provided to disable certificate verification.
- Duplicate normalized hostnames within either input cause an error rather than silent overwrite.
