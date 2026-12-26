#!/usr/bin/env python3
"""Read-only drift audit comparing NetBox device records against observed state."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_DRIFT = 2

DRIFT_CATEGORIES = (
    "missing_in_netbox",
    "missing_in_source",
    "ip_mismatch",
    "status_mismatch",
)

DEFAULT_API_TIMEOUT = 15.0
DEFAULT_API_LIMIT = 100


class AuditError(Exception):
    """Raised on input, parsing, or API errors."""


@dataclass(frozen=True)
class DeviceRecord:
    name: str
    ip: str | None
    status: str | None


@dataclass(frozen=True)
class DriftFinding:
    category: str
    name: str
    netbox_value: str | None
    observed_value: str | None
    detail: str


def normalize_hostname(value: str) -> str:
    return value.strip().lower()


def normalize_ip(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    addr_part = cleaned.split("/", 1)[0].strip()
    if not addr_part:
        return None
    try:
        return str(ipaddress.ip_address(addr_part))
    except ValueError:
        return addr_part.lower()


def normalize_status(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip().lower()
    return cleaned or None


def _extract_ip_field(raw: Any) -> str | None:
    if isinstance(raw, dict):
        return normalize_ip(str(raw.get("address") or ""))
    if isinstance(raw, str):
        return normalize_ip(raw)
    return None


def _extract_status_field(raw: Any) -> str | None:
    if isinstance(raw, dict):
        return normalize_status(str(raw.get("value") or ""))
    if isinstance(raw, str):
        return normalize_status(raw)
    return None


def _parse_netbox_devices(items: list[Any], origin: str) -> dict[str, DeviceRecord]:
    devices: dict[str, DeviceRecord] = {}
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise AuditError(f"{origin}: entry {index} is not a JSON object")
        raw_name = item.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise AuditError(f"{origin}: entry {index} is missing a valid 'name'")
        name = normalize_hostname(raw_name)
        if name in devices:
            raise AuditError(f"{origin}: duplicate NetBox device name '{name}'")

        # Prefer primary_ip4 because NetBox also exposes primary_ip which may be IPv6.
        ip = _extract_ip_field(item.get("primary_ip4"))
        if ip is None:
            ip = _extract_ip_field(item.get("primary_ip"))
        status = _extract_status_field(item.get("status"))
        devices[name] = DeviceRecord(name=name, ip=ip, status=status)
    return devices


def load_netbox_json(path: Path) -> dict[str, DeviceRecord]:
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise AuditError(f"cannot read NetBox JSON '{path}': {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"invalid JSON in '{path}': {exc}") from exc

    if isinstance(payload, dict) and isinstance(payload.get("results"), list):
        items = payload["results"]
    elif isinstance(payload, list):
        items = payload
    else:
        raise AuditError(
            f"'{path}': expected a JSON array or an object containing a 'results' list"
        )
    return _parse_netbox_devices(items, str(path))


def _build_devices_url(base_url: str) -> str:
    parsed = urllib.parse.urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AuditError(f"invalid NetBox URL '{base_url}': expected http(s) URL")

    path = parsed.path.rstrip("/")
    if not path.endswith("/api/dcim/devices"):
        path = f"{path}/api/dcim/devices/"
    else:
        path = f"{path}/"

    query = parsed.query
    if not query:
        query = urllib.parse.urlencode({"limit": DEFAULT_API_LIMIT})
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", query, ""))


def _fetch_json(url: str, token: str, timeout: float) -> Any:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise AuditError(f"refusing non-HTTP(S) pagination URL '{url}'")

    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Token {token}",
            "Accept": "application/json",
            "User-Agent": "netbox-drift-audit/1.0",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise AuditError(
            f"NetBox API HTTP {exc.code} ({exc.reason}) for '{url}'"
        ) from exc
    except urllib.error.URLError as exc:
        raise AuditError(f"NetBox API connection error for '{url}': {exc.reason}") from exc
    except TimeoutError as exc:
        raise AuditError(f"NetBox API request timed out for '{url}'") from exc
    except OSError as exc:
        raise AuditError(f"NetBox API network error for '{url}': {exc}") from exc

    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise AuditError(f"NetBox API returned invalid JSON for '{url}': {exc}") from exc


def load_netbox_api(
    base_url: str, token: str, timeout: float = DEFAULT_API_TIMEOUT
) -> dict[str, DeviceRecord]:
    if not token.strip():
        raise AuditError("NETBOX_TOKEN environment variable is required with --netbox-url")

    next_url: str | None = _build_devices_url(base_url)
    seen_urls: set[str] = set()
    all_items: list[Any] = []

    while next_url is not None:
        if next_url in seen_urls:
            raise AuditError(f"NetBox API pagination loop detected at '{next_url}'")
        seen_urls.add(next_url)

        payload = _fetch_json(next_url, token, timeout)
        if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
            raise AuditError(f"NetBox API response from '{next_url}' lacks 'results' list")

        all_items.extend(payload["results"])
        raw_next = payload.get("next")
        if raw_next is None or raw_next == "":
            next_url = None
        elif isinstance(raw_next, str):
            next_url = urllib.parse.urljoin(next_url, raw_next)
        else:
            raise AuditError(f"NetBox API returned invalid 'next' value at '{next_url}'")

    return _parse_netbox_devices(all_items, base_url)


def load_source_csv(path: Path) -> dict[str, DeviceRecord]:
    try:
        handle = path.open("r", encoding="utf-8-sig", newline="")
    except OSError as exc:
        raise AuditError(f"cannot read source CSV '{path}': {exc}") from exc

    devices: dict[str, DeviceRecord] = {}
    with handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise AuditError(f"source CSV '{path}' is empty or missing a header row")

        header_map = {
            name.strip().lower(): name
            for name in reader.fieldnames
            if name is not None and name.strip()
        }
        name_col = header_map.get("name") or header_map.get("hostname")
        if name_col is None:
            raise AuditError(
                f"source CSV '{path}' must include a 'name' (or 'hostname') column"
            )
        ip_col = header_map.get("ip") or header_map.get("primary_ip")
        status_col = header_map.get("status")

        for line_no, row in enumerate(reader, start=2):
            raw_name = row.get(name_col)
            if raw_name is None or not raw_name.strip():
                if any(isinstance(v, str) and v.strip() for v in row.values()):
                    raise AuditError(f"{path}:{line_no}: row is missing device name")
                continue

            name = normalize_hostname(raw_name)
            if name in devices:
                raise AuditError(f"{path}:{line_no}: duplicate device name '{name}'")

            ip = normalize_ip(row.get(ip_col)) if ip_col is not None else None
            status = normalize_status(row.get(status_col)) if status_col is not None else None
            devices[name] = DeviceRecord(name=name, ip=ip, status=status)

    return devices


def _parse_ansible_facts_file(path: Path) -> DeviceRecord:
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise AuditError(f"cannot read Ansible facts file '{path}': {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise AuditError(f"invalid JSON in Ansible facts file '{path}': {exc}") from exc

    if not isinstance(payload, dict):
        raise AuditError(f"Ansible facts file '{path}' must contain a JSON object")

    # `ansible -m setup --tree` wraps facts under "ansible_facts"; direct dumps do not.
    facts = payload.get("ansible_facts") if isinstance(payload.get("ansible_facts"), dict) else payload

    raw_name = (
        facts.get("ansible_hostname")
        or facts.get("inventory_hostname")
        or facts.get("ansible_nodename")
        or path.stem
    )
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise AuditError(f"Ansible facts file '{path}' lacks a usable hostname")
    name = normalize_hostname(raw_name)

    ip: str | None = None
    default_v4 = facts.get("ansible_default_ipv4")
    if isinstance(default_v4, dict) and default_v4.get("address"):
        ip = normalize_ip(str(default_v4["address"]))
    elif isinstance(facts.get("ansible_all_ipv4_addresses"), list):
        for candidate in facts["ansible_all_ipv4_addresses"]:
            if isinstance(candidate, str) and candidate.strip():
                ip = normalize_ip(candidate)
                break

    raw_status = facts.get("status")
    status = normalize_status(raw_status) if isinstance(raw_status, str) else None
    return DeviceRecord(name=name, ip=ip, status=status)


def load_ansible_facts_dir(directory: Path) -> dict[str, DeviceRecord]:
    if not directory.exists():
        raise AuditError(f"Ansible facts directory '{directory}' does not exist")
    if not directory.is_dir():
        raise AuditError(f"'{directory}' is not a directory")

    fact_files = sorted(directory.glob("*.json"))
    if not fact_files:
        raise AuditError(f"no .json files found in Ansible facts directory '{directory}'")

    devices: dict[str, DeviceRecord] = {}
    for path in fact_files:
        record = _parse_ansible_facts_file(path)
        if record.name in devices:
            raise AuditError(
                f"duplicate hostname '{record.name}' in Ansible facts directory '{directory}'"
            )
        devices[record.name] = record
    return devices


def compare_states(
    netbox_devices: dict[str, DeviceRecord],
    observed_devices: dict[str, DeviceRecord],
) -> list[DriftFinding]:
    findings: list[DriftFinding] = []
    all_names = sorted(set(netbox_devices) | set(observed_devices))

    for name in all_names:
        nb = netbox_devices.get(name)
        obs = observed_devices.get(name)

        if nb is None and obs is not None:
            findings.append(
                DriftFinding(
                    category="missing_in_netbox",
                    name=name,
                    netbox_value=None,
                    observed_value=obs.ip or obs.status or "present",
                    detail="device present in observed source but absent from NetBox",
                )
            )
            continue

        if obs is None and nb is not None:
            findings.append(
                DriftFinding(
                    category="missing_in_source",
                    name=name,
                    netbox_value=nb.ip or nb.status or "present",
                    observed_value=None,
                    detail="device present in NetBox but absent from observed source",
                )
            )
            continue

        assert nb is not None and obs is not None
        if obs.ip is not None and nb.ip != obs.ip:
            findings.append(
                DriftFinding(
                    category="ip_mismatch",
                    name=name,
                    netbox_value=nb.ip,
                    observed_value=obs.ip,
                    detail=f"netbox={nb.ip or '-'} observed={obs.ip}",
                )
            )

        if obs.status is not None and nb.status != obs.status:
            findings.append(
                DriftFinding(
                    category="status_mismatch",
                    name=name,
                    netbox_value=nb.status,
                    observed_value=obs.status,
                    detail=f"netbox={nb.status or '-'} observed={obs.status}",
                )
            )

    order = {category: idx for idx, category in enumerate(DRIFT_CATEGORIES)}
    findings.sort(key=lambda f: (order[f.category], f.name))
    return findings


def _summarize(findings: list[DriftFinding]) -> dict[str, int]:
    counts = {category: 0 for category in DRIFT_CATEGORIES}
    for finding in findings:
        counts[finding.category] += 1
    return counts


def _disp(value: str | None) -> str:
    return value if value is not None else "-"


def format_text(
    findings: list[DriftFinding],
    netbox_count: int,
    observed_count: int,
) -> str:
    summary = _summarize(findings)
    lines = [
        f"NetBox devices: {netbox_count} | Observed devices: {observed_count} | Drift items: {len(findings)}",
        (
            "Summary: "
            f"missing_in_netbox={summary['missing_in_netbox']} "
            f"missing_in_source={summary['missing_in_source']} "
            f"ip_mismatch={summary['ip_mismatch']} "
            f"status_mismatch={summary['status_mismatch']}"
        ),
    ]
    if not findings:
        lines.append("No drift detected.")
        return "\n".join(lines) + "\n"

    cat_width = max(len("CATEGORY"), *(len(f.category) for f in findings))
    name_width = max(len("DEVICE"), *(len(f.name) for f in findings))
    nb_width = max(len("NETBOX"), *(len(_disp(f.netbox_value)) for f in findings))
    obs_width = max(len("OBSERVED"), *(len(_disp(f.observed_value)) for f in findings))

    lines.append("")
    lines.append(
        f"{'CATEGORY':<{cat_width}}  {'DEVICE':<{name_width}}  "
        f"{'NETBOX':<{nb_width}}  {'OBSERVED':<{obs_width}}"
    )
    lines.append(
        f"{'-' * cat_width}  {'-' * name_width}  {'-' * nb_width}  {'-' * obs_width}"
    )
    for finding in findings:
        lines.append(
            f"{finding.category:<{cat_width}}  {finding.name:<{name_width}}  "
            f"{_disp(finding.netbox_value):<{nb_width}}  {_disp(finding.observed_value):<{obs_width}}"
        )
    return "\n".join(lines) + "\n"


def format_markdown(
    findings: list[DriftFinding],
    netbox_count: int,
    observed_count: int,
) -> str:
    summary = _summarize(findings)
    lines = [
        "## NetBox Drift Audit",
        "",
        f"- NetBox devices: {netbox_count}",
        f"- Observed devices: {observed_count}",
        f"- Drift items: {len(findings)}",
        f"- `missing_in_netbox`: {summary['missing_in_netbox']}",
        f"- `missing_in_source`: {summary['missing_in_source']}",
        f"- `ip_mismatch`: {summary['ip_mismatch']}",
        f"- `status_mismatch`: {summary['status_mismatch']}",
        "",
    ]
    if not findings:
        lines.append("No drift detected.")
        return "\n".join(lines) + "\n"

    lines.append("| Category | Device | NetBox | Observed |")
    lines.append("| --- | --- | --- | --- |")
    for finding in findings:
        lines.append(
            f"| `{finding.category}` | `{finding.name}` | "
            f"`{_disp(finding.netbox_value)}` | `{_disp(finding.observed_value)}` |"
        )
    return "\n".join(lines) + "\n"


def format_json(
    findings: list[DriftFinding],
    netbox_count: int,
    observed_count: int,
) -> str:
    payload = {
        "netbox_count": netbox_count,
        "observed_count": observed_count,
        "drift_count": len(findings),
        "summary": _summarize(findings),
        "findings": [asdict(finding) for finding in findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only drift audit comparing NetBox device records against observed state."
    )

    netbox_group = parser.add_mutually_exclusive_group(required=True)
    netbox_group.add_argument(
        "--netbox-json",
        type=Path,
        help="Path to a NetBox /api/dcim/devices/ JSON snapshot or device list.",
    )
    netbox_group.add_argument(
        "--netbox-url",
        help="Base NetBox URL or /api/dcim/devices/ endpoint (uses NETBOX_TOKEN env var).",
    )

    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--source-csv",
        type=Path,
        help="Path to an observed inventory CSV with name, ip, and status columns.",
    )
    source_group.add_argument(
        "--ansible-facts-dir",
        type=Path,
        help="Directory containing Ansible setup JSON fact files.",
    )

    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("text", "md", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        help="Write report to a file path instead of stdout.",
    )
    parser.add_argument(
        "--no-fail-on-drift",
        action="store_true",
        help="Exit with code 0 even when drift is found.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_API_TIMEOUT,
        help=f"HTTP timeout in seconds for --netbox-url (default: {DEFAULT_API_TIMEOUT:g}).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.timeout <= 0:
            raise AuditError("--timeout must be greater than 0")

        if args.netbox_json is not None:
            netbox_devices = load_netbox_json(args.netbox_json)
        else:
            token = os.environ.get("NETBOX_TOKEN", "")
            netbox_devices = load_netbox_api(args.netbox_url, token, timeout=args.timeout)

        if args.source_csv is not None:
            observed_devices = load_source_csv(args.source_csv)
        else:
            observed_devices = load_ansible_facts_dir(args.ansible_facts_dir)

        findings = compare_states(netbox_devices, observed_devices)

        if args.output_format == "text":
            rendered = format_text(findings, len(netbox_devices), len(observed_devices))
        elif args.output_format == "md":
            rendered = format_markdown(findings, len(netbox_devices), len(observed_devices))
        else:
            rendered = format_json(findings, len(netbox_devices), len(observed_devices))

        if args.output is not None:
            try:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(rendered, encoding="utf-8")
            except OSError as exc:
                raise AuditError(f"cannot write output file '{args.output}': {exc}") from exc
        else:
            sys.stdout.write(rendered)

    except AuditError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return EXIT_ERROR

    if findings and not args.no_fail_on_drift:
        return EXIT_DRIFT
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
