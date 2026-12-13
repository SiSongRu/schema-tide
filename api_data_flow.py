"""Audit API data flows using permission manifests, contracts, and gateway observations."""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from api_data_diff import inventory, object_value, strict_object


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)


def text(value, label):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string")
    return value


def strings(values, label):
    if not isinstance(values, list):
        raise ValueError(f"{label} must be an array")
    output = {text(value, label) for value in values}
    if len(output) != len(values):
        raise ValueError(f"{label} has duplicates")
    return output


def index(rows, key):
    if not isinstance(rows, list):
        raise ValueError(f"expected list of {key} records")
    indexed = {}
    for raw in rows:
        row = object_value(raw, key)
        name = text(row.get(key), key)
        if name in indexed:
            raise ValueError(f"duplicate {key} {name!r}")
        indexed[name] = row
    return indexed


def check(root: Path, proposal_path: Path) -> dict:
    gateway = object_value(load(root / "gateway.json"), "gateway")
    routes = index(gateway.get("routes"), "id")
    destinations = index(gateway.get("destinations"), "id")
    for destination in destinations.values():
        if destination.get("boundary") not in ("internal", "external"):
            raise ValueError("destination boundary must be internal or external")

    proposal = object_value(load(proposal_path), "connector")
    connector = text(proposal.get("connector"), "connector")
    scopes = strings(proposal.get("requested_scopes"), "requested_scopes")
    tools = index(proposal.get("tools"), "name")
    if not tools:
        raise ValueError("connector needs at least one tool")
    contract_fields = inventory(load(root / "contract.json"))
    sensitive = {}
    operations = set()
    for field, label in contract_fields.items():
        key = (field.method, field.route)
        operations.add(key)
        if label in ("sensitive", "restricted"):
            sensitive.setdefault(key, []).append({
                "status": field.status, "media": field.media, "pointer": field.pointer or "(root)",
                "classification": label,
            })

    observed = Counter()
    log_lines = {}
    for number, line in enumerate((root / "traffic.jsonl").read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        event = object_value(json.loads(line, object_pairs_hook=strict_object), "traffic entry")
        if text(event.get("connector"), "connector") != connector:
            continue
        key = tuple(text(event.get(name), name) for name in ("route", "subject", "destination"))
        observed[key] += 1
        log_lines.setdefault(key, []).append(number)

    rows, findings, required_scopes = [], [], set()
    expected_flow = set()
    for name, tool in sorted(tools.items()):
        route_id = text(tool.get("route"), "route")
        destination_id = text(tool.get("destination"), "destination")
        subject = text(tool.get("subject"), "subject")
        if route_id not in routes or destination_id not in destinations:
            raise ValueError(f"{name}: unknown route or destination")
        route, destination = routes[route_id], destinations[destination_id]
        operation = (text(route.get("method"), "method").upper(), text(route.get("path"), "path"))
        if operation not in operations:
            raise ValueError(f"{name}: no response schema for {operation[0]} {operation[1]}")
        scope = text(route.get("scope"), "scope")
        required_scopes.add(scope)
        flow = (route_id, subject, destination_id)
        expected_flow.add(flow)
        fields = sensitive.get(operation, [])
        allowed = strings(route.get("approved_destinations"), "approved_destinations")
        if not allowed <= destinations.keys():
            raise ValueError(f"{route_id}: approval references an unknown destination")
        permitted = strings(route.get("approved_subjects"), "approved_subjects")
        if scope not in scopes:
            findings.append({"kind": "missing-scope", "tool": name, "detail": scope})
        if subject not in permitted:
            findings.append({"kind": "unapproved-subject", "tool": name, "detail": subject})
        if fields and destination_id not in allowed:
            findings.append({"kind": "sensitive-data-to-unapproved-destination", "tool": name,
                             "detail": destination_id})
        rows.append({
            "tool": name, "route": route_id, "operation": " ".join(operation),
            "owner": text(route.get("owner"), "owner"), "subject": subject,
            "scope": scope, "destination": destination_id, "boundary": destination["boundary"],
            "declared_fields": fields, "observed_calls": observed[flow],
            "evidence": {"gateway_route": route_id, "contract_operation": " ".join(operation),
                         "log_lines": log_lines.get(flow, [])},
        })
    for scope in sorted(scopes - required_scopes):
        findings.append({"kind": "unused-scope", "tool": "", "detail": scope})
    for flow in sorted(observed.keys() - expected_flow):
        findings.append({"kind": "undeclared-observed-flow", "tool": "",
                         "detail": " → ".join(flow), "log_lines": log_lines[flow]})
    return {"connector": connector, "flows": rows, "findings": findings}


def summary(report: dict):
    print(f"Connector {ascii(report['connector'])}")
    for row in report["flows"]:
        print(f"  {ascii(row['tool'])} → {ascii(row['operation'])} → "
              f"{ascii(row['destination'])}  [{row['observed_calls']} logged calls]")
    for finding in report["findings"]:
        print(f"  REVIEW {finding['kind']}: {ascii(finding['detail'])}")
    print(f"{len(report['findings'])} findings")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="directory with gateway, contract, and traffic files")
    parser.add_argument("proposal", type=Path)
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args(argv)
    try:
        report = check(options.root, options.proposal)
    except (ValueError, OSError, RecursionError) as exc:
        print(f"api-data-flow: {exc}", file=sys.stderr)
        return 2
    if options.json:
        print(json.dumps(report, indent=2))
    else:
        summary(report)
    return int(bool(report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
