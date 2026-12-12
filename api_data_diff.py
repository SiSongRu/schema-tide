"""Review declared sensitive-field changes between two OpenAPI JSON snapshots."""

import argparse
import html
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterator

METHODS = frozenset("get put post delete options head patch trace".split())
LEVELS = {"public": 0, "internal": 1, "sensitive": 2, "restricted": 3}
CLASSIFICATION = "x-data-classification"


def strict_object(items: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def object_value(value: object, where: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{where} must be an object")
    return value


@dataclass(frozen=True, order=True)
class Field:
    method: str
    route: str
    status: str
    media: str
    pointer: str


@dataclass(frozen=True)
class Finding:
    kind: str
    field: Field
    before: str | None
    after: str | None


def pointer_token(key: str) -> str:
    return key.replace("~", "~0").replace("/", "~1")


def dereference(
    node: dict, document: dict, seen: frozenset[str]
) -> tuple[dict, frozenset[str]]:
    while "$ref" in node:
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/") or "%" in ref:
            raise ValueError("only unencoded local JSON Pointer references are supported")
        if ref in seen:
            raise ValueError(f"cyclic reference {ref}")
        seen = seen | {ref}
        target = document
        for encoded in ref[2:].split("/"):
            key = encoded.replace("~1", "/").replace("~0", "~")
            if key not in target:
                raise ValueError(f"unresolved reference {ref}")
            target = object_value(target[key], ref)
        # OpenAPI 3.1 schema annotations can accompany a reference.
        overrides = set(node) - {"$ref", CLASSIFICATION, "description", "summary", "title"}
        if overrides:
            raise ValueError(f"unsupported reference siblings: {', '.join(sorted(overrides))}")
        node = target | {key: value for key, value in node.items() if key != "$ref"}
    return node, seen


def fields(
    schema: dict, doc: dict, path: str = "", seen: frozenset[str] = frozenset()
) -> Iterator[tuple[str, str | None]]:
    schema, seen = dereference(schema, doc, seen)
    for keyword in ("allOf", "oneOf", "anyOf", "prefixItems", "patternProperties"):
        if keyword in schema:
            raise ValueError(f"{path or '/'}: unsupported schema keyword {keyword}")
    if isinstance(schema.get("additionalProperties"), dict):
        raise ValueError(f"{path or '/'}: typed additionalProperties is unsupported")
    label = schema.get(CLASSIFICATION)
    if CLASSIFICATION in schema and (not isinstance(label, str) or label not in LEVELS):
        raise ValueError(f"{path or '/'}: unknown data classification")
    yield path, label
    for name, child in object_value(schema.get("properties", {}), "properties").items():
        yield from fields(object_value(child, name), doc, f"{path}/{pointer_token(name)}", seen)
    if "items" in schema:
        yield from fields(object_value(schema["items"], "items"), doc, f"{path}/*", seen)


def inventory(document: dict) -> dict[Field, str | None]:
    doc = object_value(document, "document")
    version = doc.get("openapi")
    if not isinstance(version, str) or not version.startswith(("3.0.", "3.1.")):
        raise ValueError("expected an OpenAPI 3.0 or 3.1 JSON document")
    found = {}
    for route, raw_path in object_value(doc.get("paths"), "paths").items():
        if route.startswith("x-"):
            continue
        if not route.startswith("/"):
            raise ValueError("path must start with '/'")
        path, _ = dereference(object_value(raw_path, route), doc, frozenset())
        for method in sorted(METHODS & path.keys()):
            operation = object_value(path[method], method)
            for status, raw_response in object_value(operation.get("responses"), "responses").items():
                if status.startswith("x-"):
                    continue
                response, _ = dereference(object_value(raw_response, status), doc, frozenset())
                for media, raw_body in object_value(response.get("content", {}), "content").items():
                    body = object_value(raw_body, media)
                    if "schema" not in body:
                        continue
                    for pointer, label in fields(object_value(body["schema"], "schema"), doc):
                        key = Field(method.upper(), route, status, media, pointer)
                        if key in found:
                            raise ValueError(f"ambiguous field location {pointer!r} in {method} {route}")
                        found[key] = label
    return found


def compare(before: dict, after: dict) -> list[Finding]:
    baseline, candidate = inventory(before), inventory(after)
    findings = []
    sensitive = {"sensitive", "restricted"}
    for field, current in sorted(candidate.items()):
        previous = baseline.get(field)
        if previous in sensitive and current is None:
            kind = "label-removed"
        elif previous in sensitive and LEVELS[current] < LEVELS[previous]:
            kind = "classification-lowered"
        elif current in sensitive and previous not in sensitive:
            kind = "sensitive-field-added" if field not in baseline else "classified-sensitive"
        elif current in sensitive and LEVELS[current] > LEVELS[previous]:
            kind = "classification-raised"
        else:
            continue
        findings.append(Finding(kind, field, previous, current))
    return findings


def render(findings: list[Finding]) -> str:
    rows = []
    for entry in findings:
        field = entry.field
        cells = "".join(f"<td>{html.escape(value)}</td>" for value in (
            entry.kind, f"{field.method} {field.route}", f"{field.status} · {field.media}",
            field.pointer or "(root)", entry.before or "—", entry.after or "—",
        ))
        rows.append(f"<tr>{cells}</tr>")
    if not rows:
        rows.append('<tr><td colspan="6">No sensitive response changes found.</td></tr>')
    verdict = "Review required" if findings else "Passed"
    accent = "#ffca89" if findings else "#72edcf"
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Data Diff · Contract review</title>
<style>
:root {{ color-scheme:dark; background:#101725; color:#e6edf8; font:16px system-ui; }}
body {{ max-width:1100px; margin:auto; padding:clamp(24px,6vw,80px); }}
header {{ border-top:3px solid #72edcf; border-bottom:1px solid #344458; padding:28px 0; }}
h1 {{ font-size:clamp(2.5rem,8vw,5rem); letter-spacing:-.075em; margin:0; }}
header p {{ color:{accent}; font-weight:700; margin-bottom:0; }}
section {{ overflow:auto; margin-top:28px; }}
table {{ width:100%; min-width:670px; border-collapse:collapse; background:#162133; }}
th,td {{ padding:14px; border-bottom:1px solid #344458; text-align:left; }}
th {{ color:#a6bdce; font-size:.85rem; }}
td:nth-child(-n+4) {{ font-family:ui-monospace,monospace; overflow-wrap:anywhere; }}
</style>
<main><header><h1>API Data Diff</h1><p>{verdict} · {len(findings)} findings</p></header>
<section aria-label="Data contract findings"><table><thead><tr>
<th scope="col">Finding</th><th scope="col">Operation</th><th scope="col">Response</th>
<th scope="col">Field</th><th scope="col">Before</th><th scope="col">After</th>
</tr></thead><tbody>{"".join(rows)}</tbody></table></section></main></html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--html", type=Path, help="write a standalone HTML review")
    parser.add_argument("--json", action="store_true", help="print structured findings")
    args = parser.parse_args(argv)
    try:
        before, after = [
            json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=strict_object)
            for path in (args.before, args.after)
        ]
        findings = compare(before, after)
        if args.html:
            if args.html.resolve() in {args.before.resolve(), args.after.resolve()}:
                raise ValueError("HTML output must differ from the inputs")
            args.html.write_text(render(findings), encoding="utf-8")
    except (ValueError, OSError, RecursionError) as exc:
        print(f"api-data-diff: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([asdict(finding) for finding in findings], indent=2))
    else:
        for finding in findings:
            f = finding.field
            print(f"{finding.kind:<23} {f.method} {f.route} {f.status} {f.media} "
                  f"{f.pointer or '(root)'}  {finding.before or '—'} → {finding.after or '—'}")
        print(f"{len(findings)} changes require review")
    return int(bool(findings))


if __name__ == "__main__":
    sys.exit(main())
