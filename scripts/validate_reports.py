#!/usr/bin/env python3
"""Validate QuantumGuard example reports against their JSON Schemas.

Requires the Python ``jsonschema`` package. SARIF and CycloneDX are validated
against the official schemas vendored in schemas/external/.
"""

from __future__ import annotations

import json
import sys
import warnings
from pathlib import Path

from jsonschema import Draft202012Validator, RefResolver
from jsonschema.validators import validator_for

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = ROOT / "schemas"
EXAMPLES = ROOT / "examples"


def load(path: Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def errors_for(validator, instance):
    return sorted(validator.iter_errors(instance), key=lambda error: list(error.path))


def report_errors():
    schema = load(SCHEMAS / "scan-report.schema.json")
    finding = load(SCHEMAS / "finding.schema.json")
    resolver = RefResolver(
        base_uri=schema["$id"],
        referrer=schema,
        store={
            "https://github.com/yablokolabs/quantumguard/schemas/finding.schema.json": finding,
        },
    )
    validator = Draft202012Validator(schema, resolver=resolver)
    return errors_for(validator, load(EXAMPLES / "scan.json"))


def schema_errors(instance_path: Path, schema_path: Path):
    schema = load(schema_path)
    instance = load(instance_path)
    validator_class = validator_for(schema)
    validator_class.check_schema(schema)
    return errors_for(validator_class(schema), instance)


def advice_errors():
    schema = load(SCHEMAS / "advice.schema.json")
    return errors_for(Draft202012Validator(schema), load(EXAMPLES / "advice.example.json"))


def html_errors():
    path = EXAMPLES / "report.html"
    text = path.read_text(encoding="utf-8")
    errors = []
    if "<script src=" in text:
        errors.append("HTML report loads an external script")
    if "https://cdn." in text or "http://cdn." in text:
        errors.append("HTML report references a CDN")
    if '<link rel="stylesheet" href="http' in text:
        errors.append("HTML report loads an external stylesheet")
    if "<!doctype html" not in text.lower():
        errors.append("HTML report is not a complete document")
    return errors


def main() -> int:
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    failures = 0
    checks = [
        ("scan report", report_errors),
        (
            "SARIF 2.1.0",
            lambda: schema_errors(
                EXAMPLES / "results.sarif",
                SCHEMAS / "external" / "sarif-2.1.0.schema.json",
            ),
        ),
        (
            "CycloneDX CBOM 1.6",
            lambda: schema_errors(
                EXAMPLES / "cbom.json",
                SCHEMAS / "external" / "bom-1.6.schema.json",
            ),
        ),
        ("advice", advice_errors),
        ("offline HTML", html_errors),
    ]
    for label, check in checks:
        try:
            errors = check()
        except Exception as exc:  # noqa: BLE001 - report validation failures clearly
            failures += 1
            print(f"FAIL {label}: {exc}")
            continue
        if errors:
            failures += 1
            print(f"FAIL {label}: {len(errors)} schema error(s)")
            for error in errors[:10]:
                print(f"  {'/'.join(map(str, error.path))}: {error.message}")
        else:
            print(f"ok   {label}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
