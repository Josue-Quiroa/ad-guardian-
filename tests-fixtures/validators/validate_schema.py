#!/usr/bin/env python3
"""Validador JSON Schema Draft 2020-12 para Snapshot y AuditResult de ad-guardian."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "contracts" / "schema.json"


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def build_validator(schema: dict[str, Any], expected_type: str | None = None) -> Draft202012Validator:
    if expected_type == "snapshot":
        effective_schema = {
            "$schema": schema.get("$schema", "https://json-schema.org/draft/2020-12/schema"),
            "$defs": schema["$defs"],
            "$ref": "#/$defs/Snapshot",
        }
    elif expected_type == "audit_result":
        effective_schema = {
            "$schema": schema.get("$schema", "https://json-schema.org/draft/2020-12/schema"),
            "$defs": schema["$defs"],
            "$ref": "#/$defs/AuditResult",
        }
    else:
        effective_schema = schema

    format_checker = FormatChecker()
    Draft202012Validator.check_schema(effective_schema)
    return Draft202012Validator(effective_schema, format_checker=format_checker)


def validate_document(
    data: Any,
    schema: dict[str, Any],
    expected_type: str | None = None,
) -> list[str]:
    validator = build_validator(schema, expected_type=expected_type)
    errors = sorted(validator.iter_errors(data), key=lambda err: list(err.absolute_path))
    formatted: list[str] = []
    for err in errors:
        loc = ".".join(str(part) for part in err.absolute_path) or "<root>"
        formatted.append(f"[{loc}] {err.message}")
    return formatted


def validate_file(
    target_path: Path,
    schema: dict[str, Any],
    expected_type: str | None = None,
) -> list[str]:
    try:
        data = load_json(target_path)
    except Exception as exc:  # noqa: BLE001
        return [f"Error leyendo JSON '{target_path}': {exc}"]
    return validate_document(data, schema, expected_type=expected_type)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida documentos Snapshot y AuditResult contra contracts/schema.json (Draft 2020-12)."
    )
    parser.add_argument(
        "files",
        nargs="+",
        type=Path,
        help="Rutas de archivos JSON a validar.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=DEFAULT_SCHEMA_PATH,
        help="Ruta al archivo JSON Schema (por defecto: contracts/schema.json).",
    )
    parser.add_argument(
        "--expect-type",
        choices=["snapshot", "audit_result", "any"],
        default="any",
        help="Tipo de documento esperado (snapshot, audit_result o any).",
    )
    args = parser.parse_args(argv)

    schema = load_json(args.schema)
    expected_type = None if args.expect_type == "any" else args.expect_type

    has_errors = False
    for file_path in args.files:
        errors = validate_file(file_path, schema, expected_type=expected_type)
        if errors:
            has_errors = True
            print(f"[FAIL] {file_path} ({len(errors)} error(es)):")
            for msg in errors[:20]:
                print(f"  - {msg}")
        else:
            print(f"[PASS] {file_path}")

    return 1 if has_errors else 0


if __name__ == "__main__":
    sys.exit(main())
