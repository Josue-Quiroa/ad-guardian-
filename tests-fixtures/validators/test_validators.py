#!/usr/bin/env python3
"""Suite de auto-pruebas positivas y negativas para los 3 validadores de ad-guardian."""

from __future__ import annotations

import copy
import subprocess
import sys
import unittest
from pathlib import Path

TESTS_FIXTURES_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = TESTS_FIXTURES_DIR.parent
SCHEMA_PATH = REPO_ROOT / "contracts" / "schema.json"
FIXTURES_DIR = TESTS_FIXTURES_DIR / "fixtures"
VALIDATORS_DIR = Path(__file__).resolve().parent

sys.path.insert(0, str(VALIDATORS_DIR))
import validate_html_report  # noqa: E402
import validate_schema  # noqa: E402


VALID_HTML_REPORT = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  <title>Reporte ad-guardian</title>
  <style>
    body { font-family: sans-serif; }
    @media print { .no-print { display: none; } }
  </style>
</head>
<body>
  <header>
    <img src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=" alt="Logo">
    <h1>Auditoría Active Directory</h1>
  </header>
  <main>
    <svg viewBox="0 0 100 100" width="100" height="100" role="img" aria-label="Medidor de riesgo">
      <circle cx="50" cy="50" r="40" fill="none" stroke="#334155" stroke-width="10" />
    </svg>
    <p>Cuenta afectada: &lt;script&gt;alert(1)&lt;/script&gt; y &lt;img src=x onerror=alert(1)&gt;</p>
  </main>
</body>
</html>
"""


class TestSchemaValidator(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = validate_schema.load_json(SCHEMA_PATH)

    def test_all_four_fixtures_valid(self) -> None:
        fixture_files = sorted(FIXTURES_DIR.glob("*.json"))
        self.assertEqual(len(fixture_files), 4, "Deben existir exactamente 4 fixtures JSON.")
        for path in fixture_files:
            with self.subTest(fixture=path.name):
                errors = validate_schema.validate_file(path, self.schema, expected_type="snapshot")
                self.assertEqual(errors, [], f"Fixture invalido {path.name}: {errors}")

    def test_negative_missing_required_field_fails(self) -> None:
        sample = validate_schema.load_json(FIXTURES_DIR / "01_hardened_domain.json")
        broken = copy.deepcopy(sample)
        del broken["domain"]["domain_sid"]
        errors = validate_schema.validate_document(broken, self.schema, expected_type="snapshot")
        self.assertTrue(errors, "Debe fallar cuando falta domain.domain_sid")

    def test_negative_bad_sid_fails(self) -> None:
        sample = validate_schema.load_json(FIXTURES_DIR / "01_hardened_domain.json")
        broken = copy.deepcopy(sample)
        broken["users"][0]["object_sid"] = "INVALID-SID-123"
        errors = validate_schema.validate_document(broken, self.schema, expected_type="snapshot")
        self.assertTrue(errors, "Debe fallar cuando object_sid no cumple el regex WindowsSid")

    def test_negative_additional_property_fails(self) -> None:
        sample = validate_schema.load_json(FIXTURES_DIR / "01_hardened_domain.json")
        broken = copy.deepcopy(sample)
        broken["unexpected_extra_field"] = True
        errors = validate_schema.validate_document(broken, self.schema, expected_type="snapshot")
        self.assertTrue(errors, "Debe rechazar propiedades adicionales no definidas en schema.json")

    def test_negative_wrong_expected_type_fails(self) -> None:
        sample = validate_schema.load_json(FIXTURES_DIR / "01_hardened_domain.json")
        errors = validate_schema.validate_document(sample, self.schema, expected_type="audit_result")
        self.assertTrue(errors, "Un Snapshot debe fallar si se valida como AuditResult")


class TestHtmlReportValidator(unittest.TestCase):
    def test_positive_valid_offline_html(self) -> None:
        errors = validate_html_report.validate_html_content(
            VALID_HTML_REPORT,
            forbidden_raw=["<script>alert(1)</script>", "<img src=x onerror=alert(1)>"],
            expected_escaped=["&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x onerror=alert(1)&gt;"],
            expect_logo=True,
        )
        self.assertEqual(errors, [], f"HTML valido no debe fallar: {errors}")

    def test_negative_missing_csp_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace(
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:;">',
            "",
        )
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("Content-Security-Policy" in e for e in errors))

    def test_negative_relaxed_csp_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace("default-src 'none'", "default-src 'self'")
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("Content-Security-Policy" in e for e in errors))

    def test_negative_script_tag_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace("</main>", "<script>alert(1)</script></main>")
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("<script>" in e for e in errors))

    def test_negative_inline_event_handler_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace("</main>", '<img src="data:image/png;base64,AA==" onerror="alert(1)"></main>')
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("manejadores inline" in e for e in errors))

    def test_negative_external_cdn_url_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace(
            "</head>",
            '<link rel="stylesheet" href="https://cdn.example.com/app.css"></head>',
        )
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("recursos externos" in e for e in errors))

    def test_negative_css_external_url_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace(
            "</style>",
            "body { background-image: url('https://evil.example/bg.png'); }\n</style>",
        )
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("url(...)" in e for e in errors))

    def test_negative_javascript_uri_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace("</main>", '<a href="javascript:alert(1)">link</a></main>')
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("URIs peligrosas" in e for e in errors))

    def test_negative_svg_data_uri_logo_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace(
            "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
            "data:image/svg+xml;base64,PHN2Zy8+",
        )
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("URIs peligrosas" in e for e in errors))

    def test_negative_missing_media_print_and_svg_fails(self) -> None:
        bad = VALID_HTML_REPORT.replace("@media print", "@media screen")
        bad = bad.replace("<svg ", "<div ").replace("</svg>", "</div>")
        errors = validate_html_report.validate_html_content(bad)
        self.assertTrue(any("@media print" in e for e in errors))
        self.assertTrue(any("<svg>" in e for e in errors))


class TestPowerShellValidator(unittest.TestCase):
    def test_ps_positive_and_negative_suite(self) -> None:
        ps_test_script = VALIDATORS_DIR / "test_ps_validator.ps1"
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(ps_test_script),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"test_ps_validator.ps1 fallo (exit {proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
