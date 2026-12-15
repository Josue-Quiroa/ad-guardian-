#!/usr/bin/env python3
"""Validador de seguridad y estructura para reportes HTML offline de ad-guardian."""

from __future__ import annotations

import argparse
import re
import sys
from html.parser import HTMLParser
from pathlib import Path


EXPECTED_CSP_META = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"
)

RESOURCE_ATTRS = {"src", "href", "xlink:href", "action", "formaction", "poster", "data", "background"}
EXTERNAL_URL_RE = re.compile(r"^\s*(https?://|//)", re.IGNORECASE)
DANGEROUS_URI_RE = re.compile(r"^\s*(javascript:|vbscript:|data\s*:\s*text/html|data\s*:\s*image/svg\+xml)", re.IGNORECASE)
CSS_EXTERNAL_URL_RE = re.compile(r"url\(\s*['\"]?\s*(https?://|//|javascript:|data\s*:\s*image/svg\+xml)", re.IGNORECASE)
CSS_IMPORT_RE = re.compile(r"@import\b", re.IGNORECASE)


class ReportHtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.in_head = False
        self.in_style = False
        self.csp_metas: list[str] = []
        self.script_count = 0
        self.svg_count = 0
        self.inline_event_handlers: list[str] = []
        self.external_resources: list[str] = []
        self.dangerous_uris: list[str] = []
        self.style_blocks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map: dict[str, str] = {}
        for key, val in attrs:
            key_l = key.lower()
            val_s = val or ""
            attr_map[key_l] = val_s

            if key_l.startswith("on"):
                self.inline_event_handlers.append(f"<{tag_l} {key_l}=...>")

            if key_l in RESOURCE_ATTRS:
                if EXTERNAL_URL_RE.match(val_s):
                    self.external_resources.append(f"<{tag_l} {key_l}='{val_s}'>")
                if DANGEROUS_URI_RE.match(val_s):
                    self.dangerous_uris.append(f"<{tag_l} {key_l}='{val_s}'>")

            if key_l == "style":
                if CSS_EXTERNAL_URL_RE.search(val_s) or CSS_IMPORT_RE.search(val_s):
                    self.external_resources.append(f"<{tag_l} style='{val_s[:80]}'>")

        if tag_l == "head":
            self.in_head = True
        elif tag_l == "style":
            self.in_style = True
        elif tag_l == "script":
            self.script_count += 1
        elif tag_l == "svg":
            self.svg_count += 1
        elif tag_l == "meta" and self.in_head:
            http_equiv = attr_map.get("http-equiv", "").strip().lower()
            if http_equiv == "content-security-policy":
                self.csp_metas.append(attr_map.get("content", ""))

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l == "head":
            self.in_head = False
        elif tag_l == "style":
            self.in_style = False

    def handle_data(self, data: str) -> None:
        if self.in_style:
            self.style_blocks.append(data)


def validate_html_content(
    html_text: str,
    forbidden_raw: list[str] | None = None,
    expected_escaped: list[str] | None = None,
    expect_logo: bool = False,
) -> list[str]:
    errors: list[str] = []
    inspector = ReportHtmlInspector()
    inspector.feed(html_text)
    inspector.close()

    # 1. CSP exacto obligatorio en <head>
    if EXPECTED_CSP_META not in inspector.csp_metas:
        errors.append(
            f"Falta <meta http-equiv=\"Content-Security-Policy\" content=\"{EXPECTED_CSP_META}\"> exacto en <head>."
        )

    # 2. Cero <script>
    if inspector.script_count > 0:
        errors.append(f"Se detectaron {inspector.script_count} etiqueta(s) <script> prohibida(s).")

    # 3. Cero handlers inline on*=
    if inspector.inline_event_handlers:
        errors.append(
            f"Se detectaron manejadores inline prohibidos: {', '.join(inspector.inline_event_handlers[:5])}"
        )

    # 4. Cero URIs peligrosas (javascript:, vbscript:, data:text/html, data:image/svg+xml)
    if inspector.dangerous_uris:
        errors.append(
            f"Se detectaron URIs peligrosas prohibidas: {', '.join(inspector.dangerous_uris[:5])}"
        )

    # 5. Cero recursos externos http://, https://, // o CSS url(...) externo / @import
    all_css = "\n".join(inspector.style_blocks)
    if CSS_EXTERNAL_URL_RE.search(all_css) or CSS_IMPORT_RE.search(all_css):
        errors.append("Se detecto url(...) o @import externo/peligroso dentro de <style>.")
    if inspector.external_resources:
        errors.append(
            f"Se detectaron recursos externos prohibidos: {', '.join(inspector.external_resources[:5])}"
        )

    # 6. Presencia de @media print e inline <svg>
    if "@media print" not in all_css:
        errors.append("Falta regla CSS '@media print' para impresion/PDF.")
    if inspector.svg_count == 0:
        errors.append("Falta al menos un grafico <svg> inline.")

    # 7. Verificacion opcional de logo PNG/JPEG embebido
    if expect_logo:
        has_valid_logo = bool(
            re.search(r"data:image/(png|jpeg);base64,[A-Za-z0-9+/=]+", html_text, re.IGNORECASE)
        )
        if not has_valid_logo:
            errors.append("Se esperaba logo embebido data:image/(png|jpeg);base64,... y no fue encontrado.")

    # 8. Verificacion de payloads XSS escapados (nunca crudos)
    for raw_payload in forbidden_raw or []:
        if raw_payload in html_text:
            errors.append(f"Payload XSS sin escapar encontrado en HTML: {raw_payload!r}")

    for escaped_payload in expected_escaped or []:
        if escaped_payload not in html_text:
            errors.append(f"No se encontro el payload XSS esperado en formato escapado: {escaped_payload!r}")

    return errors


def validate_html_file(
    html_path: Path,
    forbidden_raw: list[str] | None = None,
    expected_escaped: list[str] | None = None,
    expect_logo: bool = False,
) -> list[str]:
    try:
        html_text = html_path.read_text(encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        return [f"Error leyendo HTML '{html_path}': {exc}"]
    return validate_html_content(
        html_text,
        forbidden_raw=forbidden_raw,
        expected_escaped=expected_escaped,
        expect_logo=expect_logo,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida que el reporte HTML offline cumpla CSP estricto, cero JS, cero CDN y escape XSS."
    )
    parser.add_argument("html_file", type=Path, help="Archivo HTML a validar.")
    parser.add_argument(
        "--forbidden-raw",
        action="append",
        default=[],
        help="Subcadena XSS cruda que NO debe aparecer en el HTML.",
    )
    parser.add_argument(
        "--expected-escaped",
        action="append",
        default=[],
        help="Subcadena HTML escapada esperada en el reporte.",
    )
    parser.add_argument(
        "--expect-logo",
        action="store_true",
        help="Exige logo incrustado en Base64 PNG/JPEG.",
    )
    args = parser.parse_args(argv)

    errors = validate_html_file(
        args.html_file,
        forbidden_raw=args.forbidden_raw,
        expected_escaped=args.expected_escaped,
        expect_logo=args.expect_logo,
    )
    if errors:
        print(f"[FAIL] {args.html_file} ({len(errors)} error(es)):")
        for err in errors:
            print(f"  - {err}")
        return 1

    print(f"[PASS] {args.html_file}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
