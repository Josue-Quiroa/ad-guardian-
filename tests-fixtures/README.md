# Fixtures Sintéticos, Validadores y Suite E2E (`/tests-fixtures`)

Suite de aseguramiento de calidad offline que valida el contrato `contracts/schema.json`, los scripts PowerShell generados y la seguridad/estructura de los reportes HTML sin requerir un Active Directory activo.

## Contenido

- **`fixtures/`** (4 snapshots sintéticos):
  - `01_hardened_domain.json`: dominio endurecido (`risk_score = 0`, 8/8 `pass`, `coverage_confidence = complete`).
  - `02_typical_smb.json`: PyME típica (`AD-001`, `AD-004`, `AD-006`, `AD-007` en `fail`, `risk_score = 59` `high`).
  - `03_compromised_legacy.json`: dominio legacy comprometido (8/8 reglas en `fail`, `risk_score = 96` `critical`).
  - `04_edge_cases_xss_injection.json`: payloads XSS e inyección PowerShell en atributos AD, Unicode/español (`Admins. del dominio`, `O'Connor`), DC offline (`status: "unknown"` → `indeterminate` + `degraded`), ACEs `Deny`/heredados, `gMSA`/`krbtgt` y admin reciente (`< 90d`).
- **`expected/golden_assertions.json`:** Rango de puntaje, nivel de riesgo, confianza de cobertura, severidad y conteo de afectados esperados por fixture.
- **`validators/`**:
  - `validate_schema.py`: valida `Snapshot` y `AuditResult` contra `contracts/schema.json` (JSON Schema Draft 2020-12).
  - `validate_ps_scripts.ps1`: verifica AST PS 5.1 (`Parser::ParseFile`), `SupportsShouldProcess`, cero RSAT, emparejamiento `remediate`/`rollback`, integridad SHA-256 en `manifest.sha256`, restricción de ACLs NTFS en backups, anti-inyección y nota AES obligatoria en `AD-001`.
  - `validate_html_report.py`: exige la etiqueta `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`, cero `<script>`, cero `on*=`/`javascript:`, cero URLs externas, presencia de `@media print` y `<svg>` inline, y ausencia de XSS sin escapar.
  - `test_validators.py` y `test_ps_validator.ps1`: auto-pruebas positivas y negativas de los 3 validadores.
- **`run_e2e.ps1`:** Orquestador E2E que ejecuta auto-pruebas, valida los 4 fixtures y corre `ad-guardian-engine` + `ad-guardian-report` + todos los validadores.

## Uso

```powershell
# Solo validar esquema y auto-pruebas de los validadores
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests-fixtures\run_e2e.ps1 -ValidateOnly

# Suite E2E completa usando los binarios compilados
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests-fixtures\run_e2e.ps1

# Validar artefactos individuales manualmente
python .\tests-fixtures\validators\validate_schema.py --schema .\contracts\schema.json --expect-type snapshot .\snapshot.json
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests-fixtures\validators\validate_ps_scripts.ps1 -Path .\remediation -RequireManifest
python .\tests-fixtures\validators\validate_html_report.py .\report.html
```
