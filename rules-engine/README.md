# Motor de Reglas y Generador de Remediación (`/rules-engine`)

Binario Rust portátil (`ad-guardian-engine.exe`, compilado con `+crt-static`) que evalúa de forma determinística las 8 reglas `AD-001`..`AD-008` sobre un `snapshot.json`, calcula `risk_score` (0–100) y genera scripts PowerShell 5.1 seguros de remediación y rollback.

## Uso CLI

```powershell
.\target\release\ad-guardian-engine.exe `
    --input .\snapshot.json `
    --output .\audit_result.json `
    --remediation-dir .\remediation `
    --language es
```

| Flag | Requerido | Descripción |
|---|---|---|
| `--input <SNAPSHOT_JSON>` | Sí | Ruta al `snapshot.json` emitido por `/core-collector`. |
| `--output <AUDIT_RESULT_JSON>` | Sí | Ruta de salida para `audit_result.json` (`#/$defs/AuditResult`). |
| `--remediation-dir <DIR>` | Sí | Carpeta donde se escriben `remediate_*.ps1`, `rollback_*.ps1` y `manifest.sha256`. |
| `--language <es\|en>` | No | Idioma de descripciones, resúmenes y textos de scripts (por defecto `es`). |

## Estructura del Crate

- `src/model/{snapshot.rs, audit_result.rs}`: Structs `serde` estrictos (`deny_unknown_fields`) alineados a `contracts/schema.json`.
- `src/scoring.rs`: Fórmula de `risk_score`, pisos por severidad crítica (`80`/`55`/`30`/`0`), bandas (`low`/`moderate`/`high`/`critical`) y cálculo de `coverage_confidence`.
- `src/rules/ad001_kerberoast.rs` .. `ad008_dangerous_acls.rs`: Evaluación de `AD-001`..`AD-008` con exclusiones anti-falso positivo (`krbtgt`, `gMSA`, `sMSA`, DCs por UAC/primaryGroupID, cuentas creadas `< 90` días, ACEs heredados/`Deny`, allowlist por SID/RID independiente del idioma) y propagación de `indeterminate`.
- `src/remediation/{mod.rs, templates.rs}`:
  - Validación regex estricta de SIDs (`^S-1-\d+(-\d+)+$`) y GUIDs.
  - Rechazo de `\r`, `\n`, `\0` (y separadores Unicode de línea) y escape `'` → `''` en literales `'...'`.
  - Generación de scripts `[CmdletBinding(SupportsShouldProcess = $true)]` sin RSAT, con idempotencia, guardias pre-vuelo, backups JSON restringidos por ACL NTFS (usuario actual + `S-1-5-32-544`, sin secretos) y `manifest.sha256`.
  - Aclaración explícita en `AD-001` (`executive_summary`, `technical_details` y salida del script) de que `-Mode HardenEncryption` (AES `0x18`) no elimina Kerberoasting con contraseñas débiles.

## Pruebas

```powershell
cargo test -p rules-engine --offline
cargo clippy -p rules-engine --offline --all-targets -- -D warnings
```
