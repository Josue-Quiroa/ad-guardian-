# `ad-guardian`

Auditor y remediador seguro de **Active Directory** orientado a **PyMEs y MSPs**, diseñado para operar en entornos Windows reales sin requerir RSAT ni dependencias externas en el cliente.

---

## Arquitectura y Flujo de Ejecución

```text
Active Directory (LDAP/ADSI, SYSVOL, DCs)
  │
  ▼  1. core-collector (PowerShell 5.1+ nativo, 100% solo lectura, sin RSAT)
snapshot.json  (contrato: contracts/schema.json #/$defs/Snapshot)
  │
  ▼  2. ad-guardian-engine.exe (Rust portátil, +crt-static)
audit_result.json + remediation/remediate_*.ps1 + rollback_*.ps1 + manifest.sha256
  │
  ▼  3. ad-guardian-report.exe (Rust portátil, +crt-static)
report.html  (100% offline, CSP estricto, SVG inline, white-label, @media print -> PDF)
```

---

## Garantías de Seguridad y Diseño

- **Cero RSAT en recolección y remediación:** No utiliza `Import-Module ActiveDirectory` ni cmdlets `Get-AD*` / `Set-AD*`. Emplea únicamente `.NET` y ADSI nativos (`DirectorySearcher` con `PageSize = 1000`, `DirectoryEntry`, `System.DirectoryServices.Protocols.LdapConnection`, sockets TCP `.NET`, named pipes y CIM).
- **100% solo lectura en `/core-collector`:** Ninguna sonda ni consulta modifica objetos, ACLs, GPOs ni servicios en el dominio o en los Controladores de Dominio.
- **Binarios portátiles sin `VCRUNTIME140.dll`:** Configurado con `-C target-feature=+crt-static` en `.cargo/config.toml` para ejecutarse en servidores Windows antiguos sin instalar Visual C++ Redistributable.
- **Zero-Trust sobre atributos de Active Directory:**
  - En `/rules-engine`: validación regex estricta de SIDs (`^S-1-\d+(-\d+)+$`) y GUIDs, rechazo de caracteres de control (`\r`, `\n`, `\0`) y escape obligatorio `'` → `''` en literales PowerShell `'...'`.
  - En `/reporting`: wrapper `HtmlSafe` obligatorio (`&`, `<`, `>`, `"`, `'`) para todo dato dinámico del snapshot o de flags CLI.
- **HTML 100% offline + CSP estricto + Logo seguro:**
  - Cero CDNs, cero fuentes remotas y cero `<script>` / manejadores inline.
  - Incluye `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`.
  - `--logo-path` acepta **únicamente PNG o JPEG** validados por *magic bytes* y tamaño máximo `1 MB` (`1_048_576` bytes), rechazando SVG para evitar XSS vía logotipo.
- **Backups seguros y reversibles:** Todos los scripts generados soportan `-WhatIf` (`SupportsShouldProcess`), verifican idempotencia, guardan respaldos JSON sin secretos ni contraseñas en `.\backups\backup_<RULE_ID>_<timestamp>.json` con **ACLs NTFS restringidas** al usuario ejecutor y `BUILTIN\Administrators` (`S-1-5-32-544`, herencia deshabilitada), y cuentan con su script hermano `rollback_<RULE_ID>.ps1`.

---

## Requisitos y Compilación

### En el equipo cliente / laboratorio (ejecución)
- **Windows PowerShell 5.1+** (incluido por defecto en Windows 10/11 y Windows Server 2016+).
- **No requiere RSAT** ni herramientas externas.
- Binarios compilados `ad-guardian-engine.exe` y `ad-guardian-report.exe` (o compilación local con Rust).

### Para compilar y ejecutar pruebas QA (estación del consultor / CI)
- **Rust** (`x86_64-pc-windows-msvc`) + Visual Studio C++ Build Tools.
- **Python 3.10+** con `jsonschema` (`pip install jsonschema`) para validadores de contrato.

```powershell
# Compilar binarios portátiles en modo release (sin dependencias DLL CRT)
cargo build --release --workspace --offline
```

Los ejecutables quedan en `target\release\ad-guardian-engine.exe` y `target\release\ad-guardian-report.exe`.

---

## Uso Rápido (Orquestador B2B de 1 Clic)

El script `integration\Invoke-ADGuardian.ps1` automatiza todo el pipeline: recolección (o lectura de snapshot existente), evaluación `AD-001`..`AD-008`, verificación criptográfica `manifest.sha256`, generación del reporte HTML white-label y creación de `README_ENTREGA.txt` (+ `.zip` y ACL NTFS opcionales).

### 1. Auditoría completa en dominio Active Directory (en vivo)

```powershell
.\integration\Invoke-ADGuardian.ps1 `
    -ClientName "Acme PyME S.A." `
    -MspName "CyberMSP" `
    -LogoPath .\mi-logo.png `
    -RestrictOutputAcl `
    -CreateZip
```

### 2. Prueba offline / demostración usando un fixture sintético

```powershell
.\integration\Invoke-ADGuardian.ps1 `
    -SnapshotPath .\tests-fixtures\fixtures\02_typical_smb.json `
    -ClientName "Acme PyME S.A." `
    -MspName "CyberMSP" `
    -CreateZip
```

### Parámetros de `integration\Invoke-ADGuardian.ps1`

| Parámetro | Por defecto | Descripción |
|---|---|---|
| `-OutputRoot` | `.\ad-guardian-entrega` | Carpeta raíz donde se crea `ad-guardian_<timestamp>\`. |
| `-SnapshotPath` | `''` | Omite la recolección en vivo y audita un `snapshot.json` existente. |
| `-Server` | `''` | Controlador de dominio o servidor LDAP específico (opcional). |
| `-QueryAllDcsForLastLogon` | `$false` | Consulta `lastLogon` (no replicado) en todos los DCs descubiertos. |
| `-TimeoutSeconds` | `60` | Timeout para búsquedas LDAP (`5`..`600` segundos). |
| `-EnginePath` | Autodetectado | Ruta a `ad-guardian-engine.exe` (`target\release`, `bin\`, `target\debug` o `PATH`). |
| `-ReportPath` | Autodetectado | Ruta a `ad-guardian-report.exe` (`target\release`, `bin\`, `target\debug` o `PATH`). |
| `-Language` | `'es'` | Idioma de hallazgos y scripts (`es` \| `en`). |
| `-ClientName` | `''` | Nombre del cliente para la portada del reporte white-label. |
| `-MspName` | `''` | Nombre del MSP o consultora emisora. |
| `-LogoPath` | `''` | Ruta a logotipo PNG o JPEG (`<= 1 MB`; SVG rechazado). |
| `-CreateZip` | `$false` | Empaqueta la carpeta de entrega en `ad-guardian_<timestamp>.zip`. |
| `-RestrictOutputAcl` | `$false` | Restringe ACLs NTFS del directorio de entrega al usuario actual y `BUILTIN\Administrators`. |

### Estructura del paquete generado

```text
ad-guardian_<yyyyMMdd_HHmmss>/
├── report.html              # Reporte ejecutivo/técnico 100% offline (Ctrl+P -> PDF)
├── audit_result.json        # Resultado validado bajo contracts/schema.json
├── snapshot.json            # Fotografía de solo lectura del estado de AD
├── README_ENTREGA.txt       # Guía rápida de entrega, -WhatIf y rollback en español
└── remediation/
    ├── manifest.sha256      # Hashes SHA-256 de todos los scripts generados
    ├── remediate_<RULE_ID>.ps1
    └── rollback_<RULE_ID>.ps1
```

---

## Uso Manual Paso a Paso (Por Módulo)

### Paso 1: Recolección solo lectura (`/core-collector`)

```powershell
# Dominio actual
.\core-collector\Invoke-ADGuardianCollector.ps1 -OutputPath .\snapshot.json

# DC específico + consulta de lastLogon en todos los DCs
.\core-collector\Invoke-ADGuardianCollector.ps1 `
    -Server dc01.corp.local `
    -QueryAllDcsForLastLogon `
    -TimeoutSeconds 90 `
    -OutputPath .\snapshot.json
```

### Paso 2: Evaluación de reglas y generación de scripts (`/rules-engine`)

```powershell
.\target\release\ad-guardian-engine.exe `
    --input .\snapshot.json `
    --output .\audit_result.json `
    --remediation-dir .\remediation `
    --language es
```

### Paso 3: Generación de reporte HTML/PDF offline (`/reporting`)

```powershell
.\target\release\ad-guardian-report.exe `
    --input .\audit_result.json `
    --output .\report.html `
    --client-name "Acme PyME S.A." `
    --msp-name "CyberMSP" `
    --logo-path .\logo.png
```

Para exportar a PDF, abre `report.html` en Microsoft Edge o Google Chrome y utiliza **Imprimir (`Ctrl+P`) → Guardar como PDF** (el CSS incluye `@media print` optimizado para A4/Letter).

---

## Reglas Evaluadas (`AD-001`..`AD-008`) y Modelo de Riesgo

### Reglas del MVP

| Regla | Qué detecta | Severidad | Tier / Riesgo de ruptura | Remediación y guardias |
|---|---|---|---|---|
| **AD-001** | Cuentas de usuario habilitadas con SPNs (Kerberoasting), excluyendo `krbtgt`, `gMSA`, `sMSA` y equipos. | `critical` (admin) / `high` (estándar) | `sensitive_change` / `high` | `-Mode HardenEncryption` habilita AES (`0x18`); remover SPN requiere `-ConfirmClearSpn -TargetSamAccountName`. |
| **AD-002** | Cuentas habilitadas vulnerables a AS-REP Roasting (`DONT_REQ_PREAUTH`, bit `0x400000`). | `critical` (admin) / `high` (estándar) | `quick_win` / `low` | Limpia bit `0x400000` vía ADSI de forma idempotente; rollback restaura solo ese bit. |
| **AD-003** | Firma SMB (`SecurityMode & 0x02 == 0`) o firma LDAP deshabilitada en Domain Controllers (RWDC vs. RODC). | `critical` (RWDC) / `high` (RODC) | `sensitive_change` / `medium` | `-Phase AuditEvents` (Event ID 2889) previo a `-Phase Enforce` + guía `Default Domain Controllers Policy`. |
| **AD-004** | Servicio Print Spooler (`Spooler`) activo o no deshabilitado en Domain Controllers. | `high` | `quick_win` / `low` | Pre-chequeo `Win32_Printer` (`Shared=True`): aborta si hay impresoras compartidas en el DC salvo `-Force`. |
| **AD-005** | Equipos o cuentas no-DC con Unconstrained Delegation (`TRUSTED_FOR_DELEGATION`, bit `0x80000`). | `critical` | `sensitive_change` / `high` | Limpia bit `0x80000` con filtro `-TargetSamAccountName` + guía Constrained/RBCD. |
| **AD-006** | Cuentas privilegiadas inactivas `> 90` días (y creadas hace `> 90` días) o con `PasswordNeverExpires`. | `critical` (>180d + no expira) / `high` | `sensitive_change` / `medium` | Nunca deshabilita RID `-500` ni el usuario ejecutor; verifica `pwdLastSet` vs `maxPwdAge` salvo `-AllowImmediateExpiration`. |
| **AD-007** | Política de dominio débil (`minPwdLength < 12`, `lockoutThreshold == 0` o `MachineAccountQuota > 0`). | `high` / `medium` | `MAQ=0`: `quick_win` (`low`); Policy: `sensitive_change` (`medium`) | `-ApplyMachineAccountQuota` fija `MAQ=0`; guía `Default Domain Policy` para contraseña/bloqueo. |
| **AD-008** | ACEs `Allow` explícitos (`is_inherited == false`) peligrosos para no privilegiados (allowlist por SID/RID). | `critical` (DCSync/Tier-0/AdminSDHolder) / `high` | `sensitive_change` / `high` | Remoción quirúrgica `RemoveAccessRuleSpecific` con respaldo de **SDDL completo** + rollback exacto. |

> **Nota crítica sobre AD-001 (Kerberoasting):** El modo por defecto `-Mode HardenEncryption` (AES `0x18`) protege la compatibilidad de servicios, pero habilitar AES solo endurece el cifrado del ticket TGS y **NO elimina Kerberoasting** si la contraseña de la cuenta de servicio es débil. La remediación definitiva requiere rotar a una contraseña aleatoria de más de 25 caracteres, migrar a **gMSA** o remover el SPN innecesario.

### Fórmula determinística `risk_score` (0–100)

- **Pesos por severidad (`W_i`):** `critical = 30.0`, `high = 18.0`, `medium = 9.0`, `low = 3.0`, `info / pass / indeterminate = 0.0`.
- **Multiplicador por radio de explosión (`M_i`):** $\min(1.5,\; 1.0 + 0.15 \cdot \ln(n_i))$ para $n_i \ge 1$.
- **Saturación:** $S_{\text{curve}} = 100 \cdot (1 - e^{-E_{\text{total}} / 75.0})$ donde $E_{\text{total}} = \sum (W_i \cdot M_i)$.
- **Pisos de severidad crítica:** `>= 3 critical` → piso `80`; `1–2 critical` → piso `55`; `>= 1 high` → piso `30`.
- **Bandas (`risk_level`):** `0–15` (`low`) · `16–39` (`moderate`) · `40–69` (`high`) · `70–100` (`critical`).
- Si alguna fuente crítica falla o falta telemetría, la regla afectada se marca `indeterminate` y `coverage_confidence` se degrada a `partial` o `degraded` (nunca se asume `pass`).

---

## Ejecución Segura de Remediación y Rollback

1. **Verificar integridad SHA-256** antes de ejecutar cualquier script en producción:
   ```powershell
   Get-Content .\remediation\manifest.sha256
   Get-FileHash .\remediation\remediate_AD-002.ps1 -Algorithm SHA256
   ```
2. **Simular siempre primero con `-WhatIf`:**
   ```powershell
   .\remediation\remediate_AD-002.ps1 -WhatIf
   ```
3. **Aplicar cambio real** (genera respaldo en `.\backups\backup_<RULE_ID>_<timestamp>.json` con ACL NTFS restringida):
   ```powershell
   .\remediation\remediate_AD-002.ps1
   ```
4. **Revertir en caso necesario** usando el script hermano y el archivo de respaldo:
   ```powershell
   .\remediation\rollback_AD-002.ps1 -BackupFile .\backups\backup_AD-002_<timestamp>.json -WhatIf
   .\remediation\rollback_AD-002.ps1 -BackupFile .\backups\backup_AD-002_<timestamp>.json
   ```

---

## Pruebas Automatizadas y Validación

```powershell
# 1. Pruebas unitarias offline del recolector (incl. buffers binarios SMB2 NEGOTIATE y Registry.pol)
powershell -NoProfile -ExecutionPolicy Bypass -File .\core-collector\tests\Invoke-CollectorUnitTests.ps1

# 2. Pruebas unitarias e integración + linter estricto en Rust
cargo test --workspace --offline
cargo clippy --workspace --offline --all-targets -- -D warnings

# 3. Suite E2E completa (4 fixtures + validadores Schema, AST PS 5.1 y HTML/CSP/XSS)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests-fixtures\run_e2e.ps1
```

---

## Documentación del Proyecto

| Documento | Contenido |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Arquitectura completa, fórmula `risk_score`, especificación de `AD-001`..`AD-008` y requisitos de seguridad. |
| [contracts/schema.json](contracts/schema.json) | Contrato inmutable JSON Schema Draft 2020-12 (`#/$defs/Snapshot` y `#/$defs/AuditResult`). |
| [core-collector/README.md](core-collector/README.md) | Detalles técnicos del recolector PowerShell 5.1 sin RSAT y pruebas binarias. |
| [rules-engine/README.md](rules-engine/README.md) | Documentación CLI, motor de reglas, scoring y generación Zero-Trust de scripts `.ps1`. |
| [reporting/README.md](reporting/README.md) | Documentación CLI white-label, escape `HtmlSafe`, CSP estricto y validación de logotipos. |
| [tests-fixtures/README.md](tests-fixtures/README.md) | Descripción de los 4 fixtures sintéticos, `golden_assertions.json` y validadores. |
| [integration/LAB_VALIDATION_CHECKLIST.md](integration/LAB_VALIDATION_CHECKLIST.md) | Runbook paso a paso para validación en laboratorio real de Active Directory. |
| [AGENTS.md](AGENTS.md) | Reglas no negociables del proyecto y fronteras de desarrollo. |
