# Arquitectura Técnica — `ad-guardian`

**Versión de Contrato:** `1.0.0` (`contracts/schema.json`, Draft 2020-12)  
**Estado:** Fase 0 — Contrato Congelado (`v0.0-contract-frozen`)  
**Idioma por defecto:** Español (`language = "es"`) para reportes, hallazgos y salida de scripts.

---

## 1. Visión General y Pipeline

`ad-guardian` es una herramienta B2B para **PyMEs y MSPs** que audita Active Directory en modo **100% solo lectura** sin requerir RSAT, evalúa riesgos de identidad de forma determinística, genera scripts de remediación seguros con respaldo/rollback y produce reportes ejecutivos/técnicos 100% offline.

```text
Active Directory (LDAP/ADSI, SYSVOL, DCs)
  │
  ▼  [1] /core-collector (PowerShell 5.1+ nativo, .NET/ADSI, solo lectura)
snapshot.json  (validado contra contracts/schema.json #/$defs/Snapshot)
  │
  ▼  [2] /rules-engine (Rust CLI portátil: ad-guardian-engine)
audit_result.json + remediation/remediate_<RULE_ID>.ps1 + rollback_<RULE_ID>.ps1 + manifest.sha256
  │
  ▼  [3] /reporting (Rust CLI portátil: ad-guardian-report)
report.html  (100% offline, CSP estricto, SVG inline, @media print -> PDF)

[4] /tests-fixtures: valida todo el pipeline E2E contra contracts/schema.json
```

---

## 2. Mapa de Repositorio y Fronteras de Fase 1

```text
ad-guardian/
├── ARCHITECTURE.md                       # [Fase 0 - INMUTABLE en Fase 1]
├── AGENTS.md                             # [Fase 0 - INMUTABLE en Fase 1]
├── Cargo.toml                            # [Fase 0 - INMUTABLE en Fase 1]
├── Cargo.lock                            # [Fase 0 - INMUTABLE en Fase 1]
├── .gitignore                            # [Fase 0 - INMUTABLE en Fase 1]
├── .cargo/config.toml                    # [Fase 0 - INMUTABLE en Fase 1] (+crt-static)
├── .agents/rules/phase1-boundaries.md    # [Fase 0 - INMUTABLE en Fase 1]
├── contracts/schema.json                 # [Fase 0 - CONTRATO INMUTABLE]
│
├── core-collector/                       # [EXCLUSIVO Agente 1 — feat/core-collector]
│   ├── Invoke-ADGuardianCollector.ps1
│   ├── lib/
│   │   ├── LdapAdsi.ps1
│   │   ├── DomainPolicy.ps1
│   │   ├── DcProbes.ps1
│   │   ├── AclCollector.ps1
│   │   └── JsonEmitter.ps1
│   ├── tests/                            # Tests unitarios PS (incl. buffers binarios reales)
│   └── README.md
│
├── rules-engine/                         # [EXCLUSIVO Agente 2 — feat/rules-engine]
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs / lib.rs
│       ├── model/{mod.rs, snapshot.rs, audit_result.rs}
│       ├── scoring.rs
│       ├── rules/{mod.rs, ad001_kerberoast.rs .. ad008_dangerous_acls.rs}
│       └── remediation/{mod.rs, templates.rs}
│
├── reporting/                            # [EXCLUSIVO Agente 3 — feat/reporting]
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs / lib.rs
│       ├── model.rs
│       ├── escape.rs
│       ├── charts.rs
│       ├── styles.rs
│       └── renderer.rs
│
├── tests-fixtures/                       # [EXCLUSIVO Agente 4 — feat/tests-fixtures]
│   ├── fixtures/
│   │   ├── 01_hardened_domain.json
│   │   ├── 02_typical_smb.json
│   │   ├── 03_compromised_legacy.json
│   │   └── 04_edge_cases_xss_injection.json
│   ├── expected/golden_assertions.json
│   ├── validators/
│   │   ├── validate_schema.py
│   │   ├── validate_ps_scripts.ps1
│   │   └── validate_html_report.py
│   └── run_e2e.ps1
│
└── integration/                          # [SOLO FASE 2 — Post-merge]
    ├── Invoke-ADGuardian.ps1
    └── LAB_VALIDATION_CHECKLIST.md
```

### Worktrees Paralelos (Fase 1)

| Agente | Rama Git | Worktree sugerido | Propiedad Exclusiva |
|---|---|---|---|
| **Agente 1** | `feat/core-collector` | `..\ad-guardian-wt\collector` | `core-collector/**` |
| **Agente 2** | `feat/rules-engine` | `..\ad-guardian-wt\rules-engine` | `rules-engine/**` |
| **Agente 3** | `feat/reporting` | `..\ad-guardian-wt\reporting` | `reporting/**` |
| **Agente 4** | `feat/tests-fixtures` | `..\ad-guardian-wt\tests-fixtures` | `tests-fixtures/**` |

**Protocolo RFC de contrato:** Ningún agente puede modificar archivos raíz, `Cargo.toml`, `Cargo.lock` ni `contracts/schema.json` durante Fase 1. Si se requiere un cambio de contrato o dependencia, se eleva un RFC al coordinador para actualizar `main` y re-basar los worktrees.

---

## 3. Recolector (`/core-collector` — PowerShell 5.1+ Sin RSAT)

- **Restricción absoluta:** Cero dependencias de RSAT o módulo `ActiveDirectory` (`Get-AD*` prohibido). Solo `.NET`, ADSI (`System.DirectoryServices.DirectorySearcher`, `DirectoryEntry`), sockets .NET y CIM/WMI estándar. Operación **100% solo lectura**.
- **Paginación y memoria LDAP:** `PageSize = 1000`, `SizeLimit = 0`, `PropertiesToLoad` acotado, `Dispose()` en bloques `try/finally`, control de ciclos en grupos anidados y timeouts cortos explícitos (`3s` TCP/445, `5s` LDAP/389, `60s` búsqueda LDAP). Si un DC no responde o faltan permisos, degrada a `unknown` y registra en `metadata.warnings` y `metadata.check_coverage`.
- **Sondas `.NET` puras aprobadas:**
  - **AD-003 (Firma SMB y LDAP):** Handshake TCP/445 con framing NetBIOS (4 bytes) + `SMB2 NEGOTIATE` (inspeccionando `SecurityMode` bit `0x02` = signing required) y prueba de bind LDAP sin firma (`LdapConnection`), corroborado con parseo de GPO en SYSVOL (`GptTmpl.inf` / `Registry.pol`).
  - **AD-004 (Print Spooler en DCs):** Verificación de named pipe `\pipe\spoolss`, estado SCM/CIM cuando hay permisos, parseo GPO en SYSVOL y consulta de `Win32_Printer` (`Shared = True`) para prevenir rotura de impresoras compartidas.
- **Serialización PS 5.1 segura:** `JsonEmitter.ps1` fuerza `-Depth 10`, envuelve colecciones con `@(...)` (evita colapso de arrays de 0/1 elementos en PS 5.1) y escribe UTF-8 sin BOM.
- **Requisito obligatorio de pruebas binarias (`DcProbes.ps1` y `DomainPolicy.ps1`):** Agente 1 DEBE incluir pruebas unitarias offline con **buffers de bytes reales** que verifiquen:
  1. Framing NetBIOS (4 bytes) + parseo de respuesta binaria `SMB2 NEGOTIATE` (validando `SecurityMode & 0x02`, paquetes cortos/inválidos y manejo de errores).
  2. Parseo binario UTF-16LE de `Registry.pol` (firma `PReg`, versión, registros `[key;value;type;size;data]`, valores `REG_DWORD` y manejo de truncación o corrupción).

---

## 4. Motor de Reglas y Fórmula `risk_score` (`/rules-engine`)

### 4.1 Fórmula Determinística `risk_score` (0–100)

1. **Peso base por severidad (`W_i`) de cada regla con `status == "fail"`:**
   - `critical = 30.0`, `high = 18.0`, `medium = 9.0`, `low = 3.0`, `info / pass / indeterminate = 0.0`.
2. **Multiplicador logarítmico por radio de explosión (`M_i` en `[1.0, 1.5]`):** para `n_i >= 1` objetos afectados:
   $$M_i = \min\left(1.5,\; 1.0 + 0.15 \cdot \ln(n_i)\right)$$
3. **Exposición acumulada y curva de saturación (`K = 75.0`):**
   $$E_{\text{total}} = \sum_{i \in \text{fail}} (W_i \cdot M_i), \qquad S_{\text{curve}} = 100 \cdot \left(1 - e^{-E_{\text{total}} / 75.0}\right)$$
4. **Piso de severidad crítica (`floor`):**
   - `>= 3` reglas `fail` con severidad `critical` -> `floor = 80`
   - `1–2` reglas `fail` con severidad `critical` -> `floor = 55`
   - `0` `critical` y `>= 1` regla `fail` con severidad `high` -> `floor = 30`
   - En otro caso -> `floor = 0`
5. **Puntaje final y bandas (`risk_level`):**
   $$\text{risk\_score} = \text{clamp}\left(\text{round}\left(\max(S_{\text{curve}},\; \text{floor})\right),\; 0,\; 100\right)$$
   - `0..15`: `low` · `16..39`: `moderate` · `40..69`: `high` · `70..100`: `critical`.
   - `coverage_confidence`: `complete` si todas las fuentes críticas están `complete`; `partial` si alguna es `partial`/`skipped`; `degraded` si alguna fuente crítica es `failed` o produce reglas `indeterminate` (jamás asumir `pass` sin evidencia).

### 4.2 Especificación de las 8 Reglas MVP (`AD-001`..`AD-008`)

El motor **siempre** emite exactamente 8 entradas en `findings[]` (una por cada regla `AD-001`..`AD-008`).

| Regla | Detección y Exclusiones Anti-Falso Positivo | Severidad | Tier / `breaking_change_risk` | Remediación y Rollback |
|---|---|---|---|---|
| **AD-001** Kerberoastable | Usuarios habilitados con `service_principal_names` no vacío. Excluye `krbtgt`, `gmsa`, `smsa` y equipos. Diferencia `admin_count == 1` o `is_privileged` vs. estándar y evalúa soporte AES (`0x18`). | `critical` (privilegiada) / `high` (estándar) | `sensitive_change` / `high` | Por defecto `-Mode HardenEncryption` habilita AES (`0x18`) sin romper servicios; borrar SPN exige `-ConfirmClearSpn -TargetSamAccountName`. **Nota obligatoria en `executive_summary`, `technical_details` y salida del script:** habilitar AES solo endurece el cifrado del TGS y **NO** elimina Kerberoasting si la contraseña es débil; la remediación definitiva exige contraseña aleatoria >25 caracteres, migración a gMSA o remoción del SPN. Backup JSON + rollback exacto. |
| **AD-002** AS-REP Roasting | Usuarios habilitados con `dont_req_preauth == true` (`uac & 0x400000`). | `critical` (privilegiada) / `high` (estándar) | `quick_win` / `low` | Limpia bit `0x400000` vía ADSI (idempotente). Rollback restaura únicamente el bit `0x400000`. |
| **AD-003** Firma SMB/LDAP en DCs | Por cada DC (distinguiendo `is_rodc`): `smb_signing.status == "not_required"` o `ldap_signing.status == "not_required"` (si alguno es `unknown` sin confirmación pasa a `indeterminate`). | `critical` (RWDC) / `high` (RODC) | `sensitive_change` / `medium` | `-Phase AuditEvents` (habilita Event ID 2889 antes de forzar) y `-Phase Enforce` + guía obligatoria de `Default Domain Controllers Policy`. Rollback restaura valores previos. |
| **AD-004** Print Spooler en DCs | DC con `print_spooler.status == "running"` o `start_mode != "disabled"`. | `high` | `quick_win` / `low` | Guardia pre-vuelo: consulta `Win32_Printer` (`Shared=True`); si existen impresoras compartidas en el DC aborta salvo `-Force`. Detiene y deshabilita `Spooler` + guía GPO. Rollback restaura `StartMode` y estado. |
| **AD-005** Unconstrained Delegation no-DC | Equipos o cuentas habilitadas con `trusted_for_delegation == true` (`0x80000`) que NO sean Domain Controllers (`!is_domain_controller`, `!(uac & 0x2000)`, `primaryGroupID` distinto de `516`/`521`). | `critical` | `sensitive_change` / `high` | Limpia bit `0x80000` vía ADSI con soporte `-TargetSamAccountName` + guía Constrained/RBCD. Rollback quirúrgico del bit `0x80000`. |
| **AD-006** Privilegiadas inactivas (>90d) / `PwdNeverExpires` | Cuentas `is_privileged` habilitadas (excluyendo `krbtgt`): inactivas >90 días respecto a `snapshot.metadata.collected_at_utc` **y** creadas hace >90 días (`when_created_utc`), o con `password_never_expires == true`. | `critical` (>180d + no expira) / `high` | `sensitive_change` / `medium` | Guardias obligatorias: nunca deshabilita RID `-500` ni el usuario ejecutor; valida `pwd_last_set` vs `max_pwd_age` antes de quitar `0x10000` salvo `-AllowImmediateExpiration`. Rollback restaura bits exactos. |
| **AD-007** Política de dominio débil | `min_pwd_length < 12`, `lockout_threshold == 0` o `machine_account_quota > 0` (FGPPs informadas como contexto). | `high` (`lockout==0` o `len<8`) / `medium` | `MAQ=0`: `quick_win` (`low`); Policy: `sensitive_change` (`medium`) | `-ApplyMachineAccountQuota` fija `MAQ=0` vía ADSI con backup/rollback. Para longitud/bloqueo guía exacta en `Default Domain Policy` (PDC Emulator). |
| **AD-008** ACLs peligrosas en no privilegiados | ACEs `Allow` **explícitos** (`is_inherited == false`) sobre `domain_root`, `admin_sd_holder`, `privileged_group`, `privileged_user`, `dc_ou` y `gpo` con permisos críticos (`GenericAll`, `WriteDacl`, `WriteOwner`, `GenericWrite`, `ForceChangePassword`, `WriteProperty` sobre `member`, `DCSync`). Allowlist exclusivamente por **SID/RID canónico** (independiente del idioma del SO). Etiqueta `MSOL_` / Exchange. | `critical` (DCSync / Tier-0 / AdminSDHolder) / `high` (acotado) | `sensitive_change` / `high` | Remoción quirúrgica vía `RemoveAccessRuleSpecific` con filtro `-TargetDn`/`-TrusteeSid`. Respalda **SDDL completo previo** + definición del ACE en JSON. Rollback re-agrega ACE exacto (o `-RestoreFullSddl`). |

### 4.3 Generación de Scripts y Manifiesto SHA-256

- `/rules-engine` genera `remediate_<RULE_ID>.ps1`, `rollback_<RULE_ID>.ps1` (para cada regla fallida remediable) y `manifest.sha256` dentro de `--remediation-dir`, registrando exactamente los mismos nombres y hashes SHA-256 en `audit_result.json` (`remediation` y `remediation_manifest`).
- Todos los scripts generados incluyen `[CmdletBinding(SupportsShouldProcess = $true)]` (`-WhatIf` / `-Confirm`), verificación de idempotencia, cero RSAT y respaldo previo en `.\backups\backup_<RULE_ID>_<timestamp>.json`.

---

## 5. Reportes Offline y White-Label (`/reporting`)

- CLI: `ad-guardian-report --input <audit_result.json> --output <report.html> [--client-name <nombre>] [--msp-name <msp>] [--logo-path <ruta>]`.
- **100% offline y cero JavaScript:** prohibidas URLs externas (`http://`, `https://`), CDNs, fuentes remotas o etiquetas `<script>`. Gráficos SVG inline puros (gauge de `risk_score` y barras por severidad) + `@media print` optimizado para impresión/PDF A4 y Letter.
- **CSP estricto obligatorio:** Todo HTML generado DEBE incluir exactamente en `<head>`:
  ```html
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  ```
  El validador `validate_html_report.py` DEBE exigir su presencia exacta.
- **Validación estricta de `--logo-path`:** Solo se aceptan imágenes **PNG** (magic bytes `89 50 4E 47 0D 0A 1A 0A`) o **JPEG** (magic bytes `FF D8 FF`), con tamaño máximo **`1 MB` (`1_048_576` bytes)**. Cualquier otro formato (incluido **SVG**, BMP, GIF, WebP o archivos corruptos) DEBE ser rechazado para prevenir XSS vía logo. El binario validado se incrusta en Base64 como `data:image/png;base64,...` o `data:image/jpeg;base64,...`.
- **Separación de remediación:** Secciones diferenciadas para **Quick Wins** (`tier == "quick_win"`) y **Cambios Sensibles** (`tier == "sensitive_change"`), además de Resumen Ejecutivo, Hallazgos Detallados y Apéndice Técnico.

---

## 6. Requisitos Transversales de Seguridad (Zero-Trust)

1. **Zero-Trust en atributos de AD:** Todo atributo leído desde Active Directory (`sam_account_name`, `display_name`, `distinguished_name`, `service_principal_names`, `hostname`, etc.) es tratado como entrada potencialmente maliciosa:
   - En `/rules-engine`: validación estricta por regex de SIDs (`^S-1-\d+(-\d+)+$`) y GUIDs (`^[0-9a-f]{8}-...$`), rechazo o saneamiento de caracteres de control (`\r`, `\n`, `\0`) en valores embebidos y escape obligatorio de comillas simples PowerShell (`'` -> `''`) dentro de literales entre comillas simples (`'...'`), jamás interpolación con comillas dobles `"..."` para datos de AD.
   - En `/reporting`: tipo contenedor obligatorio `HtmlSafe` que escapa `&`, `<`, `>`, `"`, `'` antes de renderizar cualquier dato del `AuditResult` o flags CLI.
2. **Backups JSON restringidos por NTFS ACL y sin secretos:** Todo `backup_<RULE_ID>_<timestamp>.json` creado por los `.ps1` generados DEBE:
   - Restringir sus permisos NTFS inmediatamente tras/durante la creación deshabilitando herencia (`SetAccessRuleProtection($true, $false)`) y otorgando `FullControl` únicamente al **usuario ejecutor actual** (`[System.Security.Principal.WindowsIdentity]::GetCurrent().User`) y a **`BUILTIN\Administrators`** (`S-1-5-32-544`).
   - Almacenar únicamente metadatos y atributos de configuración necesarios para el rollback (ej. `userAccountControl`, `msDS-SupportedEncryptionTypes`, SPNs, SDDL, DWORDs de registro/Spooler), **sin incluir jamás contraseñas, hashes NT/Kerberos ni secretos**.
3. **Binarios portátiles sin DLLs externas:** Compilación configurada en `.cargo/config.toml` con `-C target-feature=+crt-static` para eliminar dependencia de `VCRUNTIME140.dll`.

---

## 7. Validación por Fases (Hitos)

- **Hito 0 (`v0.0-contract-frozen`):** `contracts/schema.json` validado (Draft 2020-12), `cargo check --workspace` verde, `Cargo.lock` congelado, `ARCHITECTURE.md` y reglas de frontera commiteadas y etiquetadas.
- **Hito 1 (Fin Fase 1):** Cada worktree cumple su DoD aislado (`PS Parser` + tests binarios reales en Agente 1; `cargo test` + `clippy -D warnings` en Agentes 2 y 3; 4 fixtures + 3 validadores con tests negativos + `run_e2e.ps1` en Agente 4) y pasa la compuerta `git diff --name-only v0.0-contract-frozen..<rama>`.
- **Hito 2 (Fin Fase 2):** Build `--release` sin `VCRUNTIME140.dll`, `tests-fixtures/run_e2e.ps1` 100% verde, orquestador `integration/Invoke-ADGuardian.ps1` y validación en laboratorio real de AD (usuario estándar, admin y ciclo `-WhatIf` -> remediación -> re-auditoría -> rollback -> re-auditoría).
