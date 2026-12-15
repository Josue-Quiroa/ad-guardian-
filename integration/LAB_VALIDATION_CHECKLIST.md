# Checklist de Validación en Laboratorio Real de Active Directory (`ad-guardian`)

Este runbook guía la validación integral en un entorno de laboratorio de Active Directory antes de entregar `ad-guardian` en producción a clientes PyME o MSP.

---

## 1. Topología Recomendada y Prerrequisitos

- **Controladores de Dominio (1–2 nodos):**
  - `DC01`: Windows Server 2019 o 2022 (PDC Emulator / RWDC).
  - `DC02` o `RODC01` (opcional pero recomendado): para validar cobertura multi-DC, `lastLogon` y diferenciación `is_rodc`.
- **Estación de trabajo / Servidor miembro sin RSAT:**
  - Windows 10/11 o Windows Server unido al dominio.
  - Verificar explícitamente ausencia de RSAT:
    ```powershell
    Get-Module -ListAvailable ActiveDirectory
    # Debe devolver vacío.
    ```
- **Artefactos desplegados (portátiles):**
  - `core-collector/`
  - `integration/Invoke-ADGuardian.ps1`
  - `target/release/ad-guardian-engine.exe` (compilado con `+crt-static`)
  - `target/release/ad-guardian-report.exe` (compilado con `+crt-static`)
- **Verificación de portabilidad sin `VCRUNTIME140.dll`:** ejecutar `ad-guardian-engine.exe --help` y `ad-guardian-report.exe --help` en una VM limpia sin Visual C++ Redistributable instalado.

---

## 2. Prueba A — Cuenta de Dominio Estándar (100% Solo Lectura)

Objetivo: validar que `core-collector` opera sin privilegios de Domain Admin ni RSAT y reporta `check_coverage` de forma fiel.

1. Iniciar sesión en la workstation sin RSAT con un **usuario de dominio estándar** (`Domain Users`).
2. Ejecutar el orquestador:
   ```powershell
   .\integration\Invoke-ADGuardian.ps1 -ClientName "Lab PyME" -MspName "MSP Demo"
   ```
3. Verificar en `snapshot.json` y `audit_result.json`:
   - [ ] `metadata.collector_is_elevated == false`.
   - [ ] Paginación LDAP completa (`users` y `computers` > 1,000 si el dominio de prueba supera ese umbral).
   - [ ] Sondas `.NET` puras en `domain_controllers[]`:
     - `smb_signing.probe_method` (`smb2_negotiate` / `combined`) refleja el estado real de `RequireSecuritySignature` en DC01.
     - `ldap_signing.probe_method` (`ldap_unsigned_bind` / `combined`) detecta bind LDAP sin firma cuando está deshabilitada.
     - `print_spooler.detection_method` (`spoolss_pipe` / `combined`) detecta `Spooler` activo en DC01.
   - [ ] Donde faltaron permisos (ej. FGPPs o lectura de `Win32_Printer` remota), el recolector registró advertencias en `warnings[]` y degradó `check_coverage` / `coverage_confidence` (`partial` o `degraded`) sin abortar ni emitir falsos `pass`.
   - [ ] Tiempos de ejecución aceptables y sin bloqueos ante DCs apagados (timeouts de 3s TCP/445, 5s LDAP/389, 60s búsqueda LDAP).

---

## 3. Prueba B — Cuenta de Auditoría / Administrador

Objetivo: validar cobertura `complete` y precisión con credenciales administrativas.

1. Ejecutar con una cuenta con permisos de lectura de `Password Settings Container`, SCM/CIM remoto y `Win32_Printer`:
   ```powershell
   .\integration\Invoke-ADGuardian.ps1 -QueryAllDcsForLastLogon -ClientName "Lab PyME" -MspName "MSP Demo" -CreateZip -RestrictOutputAcl
   ```
2. Verificar:
   - [ ] `summary.coverage_confidence == "complete"`.
   - [ ] FGPPs (`domain.password_policy.fine_grained_policies`) pobladas si existen PSOs en el laboratorio.
   - [ ] `print_spooler.has_shared_printers` refleja con precisión si el DC comparte impresoras.
   - [ ] `acl_entries[]` captura ACEs explícitos (`is_inherited == false`) sobre Domain Root, `AdminSDHolder`, grupos Tier-0 (incluso con Windows Server en español: `"Admins. del dominio"`), OU de DCs y GPOs vinculadas.
   - [ ] `README_ENTREGA.txt`, `.zip` y permisos NTFS restringidos (`-RestrictOutputAcl`) generados correctamente.

---

## 4. Prueba C — Ciclo Completo de Remediación, Backups y Rollback (`AD-001`..`AD-008`)

Para cada regla fallida en el laboratorio:

1. **Integridad SHA-256:**
   - [ ] Comprobar que todos los scripts en `remediation\` coinciden con `remediation\manifest.sha256` y `audit_result.json`.
2. **Simulación previa (`-WhatIf`):**
   - [ ] Ejecutar `.\remediation\remediate_<RULE_ID>.ps1 -WhatIf`.
   - [ ] Confirmar **0 modificaciones** en Active Directory / DCs y salida en español clara.
3. **Aplicación real con guardias de seguridad:**
   - [ ] **`AD-001` (Kerberoasting):** ejecutar `-Mode HardenEncryption` (AES `0x18`); confirmar que la salida del script, `executive_summary` y `technical_details` aclaran explícitamente que AES **no elimina Kerberoasting** si la contraseña es débil (remediación definitiva: contraseña >25 caracteres, gMSA o remoción de SPN). Probar `-ConfirmClearSpn` solo en cuenta de servicio de prueba dedicada.
   - [ ] **`AD-002` (AS-REP Roasting):** confirmar limpieza idempotente del bit `0x400000`.
   - [ ] **`AD-003` (Firma SMB/LDAP en DCs):** ejecutar primero `-Phase AuditEvents` (Event ID 2889), revisar clientes legacy y luego `-Phase Enforce`; verificar nota de `Default Domain Controllers Policy` para evitar reversión por `gpupdate`.
   - [ ] **`AD-004` (Print Spooler en DC):** en un DC con impresora compartida de prueba, confirmar que el script **aborta por seguridad** salvo `-Force`; en DC sin impresoras compartidas, confirmar detención y deshabilitación de `Spooler`.
   - [ ] **`AD-005` (Unconstrained Delegation no-DC):** validar limpieza del bit `0x80000` por servidor objetivo (`-TargetSamAccountName`).
   - [ ] **`AD-006` (Privilegiadas inactivas / `PwdNeverExpires`):** confirmar que nunca deshabilita RID `-500` ni al usuario ejecutor, y que protege cuentas con `pwdLastSet` vencido frente a `maxPwdAge` salvo `-AllowImmediateExpiration`.
   - [ ] **`AD-007` (Política de dominio / MAQ):** validar `-ApplyMachineAccountQuota` (`MAQ = 0`) y guía en `Default Domain Policy` (PDC Emulator).
   - [ ] **`AD-008` (ACLs peligrosas):** validar remoción quirúrgica con `RemoveAccessRuleSpecific` y respaldo completo del SDDL previo.
4. **Auditoría de backups JSON (`.\backups\backup_<RULE_ID>_*.json`):**
   - [ ] Ejecutar `icacls .\backups\backup_<RULE_ID>_*.json`: confirmar herencia deshabilitada y acceso exclusivo para el usuario ejecutor y `BUILTIN\Administrators` (`S-1-5-32-544`).
   - [ ] Inspeccionar el JSON: confirmar que **no contiene** contraseñas, hashes NT/Kerberos ni secretos.
5. **Re-auditoría post-remediación:**
   - [ ] Volver a ejecutar `.\integration\Invoke-ADGuardian.ps1` y confirmar que la regla pasó a `pass` y disminuyó `summary.risk_score`.
6. **Rollback e idempotencia:**
   - [ ] Ejecutar `.\remediation\rollback_<RULE_ID>.ps1 -BackupFile .\backups\backup_<RULE_ID>_<timestamp>.json -WhatIf` y luego sin `-WhatIf`.
   - [ ] Volver a ejecutar `.\integration\Invoke-ADGuardian.ps1` y verificar que el estado original fue restaurado.
   - [ ] Re-ejecutar `remediate_<RULE_ID>.ps1` / `rollback_<RULE_ID>.ps1` una segunda vez para confirmar idempotencia sin errores.

---

## 5. Prueba D — Reporte HTML/PDF Offline y White-Label

1. Abrir `report.html` en Edge/Chrome con **red desconectada** (o DevTools → Network → Offline):
   - [ ] Cero errores de red y cero recursos externos (`http://` / `https://`).
   - [ ] En DevTools → Console/Elements: confirmar presencia exacta de `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">` y cero `<script>`.
   - [ ] Verificar visualización correcta de gráficos SVG inline (gauge y barras por severidad) y separación entre **Quick Wins** y **Cambios Sensibles**.
2. Probar `--logo-path`:
   - [ ] Con PNG y JPEG válidos (`<= 1 MB`): el logotipo se muestra correctamente offline en Base64.
   - [ ] Con archivo `.svg` o imagen `> 1 MB`: `ad-guardian-report.exe` rechaza la ejecución con error explícito.
3. Exportar a PDF desde el navegador (`Ctrl+P`, A4 y Letter):
   - [ ] Sin cortes de tabla o tarjetas rotas gracias a `@media print`.

---

## 6. Registro de Aprobación de Laboratorio

| Fecha | Operador | Dominio Lab | Prueba A (Estándar) | Prueba B (Admin) | Prueba C (Remediación + Rollback) | Prueba D (HTML/PDF) | Resultado |
|---|---|---|---|---|---|---|---|
| YYYY-MM-DD | | | [ ] | [ ] | [ ] | [ ] | |
