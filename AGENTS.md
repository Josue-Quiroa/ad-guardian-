# Reglas del Proyecto `ad-guardian`

Lee y respeta estrictamente estas reglas en todo momento. Para la tabla detallada de propiedad de archivos, RFC de contrato y compuerta de merge, consulta `.agents/rules/phase1-boundaries.md`.

## Principios No Negociables

1. **Idioma:** Todos los reportes, descripciones de reglas, resúmenes ejecutivos y textos de scripts PowerShell se redactan en **español** por defecto.
2. **Cero RSAT en PowerShell (`/core-collector` y scripts generados):** Prohibido usar `Import-Module ActiveDirectory` o cmdlets `Get-AD*` / `Set-AD*`. Usa únicamente `.NET` y ADSI nativos (`DirectorySearcher` con `PageSize = 1000`, `DirectoryEntry`, `System.DirectoryServices.Protocols`, sockets .NET, CIM). `/core-collector` es **100% solo lectura**.
3. **Zero-Trust en atributos de AD:** Todo dato leído desde Active Directory es entrada no confiable:
   - En `/rules-engine`: valida SIDs/GUIDs por regex estricto, rechaza `\r`/`\n`/`\0` en literales embebidos y escapa `'` -> `''` dentro de literales `'...'` en todos los `.ps1` generados.
   - En `/reporting`: usa siempre el newtype `HtmlSafe` (`&`, `<`, `>`, `"`, `'`) para todo valor dinámico.
4. **Backups seguros:** Los archivos `backup_<RULE_ID>_*.json` generados por los `.ps1` deben restringir ACLs NTFS solo al usuario ejecutor y `S-1-5-32-544` (`BUILTIN\Administrators`) sin herencia, y **nunca** deben almacenar secretos ni contraseñas.
5. **Precisión AD-001 (Kerberoasting):** `-Mode HardenEncryption` (AES `0x18`) es la opción segura por defecto para no romper servicios, pero `executive_summary`, `technical_details` y la salida del script deben explicitar que AES solo endurece el TGS y **no elimina Kerberoasting** si la contraseña es débil (remediación definitiva: contraseña aleatoria >25 caracteres, gMSA o remoción del SPN).
6. **HTML Offline + CSP estricto + Logo seguro (`/reporting`):** Cero CDNs, cero fuentes externas y cero `<script>`. Incluye `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`. `--logo-path` acepta **solo PNG o JPEG** verificados por magic bytes y tamaño `<= 1 MB` (`1_048_576` bytes), rechazando SVG.
7. **Parsers binarios (`DcProbes.ps1` y `DomainPolicy.ps1`):** Requieren pruebas unitarias con buffers de bytes reales para framing NetBIOS + `SMB2 NEGOTIATE` y parseo UTF-16LE de `Registry.pol`.

## Fronteras Estrictas en Fase 1

Cada agente paralelo trabaja en su propio `git worktree` desde `v0.0-contract-frozen` y **solo puede crear/editar archivos dentro de su directorio asignado**:
- Agente 1 (`feat/core-collector`): únicamente `core-collector/**`
- Agente 2 (`feat/rules-engine`): únicamente `rules-engine/**`
- Agente 3 (`feat/reporting`): únicamente `reporting/**`
- Agente 4 (`feat/tests-fixtures`): únicamente `tests-fixtures/**`

**Inmutables en Fase 1:** Archivos en la raíz (`ARCHITECTURE.md`, `AGENTS.md`, `Cargo.toml`, `Cargo.lock`, `.gitignore`), `.cargo/`, `.agents/`, `contracts/schema.json` e `integration/`.
