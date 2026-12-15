# Recolector Nativo `ad-guardian` (`/core-collector`)

Recolector **100% solo lectura** en **PowerShell 5.1+** nativo para auditar entornos de directorio corporativo sin requerir RSAT ni herramientas administrativas externas. Emite un archivo `snapshot.json` compatible con `contracts/schema.json` (`#/$defs/Snapshot`).

## Principios de Diseño

- **Cero dependencias de RSAT:** Utiliza únicamente clases estándar de `.NET` y ADSI (`DirectorySearcher` con `PageSize = 1000`, `SizeLimit = 0`, `PropertiesToLoad` acotado, `Dispose()` en bloques `try/finally`, `DirectoryEntry`, `System.DirectoryServices.Protocols.LdapConnection`, sockets TCP .NET, named pipes y CIM).
- **100% Solo Lectura:** Ninguna operación modifica objetos, atributos, ACLs, GPOs ni servicios en el dominio ni en los Controladores de Dominio.
- **Independiente del idioma del SO:** Identificación de grupos privilegiados Tier-0 por SID/RID canónicos (`-512`, `-519`, `-518`, `-516`, `-521`, `S-1-5-32-544`, etc.) con expansión recursiva protegida contra ciclos.
- **Degradación controlada:** Ante fallos de red, timeouts (`3s` TCP/445, `5s` LDAP/389, `60s` búsquedas LDAP) o falta de permisos (ej. FGPPs o `AdminSDHolder`), registra `status = "unknown"`, agrega advertencias en `metadata.warnings` y actualiza `metadata.check_coverage` sin asumir cumplimiento.
- **Serialización PS 5.1 segura:** Fuerza `-Depth 10`, preserva arreglos de 0 y 1 elementos mediante `@(...)` y escribe en UTF-8 sin BOM.

## Estructura del Módulo

- `Invoke-ADGuardianCollector.ps1`: Punto de entrada CLI (`-OutputPath`, `-Server`, `-QueryAllDcsForLastLogon`, `-TimeoutSeconds`).
- `lib/LdapAdsi.ps1`: Contexto de dominio (`RootDSE` y `Partitions`), paginación LDAP, grupos privilegiados con protección de ciclos, usuarios (incluyendo `gMSA`/`sMSA`/`krbtgt`), equipos y Controladores de Dominio.
- `lib/DomainPolicy.ps1`: Política de contraseñas y bloqueo del dominio, `ms-DS-MachineAccountQuota`, FGPPs y parsers de GPO en SYSVOL (`GptTmpl.inf` y parser binario UTF-16LE de `Registry.pol`).
- `lib/DcProbes.ps1`: Sondas de red .NET puras:
  - Framing NetBIOS (4 bytes) + `SMB2 NEGOTIATE` (`SecurityMode & 0x02`).
  - Prueba de bind LDAP sin firma con `LdapConnection`.
  - Verificación de Print Spooler (`\pipe\spoolss`, CIM `Win32_Service` y `Win32_Printer` `Shared=True`).
- `lib/AclCollector.ps1`: Lectura de `nTSecurityDescriptor` (DACLs) sobre `domain_root`, `admin_sd_holder`, `privileged_group`, `privileged_user`, `dc_ou` y `gpo`, normalizando `object_type_guid` en minúsculas y `sddl_hash` SHA-256.
- `lib/JsonEmitter.ps1`: Normalización de arreglos y escritura UTF-8 sin BOM.
- `tests/Invoke-CollectorUnitTests.ps1`: Suite de pruebas unitarias offline con buffers binarios reales (`SMB2 NEGOTIATE`, `Registry.pol`, `RawSecurityDescriptor`) y validación contra `contracts/schema.json`.

## Uso

```powershell
# Ejecución estándar contra el dominio actual
.\Invoke-ADGuardianCollector.ps1 -OutputPath .\snapshot.json

# Apuntando a un DC específico y consultando lastLogon en todos los DCs
.\Invoke-ADGuardianCollector.ps1 -Server dc01.corp.local -QueryAllDcsForLastLogon -TimeoutSeconds 60 -OutputPath .\snapshot.json
```

## Ejecución de Pruebas Offline

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-CollectorUnitTests.ps1
```
