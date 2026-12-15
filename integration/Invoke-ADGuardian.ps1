#Requires -Version 5.1
<#
.SYNOPSIS
    Orquestador B2B de 1 clic para ejecutar el pipeline completo de ad-guardian.
.DESCRIPTION
    Ejecuta de forma secuencial y deterministica:
      1) Recoleccion solo lectura sin RSAT (core-collector\Invoke-ADGuardianCollector.ps1)
         o reutilizacion de un snapshot existente (-SnapshotPath).
      2) Evaluacion de reglas AD-001..AD-008 y generacion de remediacion/rollback
         (ad-guardian-engine.exe).
      3) Verificacion criptografica SHA-256 de manifest.sha256 y todos los .ps1 generados.
      4) Generacion de reporte HTML/PDF 100% offline y white-label (ad-guardian-report.exe).
      5) Creacion de README_ENTREGA.txt en espanol y empaquetado opcional (.zip) y ACLs NTFS.
.PARAMETER OutputRoot
    Directorio raiz donde se creara la carpeta de entrega con marca temporal.
.PARAMETER SnapshotPath
    Ruta opcional a un snapshot.json ya recolectado para auditar sin consultar AD en vivo.
.PARAMETER Server
    Controlador de dominio o servidor LDAP especifico para core-collector (opcional).
.PARAMETER QueryAllDcsForLastLogon
    Si se especifica, consulta lastLogon en todos los DCs descubiertos durante la recoleccion.
.PARAMETER TimeoutSeconds
    Timeout en segundos para busquedas LDAP (5..600, por defecto 60).
.PARAMETER EnginePath
    Ruta explicita a ad-guardian-engine.exe (autodetectado en target\release, bin\, target\debug o PATH).
.PARAMETER ReportPath
    Ruta explicita a ad-guardian-report.exe (autodetectado en target\release, bin\, target\debug o PATH).
.PARAMETER Language
    Idioma de los textos de auditoria y scripts generados ('es' o 'en'; por defecto 'es').
.PARAMETER ClientName
    Nombre del cliente para personalizar el reporte white-label (opcional).
.PARAMETER MspName
    Nombre del MSP o consultora emisora para el reporte white-label (opcional).
.PARAMETER LogoPath
    Ruta a un logotipo PNG o JPEG (<= 1 MB) para incrustar en Base64 offline (opcional).
.PARAMETER CreateZip
    Si se especifica, genera ad-guardian_<timestamp>.zip junto a la carpeta de entrega.
.PARAMETER RestrictOutputAcl
    Si se especifica, restringe las ACLs NTFS de la carpeta de entrega al usuario actual y BUILTIN\Administrators.
.EXAMPLE
    .\integration\Invoke-ADGuardian.ps1 -ClientName "Acme PyME S.A." -MspName "CyberMSP" -CreateZip
.EXAMPLE
    .\integration\Invoke-ADGuardian.ps1 -SnapshotPath .\snapshot.json -ClientName "Acme" -RestrictOutputAcl
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputRoot = '.\ad-guardian-entrega',

    [Parameter(Mandatory = $false)]
    [string]$SnapshotPath = '',

    [Parameter(Mandatory = $false)]
    [string]$Server = '',

    [Parameter(Mandatory = $false)]
    [switch]$QueryAllDcsForLastLogon,

    [Parameter(Mandatory = $false)]
    [ValidateRange(5, 600)]
    [int]$TimeoutSeconds = 60,

    [Parameter(Mandatory = $false)]
    [string]$EnginePath = '',

    [Parameter(Mandatory = $false)]
    [string]$ReportPath = '',

    [Parameter(Mandatory = $false)]
    [ValidateSet('es', 'en')]
    [string]$Language = 'es',

    [Parameter(Mandatory = $false)]
    [string]$ClientName = '',

    [Parameter(Mandatory = $false)]
    [string]$MspName = '',

    [Parameter(Mandatory = $false)]
    [string]$LogoPath = '',

    [Parameter(Mandatory = $false)]
    [switch]$CreateZip,

    [Parameter(Mandatory = $false)]
    [switch]$RestrictOutputAcl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-AdGuardianBinary {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RepoRoot,
        [Parameter(Mandatory = $false)]
        [string]$ExplicitPath,
        [Parameter(Mandatory = $true)]
        [string]$BinaryName
    )

    if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "No se encontro el binario especificado en '$ExplicitPath'."
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    $candidates = @(
        (Join-Path $RepoRoot ("target\release\$BinaryName")),
        (Join-Path $RepoRoot ("bin\$BinaryName")),
        (Join-Path $RepoRoot ("target\debug\$BinaryName"))
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path
        }
    }

    $fromPath = Get-Command -Name $BinaryName -ErrorAction SilentlyContinue
    if ($null -ne $fromPath) {
        return $fromPath.Source
    }

    throw "No se encontro '$BinaryName'. Compila con 'cargo build --release --workspace --offline' o pasa la ruta explicita."
}

function Test-RemediationManifest {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RemediationDir
    )

    $manifestPath = Join-Path $RemediationDir 'manifest.sha256'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        return 0
    }

    $lines = Get-Content -LiteralPath $manifestPath -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $verifiedCount = 0
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            throw "Formato invalido en manifest.sha256: '$line'"
        }
        $expectedHash = $Matches[1].ToLowerInvariant()
        $fileName = $Matches[2].Trim()
        if ($fileName -match '[\\/]' -or $fileName -match '\.\.') {
            throw "Nombre de archivo inseguro en manifest.sha256: '$fileName'"
        }

        $targetFile = Join-Path $RemediationDir $fileName
        if (-not (Test-Path -LiteralPath $targetFile -PathType Leaf)) {
            throw "Falta archivo declarado en manifest.sha256: '$targetFile'"
        }

        $actualHash = (Get-FileHash -LiteralPath $targetFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "Desajuste SHA-256 para '$fileName': esperado $expectedHash, actual $actualHash"
        }
        $verifiedCount++
    }

    return $verifiedCount
}

function Protect-DeliveryDirectoryAcl {
    param(
        [Parameter(Mandatory = $true)]
        [string]$DirectoryPath
    )

    $acl = Get-Acl -LiteralPath $DirectoryPath
    $acl.SetAccessRuleProtection($true, $false)

    $existingRules = @($acl.Access)
    foreach ($rule in $existingRules) {
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop = [System.Security.AccessControl.PropagationFlags]::None
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $allow = [System.Security.AccessControl.AccessControlType]::Allow

    if ($null -ne $currentUser) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($currentUser, $full, $inherit, $prop, $allow)))
    }
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($adminsSid, $full, $inherit, $prop, $allow)))
    Set-Acl -LiteralPath $DirectoryPath -AclObject $acl
}

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Content
    )

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

$integrationRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $integrationRoot
$collectorScript = Join-Path $repoRoot 'core-collector\Invoke-ADGuardianCollector.ps1'

$resolvedEngine = Resolve-AdGuardianBinary -RepoRoot $repoRoot -ExplicitPath $EnginePath -BinaryName 'ad-guardian-engine.exe'
$resolvedReport = Resolve-AdGuardianBinary -RepoRoot $repoRoot -ExplicitPath $ReportPath -BinaryName 'ad-guardian-report.exe'

if (-not [string]::IsNullOrWhiteSpace($LogoPath)) {
    if (-not (Test-Path -LiteralPath $LogoPath -PathType Leaf)) {
        throw "No se encontro el logotipo en '$LogoPath'."
    }
    $LogoPath = (Resolve-Path -LiteralPath $LogoPath).Path
}

if (-not (Test-Path -LiteralPath $OutputRoot)) {
    [void](New-Item -ItemType Directory -Path $OutputRoot -Force)
}
$resolvedOutputRoot = (Resolve-Path -LiteralPath $OutputRoot).Path

$timestamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
$packageDir = Join-Path $resolvedOutputRoot ("ad-guardian_$timestamp")
$remediationDir = Join-Path $packageDir 'remediation'
[void](New-Item -ItemType Directory -Path $packageDir -Force)
[void](New-Item -ItemType Directory -Path $remediationDir -Force)

if ($RestrictOutputAcl) {
    Protect-DeliveryDirectoryAcl -DirectoryPath $packageDir
}

$packageSnapshotPath = Join-Path $packageDir 'snapshot.json'
$auditResultPath = Join-Path $packageDir 'audit_result.json'
$reportHtmlPath = Join-Path $packageDir 'report.html'
$readmePath = Join-Path $packageDir 'README_ENTREGA.txt'

Write-Host '[ad-guardian] ================================================' -ForegroundColor Cyan
Write-Host "[ad-guardian] Carpeta de entrega: $packageDir" -ForegroundColor Cyan

# Paso 1: Recoleccion o reutilizacion de snapshot
if (-not [string]::IsNullOrWhiteSpace($SnapshotPath)) {
    if (-not (Test-Path -LiteralPath $SnapshotPath -PathType Leaf)) {
        throw "No se encontro el snapshot especificado en '$SnapshotPath'."
    }
    $resolvedSnap = (Resolve-Path -LiteralPath $SnapshotPath).Path
    Write-Host "[ad-guardian] [1/4] Usando snapshot existente: $resolvedSnap"
    Copy-Item -LiteralPath $resolvedSnap -Destination $packageSnapshotPath -Force
} else {
    if (-not (Test-Path -LiteralPath $collectorScript -PathType Leaf)) {
        throw "No se encontro el recolector en '$collectorScript'."
    }
    Write-Host '[ad-guardian] [1/4] Ejecutando core-collector (100% solo lectura, sin RSAT)...'
    $collectorParams = @{
        OutputPath     = $packageSnapshotPath
        TimeoutSeconds = $TimeoutSeconds
    }
    if (-not [string]::IsNullOrWhiteSpace($Server)) {
        $collectorParams['Server'] = $Server
    }
    if ($QueryAllDcsForLastLogon) {
        $collectorParams['QueryAllDcsForLastLogon'] = $true
    }
    & $collectorScript @collectorParams
}

if (-not (Test-Path -LiteralPath $packageSnapshotPath -PathType Leaf)) {
    throw "No se genero '$packageSnapshotPath'."
}

# Paso 2: Evaluacion deterministica y generacion de scripts de remediacion
Write-Host '[ad-guardian] [2/4] Evaluando reglas AD-001..AD-008 con ad-guardian-engine...'
& $resolvedEngine `
    --input $packageSnapshotPath `
    --output $auditResultPath `
    --remediation-dir $remediationDir `
    --language $Language
if ($LASTEXITCODE -ne 0) {
    throw "ad-guardian-engine.exe fallo con codigo de salida $LASTEXITCODE."
}

# Paso 3: Verificacion de integridad SHA-256
Write-Host '[ad-guardian] [3/4] Verificando integridad SHA-256 de scripts en manifest.sha256...'
$verifiedScripts = Test-RemediationManifest -RemediationDir $remediationDir
Write-Host "[ad-guardian]       Scripts verificados con SHA-256 integro: $verifiedScripts"

# Paso 4: Generacion de reporte HTML/PDF 100% offline
Write-Host '[ad-guardian] [4/4] Generando reporte HTML/PDF offline con ad-guardian-report...'
$reportArgs = @(
    '--input', $auditResultPath,
    '--output', $reportHtmlPath
)
if (-not [string]::IsNullOrWhiteSpace($ClientName)) {
    $reportArgs += @('--client-name', $ClientName)
}
if (-not [string]::IsNullOrWhiteSpace($MspName)) {
    $reportArgs += @('--msp-name', $MspName)
}
if (-not [string]::IsNullOrWhiteSpace($LogoPath)) {
    $reportArgs += @('--logo-path', $LogoPath)
}

& $resolvedReport @reportArgs
if ($LASTEXITCODE -ne 0) {
    throw "ad-guardian-report.exe fallo con codigo de salida $LASTEXITCODE."
}

# Paso 5: Generar README_ENTREGA.txt en espanol
$auditJson = Get-Content -LiteralPath $auditResultPath -Raw -Encoding UTF8 | ConvertFrom-Json
$ad001Finding = $auditJson.findings | Where-Object { $_.rule_id -eq 'AD-001' } | Select-Object -First 1
$ad001Note = if ($null -ne $ad001Finding -and $ad001Finding.status -eq 'fail') {
    @"
[AVISO CRITICO AD-001 (KERBEROASTING)]
- El script remediate_AD-001.ps1 utiliza -Mode HardenEncryption (AES 0x18) por defecto para evitar interrupciones en servicios.
- IMPORTANTE: habilitar AES solo endurece el cifrado del TGS y NO elimina Kerberoasting si la contrasena de la cuenta es debil.
- Remediacion definitiva: rotar a contrasena aleatoria >25 caracteres, migrar a gMSA o remover el SPN (-ConfirmClearSpn).
"@
} else {
    '- AD-001 (Kerberoasting): sin cuentas expuestas detectadas en este snapshot.'
}

$readmeContent = @"
========================================================================
ad-guardian — Paquete de Auditoria y Remediacion Segura de Active Directory
========================================================================

Dominio evaluado        : $($auditJson.metadata.domain_dns_root) ($($auditJson.metadata.domain_netbios_name))
SID del dominio         : $($auditJson.metadata.domain_sid)
Nivel funcional         : $($auditJson.metadata.functional_level_name)
Fecha de analisis (UTC) : $($auditJson.metadata.analyzed_at_utc)
ID de auditoria         : $($auditJson.metadata.audit_id)

Resumen de Riesgo
-----------------
- Risk Score            : $($auditJson.summary.risk_score) / 100 ($($auditJson.summary.risk_level))
- Confianza cobertura   : $($auditJson.summary.coverage_confidence)
- Reglas fallidas       : $($auditJson.summary.score_breakdown.rules_failed)
- Reglas aprobadas      : $($auditJson.summary.score_breakdown.rules_passed)
- Reglas indeterminadas : $($auditJson.summary.score_breakdown.rules_indeterminate)
- Quick Wins            : $($auditJson.summary.quick_wins_count)
- Cambios Sensibles     : $($auditJson.summary.sensitive_changes_count)

Contenido del Paquete
---------------------
1. report.html           : Reporte ejecutivo y tecnico 100% offline (CSP estricto; imprimir a PDF con Ctrl+P).
2. audit_result.json     : Resultado estructurado bajo contrato Schema v1.0.0.
3. snapshot.json         : Fotografia solo lectura del estado de AD recolectado.
4. remediation\          : Scripts PowerShell 5.1 (-WhatIf, idempotentes, sin RSAT) y manifest.sha256 ($verifiedScripts archivos verificados).

Uso Seguro de Remediacion y Rollback
------------------------------------
1) Verificar hashes antes de ejecutar en un controlador de dominio o equipo administrativo:
   Get-Content .\remediation\manifest.sha256
2) Simular SIEMPRE antes de aplicar cambios reales (-WhatIf):
   .\remediation\remediate_<RULE_ID>.ps1 -WhatIf
3) Al ejecutar sin -WhatIf, cada script crea un respaldo en .\backups\backup_<RULE_ID>_<timestamp>.json
   con ACLs NTFS restringidas al usuario ejecutor y BUILTIN\Administrators (S-1-5-32-544), sin secretos ni contrasenas.
4) Para revertir un cambio usando el respaldo generado:
   .\remediation\rollback_<RULE_ID>.ps1 -BackupFile .\backups\backup_<RULE_ID>_<timestamp>.json -WhatIf

$ad001Note
"@

Write-Utf8NoBomFile -Path $readmePath -Content $readmeContent

$zipPath = $null
if ($CreateZip) {
    $zipPath = "$packageDir.zip"
    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $packageDir,
        $zipPath,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $true
    )
    Write-Host "[ad-guardian] Paquete ZIP generado: $zipPath" -ForegroundColor Green
}

Write-Host '[ad-guardian] Entrega completada correctamente:' -ForegroundColor Green
Write-Host "  - Snapshot    : $packageSnapshotPath"
Write-Host "  - AuditResult : $auditResultPath"
Write-Host "  - Reporte HTML: $reportHtmlPath"
Write-Host "  - Remediacion : $remediationDir ($verifiedScripts scripts verificados)"
Write-Host "  - Guia entrega: $readmePath"
if ($null -ne $zipPath) {
    Write-Host "  - Archivo ZIP : $zipPath"
}
