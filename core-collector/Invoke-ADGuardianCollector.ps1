#Requires -Version 5.1
<#
.SYNOPSIS
    Recolector nativo 100% solo lectura de ad-guardian para Active Directory (sin RSAT).
.DESCRIPTION
    Ejecuta auditoria de solo lectura mediante .NET y ADSI (DirectorySearcher, LdapConnection,
    sockets .NET y CIM), recopilando informacion del dominio, politicas, FGPPs, GPOs en SYSVOL,
    controladores de dominio (sondas SMB2, LDAP y Print Spooler), usuarios, equipos, grupos
    privilegiados y DACLs criticas. Emite un archivo JSON validable contra contracts/schema.json.
.PARAMETER OutputPath
    Ruta del archivo JSON de salida (por defecto: .\snapshot.json).
.PARAMETER Server
    Controlador de dominio o servidor LDAP especifico al que consultar (opcional).
.PARAMETER QueryAllDcsForLastLogon
    Si se especifica, consulta el atributo lastLogon (no replicado) en todos los DCs descubiertos.
.PARAMETER TimeoutSeconds
    Tiempo maximo en segundos para busquedas LDAP (por defecto: 60).
.EXAMPLE
    .\Invoke-ADGuardianCollector.ps1 -OutputPath .\snapshot.json
.EXAMPLE
    .\Invoke-ADGuardianCollector.ps1 -Server dc01.corp.local -QueryAllDcsForLastLogon -TimeoutSeconds 90 -OutputPath .\out\snap.json
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath = '.\snapshot.json',

    [Parameter(Mandatory = $false)]
    [string]$Server = '',

    [Parameter(Mandatory = $false)]
    [switch]$QueryAllDcsForLastLogon,

    [Parameter(Mandatory = $false)]
    [ValidateRange(5, 600)]
    [int]$TimeoutSeconds = 60
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $scriptRoot 'lib\LdapAdsi.ps1')
. (Join-Path $scriptRoot 'lib\DomainPolicy.ps1')
. (Join-Path $scriptRoot 'lib\DcProbes.ps1')
. (Join-Path $scriptRoot 'lib\AclCollector.ps1')
. (Join-Path $scriptRoot 'lib\JsonEmitter.ps1')

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$warnings = New-Object 'System.Collections.Generic.List[hashtable]'

$coverage = [ordered]@{
    ldap_users            = 'skipped'
    ldap_computers        = 'skipped'
    ldap_groups           = 'skipped'
    domain_policy         = 'skipped'
    dc_smb_signing        = 'skipped'
    dc_ldap_signing       = 'skipped'
    dc_print_spooler      = 'skipped'
    acls_critical_objects = 'skipped'
    gpo_sysvol            = 'skipped'
}

Write-Host '[ad-guardian] Iniciando recoleccion nativa de solo lectura (sin RSAT)...' -ForegroundColor Cyan

# Identidad del ejecutor actual
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$collectorUserSid = if ($null -ne $identity.User) { $identity.User.Value } else { $null }
$collectorUserSam = $identity.Name
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
$isElevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$collectorHost = try { [System.Net.Dns]::GetHostName() } catch { $env:COMPUTERNAME }
if ([string]::IsNullOrWhiteSpace($collectorHost)) { $collectorHost = 'localhost' }

# 1. Contexto del dominio
Write-Host '[ad-guardian] [1/7] Descubriendo contexto del dominio via RootDSE y Partitions...'
$domainContext = Read-DirectoryDomainContext -Server $Server -TimeoutSeconds $TimeoutSeconds -Warnings $warnings

# 2. Politica de dominio, MAQ y FGPPs
Write-Host '[ad-guardian] [2/7] Recolectando politica de contrasenas, MAQ y FGPPs...'
$policyResult = Get-DomainPasswordPolicyAndMaq -DomainContext $domainContext -TimeoutSeconds $TimeoutSeconds -Warnings $warnings
$coverage.domain_policy = $policyResult.coverage

# 3. GPOs en SYSVOL (GptTmpl.inf y Registry.pol)
Write-Host '[ad-guardian] [3/7] Analizando GPOs de Controladores de Dominio en SYSVOL...'
$sysvolSettings = Get-SysvolDcGpoSettings -DomainContext $domainContext -TimeoutSeconds $TimeoutSeconds -Warnings $warnings
$coverage.gpo_sysvol = $sysvolSettings.coverage

# 4. Controladores de Dominio y sondas de red/servicio
Write-Host '[ad-guardian] [4/7] Enumerando Controladores de Dominio y ejecutando sondas (.NET)...'
$dcsOut = New-Object 'System.Collections.Generic.List[hashtable]'
$dcHostnames = @()
try {
    $rawDcs = Read-DirectoryDomainControllers -DomainContext $domainContext -TimeoutSeconds $TimeoutSeconds -Warnings $warnings
    $dcHostnames = @($rawDcs | ForEach-Object { $_.hostname })

    $smbOk = 0; $smbFail = 0
    $ldapOk = 0; $ldapFail = 0
    $spoolOk = 0; $spoolFail = 0

    foreach ($dc in $rawDcs) {
        $targetAddr = if (-not [string]::IsNullOrWhiteSpace($dc.ipv4_address)) { $dc.ipv4_address } else { $dc.hostname }

        $smbProbe = Test-DcSmbSigning -TargetHost $targetAddr -TimeoutMs 3000 -GpoRequireSecuritySignature $sysvolSettings.gpo_require_security_signature
        if ($smbProbe.status -eq 'unknown') {
            $smbFail++
            $null = $warnings.Add((New-CollectorWarning -Code 'DC_SMB_PROBE_UNKNOWN' -Scope 'dc_smb_signing' -Target $dc.hostname -Message "Sonda SMB2 en '$($dc.hostname)' devolvio unknown: $($smbProbe.error)"))
        }
        else { $smbOk++ }

        $ldapProbe = Test-DcLdapSigning -TargetHost $dc.hostname -TimeoutMs 5000 -GpoLdapServerIntegrity $sysvolSettings.gpo_ldap_server_integrity -GpoChannelBinding $sysvolSettings.gpo_channel_binding
        if ($ldapProbe.status -eq 'unknown') {
            $ldapFail++
            $null = $warnings.Add((New-CollectorWarning -Code 'DC_LDAP_PROBE_UNKNOWN' -Scope 'dc_ldap_signing' -Target $dc.hostname -Message "Sonda LDAP en '$($dc.hostname)' devolvio unknown: $($ldapProbe.error)"))
        }
        else { $ldapOk++ }

        $spoolProbe = Test-DcPrintSpooler -TargetHost $dc.hostname -TimeoutMs 3000 -GpoSpoolerStartMode $sysvolSettings.gpo_spooler_start_mode
        if ($spoolProbe.status -eq 'unknown') {
            $spoolFail++
            $null = $warnings.Add((New-CollectorWarning -Code 'DC_SPOOLER_PROBE_UNKNOWN' -Scope 'dc_print_spooler' -Target $dc.hostname -Message "Sonda Print Spooler en '$($dc.hostname)' devolvio unknown: $($spoolProbe.error)"))
        }
        else { $spoolOk++ }

        $null = $dcsOut.Add([ordered]@{
            hostname           = $dc.hostname
            sam_account_name   = $dc.sam_account_name
            distinguished_name = $dc.distinguished_name
            object_sid         = $dc.object_sid
            operating_system   = $dc.operating_system
            is_rodc            = $dc.is_rodc
            is_pdc_emulator    = $dc.is_pdc_emulator
            ipv4_address       = $dc.ipv4_address
            smb_signing        = $smbProbe
            ldap_signing       = $ldapProbe
            print_spooler      = $spoolProbe
        })
    }

    $coverage.dc_smb_signing = if ($smbFail -eq 0 -and $smbOk -gt 0) { 'complete' } elseif ($smbOk -gt 0) { 'partial' } else { 'failed' }
    $coverage.dc_ldap_signing = if ($ldapFail -eq 0 -and $ldapOk -gt 0) { 'complete' } elseif ($ldapOk -gt 0) { 'partial' } else { 'failed' }
    $coverage.dc_print_spooler = if ($spoolFail -eq 0 -and $spoolOk -gt 0) { 'complete' } elseif ($spoolOk -gt 0) { 'partial' } else { 'failed' }
}
catch {
    $coverage.dc_smb_signing = 'failed'
    $coverage.dc_ldap_signing = 'failed'
    $coverage.dc_print_spooler = 'failed'
    $null = $warnings.Add((New-CollectorWarning -Code 'DC_ENUM_FAILED' -Scope 'domain_controllers' -Target $domainContext.default_nc -Message "Error enumerando Domain Controllers: $($_.Exception.Message)"))
}

# 5. Grupos privilegiados (expansion recursiva por SID/RID con proteccion de ciclos)
Write-Host '[ad-guardian] [5/7] Expandiendo grupos privilegiados por SID/RID...'
$privilegedGroups = @()
$sidToGroupNames = @{}
try {
    $grpRes = Read-DirectoryPrivilegedGroups -DomainContext $domainContext -TimeoutSeconds $TimeoutSeconds -Warnings $warnings
    $privilegedGroups = $grpRes.privileged_groups
    $sidToGroupNames = $grpRes.sid_to_group_names
    $coverage.ldap_groups = 'complete'
}
catch {
    $coverage.ldap_groups = 'failed'
    $null = $warnings.Add((New-CollectorWarning -Code 'LDAP_GROUPS_FAILED' -Scope 'ldap_groups' -Target $domainContext.default_nc -Message "Error recolectando grupos privilegiados: $($_.Exception.Message)"))
}

# 6. Usuarios y equipos
Write-Host '[ad-guardian] [6/7] Recolectando usuarios, cuentas de servicio y equipos...'
$usersOut = @()
try {
    $usersOut = Read-DirectoryUsers -DomainContext $domainContext -SidToGroupNames $sidToGroupNames `
        -DcHostnames $dcHostnames -QueryAllDcsForLastLogon:$QueryAllDcsForLastLogon `
        -TimeoutSeconds $TimeoutSeconds -Warnings $warnings
    $coverage.ldap_users = 'complete'
}
catch {
    $coverage.ldap_users = 'failed'
    $null = $warnings.Add((New-CollectorWarning -Code 'LDAP_USERS_FAILED' -Scope 'ldap_users' -Target $domainContext.default_nc -Message "Error recolectando usuarios: $($_.Exception.Message)"))
}

$computersOut = @()
try {
    $computersOut = Read-DirectoryComputers -DomainContext $domainContext -TimeoutSeconds $TimeoutSeconds
    $coverage.ldap_computers = 'complete'
}
catch {
    $coverage.ldap_computers = 'failed'
    $null = $warnings.Add((New-CollectorWarning -Code 'LDAP_COMPUTERS_FAILED' -Scope 'ldap_computers' -Target $domainContext.default_nc -Message "Error recolectando equipos: $($_.Exception.Message)"))
}

# 7. DACLs sobre objetos criticos
Write-Host '[ad-guardian] [7/7] Recolectando DACLs (nTSecurityDescriptor) sobre objetos criticos...'
$aclsOut = @()
try {
    $aclRes = Get-CriticalObjectAcls -DomainContext $domainContext -PrivilegedGroups $privilegedGroups `
        -Users $usersOut -TimeoutSeconds $TimeoutSeconds -Warnings $warnings
    $aclsOut = $aclRes.acl_entries
    $coverage.acls_critical_objects = $aclRes.coverage
}
catch {
    $coverage.acls_critical_objects = 'failed'
    $null = $warnings.Add((New-CollectorWarning -Code 'ACLS_COLLECTION_FAILED' -Scope 'acls_critical_objects' -Target $domainContext.default_nc -Message "Error recolectando ACLs criticas: $($_.Exception.Message)"))
}

$stopwatch.Stop()
$durationMs = [int64]$stopwatch.ElapsedMilliseconds

$snapshot = [ordered]@{
    schema_type    = 'snapshot'
    schema_version = '1.0.0'
    metadata       = [ordered]@{
        snapshot_id            = [Guid]::NewGuid().ToString('D')
        collector_version      = '1.0.0'
        collected_at_utc       = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        collector_host         = $collectorHost
        collector_user_sid     = $collectorUserSid
        collector_user_sam     = $collectorUserSam
        collector_is_elevated  = [bool]$isElevated
        collection_duration_ms = $durationMs
        warnings               = [object[]]$warnings.ToArray()
        check_coverage         = $coverage
    }
    domain         = [ordered]@{
        dns_root              = $domainContext.dns_root
        netbios_name          = $domainContext.netbios_name
        distinguished_name    = $domainContext.default_nc
        domain_sid            = $domainContext.domain_sid
        forest_dns_root       = $domainContext.forest_dns_root
        functional_level      = $domainContext.functional_level
        functional_level_name = $domainContext.functional_level_name
        pdc_emulator          = $domainContext.pdc_emulator
        machine_account_quota = $policyResult.machine_account_quota
        password_policy       = $policyResult.password_policy
    }
    domain_controllers = [object[]]$dcsOut.ToArray()
    users              = [object[]]$usersOut
    computers          = [object[]]$computersOut
    privileged_groups  = [object[]]$privilegedGroups
    acl_entries        = [object[]]$aclsOut
}

$writtenPath = Write-SnapshotJsonFile -Snapshot $snapshot -OutputPath $OutputPath -Depth 10
Write-Host "[ad-guardian] Recoleccion completada en ${durationMs}ms. Snapshot guardado en: $writtenPath" -ForegroundColor Green
