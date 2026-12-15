#Requires -Version 5.1
<#
.SYNOPSIS
    Pruebas unitarias offline (sin AD) para core-collector, incluyendo buffers binarios reales.
.DESCRIPTION
    Verifica:
    1. Framing NetBIOS (4 bytes) + parser SMB2 NEGOTIATE (SecurityMode & 0x02, truncacion, SMB1, NTSTATUS error).
    2. Parser binario UTF-16LE de Registry.pol (PReg v1, REG_DWORD, REG_SZ, corrupcion/truncacion) y GptTmpl.inf.
    3. Expansion recursiva de grupos privilegiados con proteccion contra ciclos.
    4. Parser de DACL binario (RawSecurityDescriptor, GenericRead >= 0, ObjectAce GUID minusculas, sddl_hash).
    5. Serializacion JSON PS 5.1 (arrays de 0/1 elementos, UTF-8 sin BOM) y validacion contra contracts/schema.json.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testsDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$collectorRoot = Split-Path -Parent $testsDir
$repoRoot = Split-Path -Parent $collectorRoot

. (Join-Path $collectorRoot 'lib\LdapAdsi.ps1')
. (Join-Path $collectorRoot 'lib\DomainPolicy.ps1')
. (Join-Path $collectorRoot 'lib\DcProbes.ps1')
. (Join-Path $collectorRoot 'lib\AclCollector.ps1')
. (Join-Path $collectorRoot 'lib\JsonEmitter.ps1')

$script:Passed = 0
$script:Failed = 0

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )
    if ($Condition) {
        $script:Passed++
    }
    else {
        $script:Failed++
        Write-Host "[FAIL] $Message" -ForegroundColor Red
    }
}

function Assert-Equal {
    param(
        $Expected,
        $Actual,
        [string]$Message
    )
    if ($Expected -eq $Actual) {
        $script:Passed++
    }
    else {
        $script:Failed++
        Write-Host "[FAIL] $Message (esperado: '$Expected', actual: '$Actual')" -ForegroundColor Red
    }
}

function New-MockSmb2NegotiateResponseBytes {
    param(
        [uint16]$SecurityMode,
        [uint16]$Dialect = 0x0311,
        [int64]$NtStatus = 0,
        [uint16]$Command = 0,
        [byte]$NetBiosType = 0x00,
        [byte[]]$ProtocolMagic = @(0xFE, 0x53, 0x4D, 0x42)
    )

    # 4 bytes NetBIOS + 64 bytes SMB2 Header + 64 bytes SMB2 NEGOTIATE Response Body = 132 bytes
    $payloadLen = 128
    $buf = New-Object byte[] (4 + $payloadLen)

    $buf[0] = $NetBiosType
    $buf[1] = 0x00
    $buf[2] = 0x00
    $buf[3] = [byte]$payloadLen

    # SMB2 Header (offset 4..67)
    [System.Buffer]::BlockCopy($ProtocolMagic, 0, $buf, 4, 4)
    [System.Buffer]::BlockCopy([System.BitConverter]::GetBytes([uint16]64), 0, $buf, 8, 2)
    [System.Buffer]::BlockCopy([System.BitConverter]::GetBytes([int32]$NtStatus), 0, $buf, 12, 4)
    [System.Buffer]::BlockCopy([System.BitConverter]::GetBytes($Command), 0, $buf, 16, 2)

    # SMB2 NEGOTIATE Response Body (offset 68..131)
    [System.Buffer]::BlockCopy([System.BitConverter]::GetBytes([uint16]65), 0, $buf, 68, 2)
    [System.Buffer]::BlockCopy([System.BitConverter]::GetBytes($SecurityMode), 0, $buf, 70, 2)
    [System.Buffer]::BlockCopy([System.BitConverter]::GetBytes($Dialect), 0, $buf, 72, 2)

    return , $buf
}

function New-MockRegistryPolBytes {
    param(
        [hashtable[]]$Entries
    )

    $ms = New-Object System.IO.MemoryStream
    try {
        $utf16 = [System.Text.Encoding]::Unicode
        # Cabecera PReg + version 1
        $hdr = [byte[]]@(0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00)
        $ms.Write($hdr, 0, $hdr.Length)

        $openBracket = $utf16.GetBytes('[')
        $closeBracket = $utf16.GetBytes(']')
        $semi = $utf16.GetBytes(';')
        $nullChar = [byte[]]@(0x00, 0x00)

        foreach ($e in $Entries) {
            $ms.Write($openBracket, 0, $openBracket.Length)

            $kBytes = $utf16.GetBytes([string]$e.Key)
            $ms.Write($kBytes, 0, $kBytes.Length)
            $ms.Write($nullChar, 0, 2)
            $ms.Write($semi, 0, $semi.Length)

            $vBytes = $utf16.GetBytes([string]$e.Value)
            $ms.Write($vBytes, 0, $vBytes.Length)
            $ms.Write($nullChar, 0, 2)
            $ms.Write($semi, 0, $semi.Length)

            $tBytes = [System.BitConverter]::GetBytes([uint32]$e.Type)
            $ms.Write($tBytes, 0, 4)
            $ms.Write($semi, 0, $semi.Length)

            [byte[]]$dataBytes = $e.DataBytes
            $sBytes = [System.BitConverter]::GetBytes([uint32]$dataBytes.Length)
            $ms.Write($sBytes, 0, 4)
            $ms.Write($semi, 0, $semi.Length)

            if ($dataBytes.Length -gt 0) {
                $ms.Write($dataBytes, 0, $dataBytes.Length)
            }
            $ms.Write($closeBracket, 0, $closeBracket.Length)
        }

        return , $ms.ToArray()
    }
    finally {
        $ms.Dispose()
    }
}

Write-Host '=== [Test 1] Framing NetBIOS + SMB2 NEGOTIATE (buffers reales) ==='
$reqPkt = New-NetBiosSmb2NegotiatePacket
$reqNbLen = ([int]$reqPkt[1] -shl 16) -bor ([int]$reqPkt[2] -shl 8) -bor ([int]$reqPkt[3])
Assert-Equal 108 $reqNbLen 'NetBIOS length del request SMB2 NEGOTIATE debe ser 108'
Assert-Equal 112 $reqPkt.Length 'Longitud total del request SMB2 NEGOTIATE debe ser 112'
Assert-Equal 0xFE $reqPkt[4] 'Request SMB2 debe iniciar con 0xFE'

# Signing required (0x03 = enabled + required)
$respReq = New-MockSmb2NegotiateResponseBytes -SecurityMode 0x0003 -Dialect 0x0311
$pReq = Parse-Smb2NegotiateResponse -Buffer $respReq
Assert-True $pReq.valid 'SMB2 NEGOTIATE con SecurityMode=0x03 debe ser valido'
Assert-Equal 'required' $pReq.status 'SecurityMode=0x03 debe reportar status=required'
Assert-True $pReq.signing_required 'signing_required debe ser true'
Assert-Equal '0x0311' $pReq.dialect 'Dialecto SMB 3.1.1 debe decodificarse correctamente'

# Signing enabled but NOT required (0x01)
$respNotReq = New-MockSmb2NegotiateResponseBytes -SecurityMode 0x0001 -Dialect 0x0302
$pNotReq = Parse-Smb2NegotiateResponse -Buffer $respNotReq
Assert-True $pNotReq.valid 'SMB2 NEGOTIATE con SecurityMode=0x01 debe ser valido'
Assert-Equal 'not_required' $pNotReq.status 'SecurityMode=0x01 debe reportar status=not_required'
Assert-True (-not $pNotReq.signing_required) 'signing_required debe ser false para 0x01'

# Error NTSTATUS
$respErr = New-MockSmb2NegotiateResponseBytes -SecurityMode 0x0003 -NtStatus 0xC0000022
$pErr = Parse-Smb2NegotiateResponse -Buffer $respErr
Assert-True (-not $pErr.valid) 'NTSTATUS != 0 debe invalidar respuesta SMB2'
Assert-Equal 'unknown' $pErr.status 'NTSTATUS != 0 debe degradar a unknown'

# Respuesta SMB1
$respSmb1 = New-MockSmb2NegotiateResponseBytes -SecurityMode 0x0003 -ProtocolMagic @(0xFF, 0x53, 0x4D, 0x42)
$pSmb1 = Parse-Smb2NegotiateResponse -Buffer $respSmb1
Assert-True (-not $pSmb1.valid) 'Respuesta SMB1 debe ser rechazada limpiamente'
Assert-Equal 'unknown' $pSmb1.status 'Respuesta SMB1 debe degradar a unknown'

# Paquete truncado
$truncBuf = $respReq[0..50]
$pTrunc = Parse-Smb2NegotiateResponse -Buffer $truncBuf
Assert-True (-not $pTrunc.valid) 'Paquete SMB2 truncado debe fallar limpiamente'
Assert-Equal 'unknown' $pTrunc.status 'Paquete SMB2 truncado debe degradar a unknown'

# Paquete vacio / NetBIOS erroneo
$pEmpty = Parse-Smb2NegotiateResponse -Buffer ([byte[]]@(0x81, 0x00, 0x00, 0x10))
Assert-True (-not $pEmpty.valid) 'NetBIOS tipo != 0x00 debe fallar limpiamente'

Write-Host '=== [Test 2] Parser binario UTF-16LE Registry.pol y GptTmpl.inf ==='
$polBytes = New-MockRegistryPolBytes -Entries @(
    @{
        Key       = 'System\CurrentControlSet\Services\LanManServer\Parameters'
        Value     = 'RequireSecuritySignature'
        Type      = 4
        DataBytes = [System.BitConverter]::GetBytes([uint32]1)
    },
    @{
        Key       = 'System\CurrentControlSet\Services\NTDS\Parameters'
        Value     = 'LDAPServerIntegrity'
        Type      = 4
        DataBytes = [System.BitConverter]::GetBytes([uint32]2)
    },
    @{
        Key       = 'System\CurrentControlSet\Services\Spooler'
        Value     = 'Start'
        Type      = 4
        DataBytes = [System.BitConverter]::GetBytes([uint32]4)
    },
    @{
        Key       = 'Software\Policies\Test'
        Value     = 'Banner'
        Type      = 1
        DataBytes = [System.Text.Encoding]::Unicode.GetBytes("Solo autorizado`0")
    }
)
$polParsed = Parse-RegistryPolBytes -Bytes $polBytes
Assert-True $polParsed.valid 'Registry.pol valido con 4 entradas debe parsearse sin errores'
Assert-Equal 4 $polParsed.entries.Count 'Registry.pol debe devolver exactamente 4 entradas'
Assert-Equal 1 $polParsed.entries[0].data 'RequireSecuritySignature REG_DWORD debe ser 1'
Assert-Equal 2 $polParsed.entries[1].data 'LDAPServerIntegrity REG_DWORD debe ser 2'
Assert-Equal 4 $polParsed.entries[2].data 'Spooler Start REG_DWORD debe ser 4'
Assert-Equal 'Solo autorizado' $polParsed.entries[3].data 'Entrada REG_SZ UTF-16LE debe decodificarse correctamente'

# Registry.pol vacio pero con cabecera valida
$emptyPol = Parse-RegistryPolBytes -Bytes ([byte[]]@(0x50, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00))
Assert-True $emptyPol.valid 'Registry.pol vacio con cabecera PReg v1 es valido'
Assert-Equal 0 $emptyPol.entries.Count 'Registry.pol vacio debe tener 0 entradas'

# Firma invalida
$badMagicPol = Parse-RegistryPolBytes -Bytes ([byte[]]@(0x58, 0x52, 0x65, 0x67, 0x01, 0x00, 0x00, 0x00))
Assert-True (-not $badMagicPol.valid) 'Cabecera distinta a PReg debe ser rechazada'

# Buffer truncado a mitad del segundo registro
$truncPolBytes = $polBytes[0..($polBytes.Length - 15)]
$truncPol = Parse-RegistryPolBytes -Bytes $truncPolBytes
Assert-True (-not $truncPol.valid) 'Registry.pol truncado debe marcar valid=false'
Assert-True $truncPol.truncated 'Registry.pol truncado debe marcar truncated=true'
Assert-True ($truncPol.entries.Count -ge 1) 'Registry.pol truncado debe conservar entradas previas validas sin lanzar excepcion'

# REG_DWORD con tamano corrupto (< 4 bytes)
$badDwordPol = New-MockRegistryPolBytes -Entries @(
    @{ Key = 'Software\Test'; Value = 'DwordShort'; Type = 4; DataBytes = [byte[]]@(0x01, 0x00) }
)
$parsedBadDword = Parse-RegistryPolBytes -Bytes $badDwordPol
Assert-True (-not $parsedBadDword.valid) 'REG_DWORD menor a 4 bytes debe ser rechazado'

# GptTmpl.inf
$gptSample = @"
[Unicode]
Unicode=yes
[System Access]
MinimumPasswordLength = 14
LockoutBadCount = 5
[Registry Values]
MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature=4,1
MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity=4,2
[Service General Setting]
"Spooler",4,""
"@
$infParsed = Parse-GptTmplInf -Content $gptSample
Assert-Equal $true $infParsed.require_security_signature 'GptTmpl.inf debe extraer RequireSecuritySignature=1'
Assert-Equal 2 $infParsed.ldap_server_integrity 'GptTmpl.inf debe extraer LDAPServerIntegrity=2'
Assert-Equal 'disabled' $infParsed.spooler_start_mode 'GptTmpl.inf debe detectar Spooler Start=4 como disabled'

Write-Host '=== [Test 3] Expansion recursiva de grupos con ciclos y helpers ADSI ==='
$mockDirectory = @{
    'CN=Domain Admins,CN=Users,DC=corp,DC=local' = @{
        is_group = $true
        sid      = 'S-1-5-21-100-200-300-512'
        members  = @('CN=Tier0Ops,OU=Groups,DC=corp,DC=local', 'CN=Alice,OU=Users,DC=corp,DC=local')
    }
    'CN=Tier0Ops,OU=Groups,DC=corp,DC=local' = @{
        is_group = $true
        sid      = 'S-1-5-21-100-200-300-1101'
        members  = @('CN=Domain Admins,CN=Users,DC=corp,DC=local', 'CN=Bob,OU=Users,DC=corp,DC=local')
    }
    'CN=Alice,OU=Users,DC=corp,DC=local' = @{
        is_group = $false
        sid      = 'S-1-5-21-100-200-300-1001'
        members  = @()
    }
    'CN=Bob,OU=Users,DC=corp,DC=local' = @{
        is_group = $false
        sid      = 'S-1-5-21-100-200-300-1002'
        members  = @()
    }
}
$cycleRes = Resolve-PrivilegedGroupMembersRecursive -RootGroupDn 'CN=Domain Admins,CN=Users,DC=corp,DC=local' -ResolveEntryByDn {
    param($dn)
    return $mockDirectory[$dn]
}
Assert-Equal 2 $cycleRes.direct_member_count 'Domain Admins debe reportar 2 miembros directos'
Assert-Equal 2 $cycleRes.recursive_member_sids.Count 'Expansion ciclica debe devolver 2 SIDs unicos sin bucle infinito'
Assert-Equal 2147483648 (Convert-ToUInt32Safe ([int32]-2147483648)) 'Bit 31 negativo en int32 debe convertirse a uint32 positivo'

Write-Host '=== [Test 4] Parser binario de DACL (RawSecurityDescriptor) ==='
$ownerSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-100-200-300-512')
$groupSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-100-200-300-513')
$dacl = New-Object System.Security.AccessControl.DiscretionaryAcl($false, $true, 2)
$userSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-21-100-200-300-2001')
$dcsyncGuid = [Guid]'1131F6AD-9C07-11D1-F79F-00C04FC2DCD2'
$dacl.AddAccess([System.Security.AccessControl.AccessControlType]::Allow, $userSid, 0x00000100, [System.Security.AccessControl.InheritanceFlags]::None, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent, $dcsyncGuid, [Guid]::Empty)
$everySid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
# GenericRead = 0x80000000 (signed int32 = -2147483648)
$dacl.AddAccess([System.Security.AccessControl.AccessControlType]::Allow, $everySid, [int32]-2147483648, [System.Security.AccessControl.InheritanceFlags]::None, [System.Security.AccessControl.PropagationFlags]::None)

$csd = New-Object System.Security.AccessControl.CommonSecurityDescriptor($false, $true, [System.Security.AccessControl.ControlFlags]::DiscretionaryAclPresent, $ownerSid, $groupSid, $null, $dacl)
$sdBytes = New-Object byte[] $csd.BinaryLength
$csd.GetBinaryForm($sdBytes, 0)

$parsedAcl = Parse-SecurityDescriptorDacl -SdBytes $sdBytes -TargetDn 'DC=corp,DC=local' -TargetName 'corp.local' -TargetSid 'S-1-5-21-100-200-300' -TargetCategory 'domain_root'
Assert-Equal 2 $parsedAcl.Count 'DACL construida debe emitir 2 entradas'
$dcsyncAce = $parsedAcl | Where-Object { $_.trustee_sid -eq 'S-1-5-21-100-200-300-2001' } | Select-Object -First 1
$everyAce = $parsedAcl | Where-Object { $_.trustee_sid -eq 'S-1-1-0' } | Select-Object -First 1
Assert-True ($null -ne $dcsyncAce) 'Debe encontrarse ACE de DCSync por trustee_sid'
Assert-True ($null -ne $everyAce) 'Debe encontrarse ACE de Everyone por trustee_sid'
Assert-Equal '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' $dcsyncAce.object_type_guid 'object_type_guid debe estar en minusculas'
Assert-True ($dcsyncAce.sddl_hash -match '^[0-9a-f]{64}$') 'sddl_hash debe ser SHA-256 hex en minusculas'
Assert-Equal 2147483648 $everyAce.rights_mask 'rights_mask de GenericRead debe ser >= 0 (2147483648)'
Assert-Equal 'well_known' $everyAce.trustee_type 'S-1-1-0 debe identificarse como well_known'

Write-Host '=== [Test 5] Serializacion PS 5.1 (0/1 elementos, UTF-8 sin BOM) y validacion JSON Schema ==='
$mockSnapshot = [ordered]@{
    schema_type    = 'snapshot'
    schema_version = '1.0.0'
    metadata       = [ordered]@{
        snapshot_id            = '11111111-2222-3333-4444-555555555555'
        collector_version      = '1.0.0'
        collected_at_utc       = '2026-12-15T12:00:00Z'
        collector_host         = 'ADMIN-WS01'
        collector_user_sid     = 'S-1-5-21-100-200-300-1001'
        collector_user_sam     = 'CORP\auditor'
        collector_is_elevated  = $false
        collection_duration_ms = 420
        warnings               = @()
        check_coverage         = [ordered]@{
            ldap_users            = 'complete'
            ldap_computers        = 'complete'
            ldap_groups           = 'complete'
            domain_policy         = 'complete'
            dc_smb_signing        = 'complete'
            dc_ldap_signing       = 'complete'
            dc_print_spooler      = 'complete'
            acls_critical_objects = 'complete'
            gpo_sysvol            = 'partial'
        }
    }
    domain         = [ordered]@{
        dns_root              = 'corp.local'
        netbios_name          = 'CORP'
        distinguished_name    = 'DC=corp,DC=local'
        domain_sid            = 'S-1-5-21-100-200-300'
        forest_dns_root       = 'corp.local'
        functional_level      = 7
        functional_level_name = 'Windows Server 2016'
        pdc_emulator          = 'dc01.corp.local'
        machine_account_quota = 10
        password_policy       = [ordered]@{
            min_pwd_length                  = 12
            pwd_history_length              = 24
            max_pwd_age_days                = 60
            min_pwd_age_days                = 1
            pwd_properties                  = 1
            lockout_threshold               = 5
            lockout_duration_mins           = 30
            lockout_observation_window_mins = 30
            fine_grained_policies           = @(
                [ordered]@{
                    name               = 'FGPP-Admins'
                    distinguished_name = 'CN=FGPP-Admins,CN=Password Settings Container,CN=System,DC=corp,DC=local'
                    precedence         = 10
                    min_pwd_length     = 16
                    lockout_threshold  = 3
                    max_pwd_age_days   = 45
                    applies_to_dns     = @('CN=Domain Admins,CN=Users,DC=corp,DC=local')
                }
            )
        }
    }
    domain_controllers = @(
        [ordered]@{
            hostname           = 'dc01.corp.local'
            sam_account_name   = 'DC01$'
            distinguished_name = 'CN=DC01,OU=Domain Controllers,DC=corp,DC=local'
            object_sid         = 'S-1-5-21-100-200-300-1000'
            operating_system   = 'Windows Server 2022 Standard'
            is_rodc            = $false
            is_pdc_emulator    = $true
            ipv4_address       = '10.10.10.10'
            smb_signing        = [ordered]@{ status = 'required'; probe_method = 'smb2_negotiate'; gpo_require_security_signature = $true; error = $null }
            ldap_signing       = [ordered]@{ status = 'required'; probe_method = 'ldap_unsigned_bind'; channel_binding = 'always'; gpo_ldap_server_integrity = 2; error = $null }
            print_spooler      = [ordered]@{ status = 'disabled'; start_mode = 'disabled'; detection_method = 'combined'; has_shared_printers = $false; error = $null }
        }
    )
    users              = @(
        [ordered]@{
            sam_account_name           = 'svc_sql'
            distinguished_name         = 'CN=svc_sql,OU=ServiceAccounts,DC=corp,DC=local'
            object_sid                 = 'S-1-5-21-100-200-300-1500'
            user_principal_name        = 'svc_sql@corp.local'
            display_name               = 'SQL Service'
            enabled                    = $true
            user_account_control       = 66048
            account_type               = 'user'
            admin_count                = 0
            is_privileged              = $false
            privileged_groups          = @()
            service_principal_names    = @('MSSQLSvc/sql01.corp.local:1433')
            supported_encryption_types = 24
            pwd_last_set_utc           = '2026-01-10T08:00:00Z'
            last_logon_utc             = '2026-12-01T10:00:00Z'
            last_logon_source          = 'lastLogonTimestamp'
            when_created_utc           = '2024-05-01T00:00:00Z'
            password_never_expires     = $true
            dont_req_preauth           = $false
            trusted_for_delegation     = $false
        }
    )
    computers          = @()
    privileged_groups  = @(
        [ordered]@{
            name                  = 'Domain Admins'
            sid                   = 'S-1-5-21-100-200-300-512'
            distinguished_name    = 'CN=Domain Admins,CN=Users,DC=corp,DC=local'
            direct_member_count   = 1
            recursive_member_sids = @('S-1-5-21-100-200-300-500')
        }
    )
    acl_entries        = @($parsedAcl)
}

$tmpSnapshot = Join-Path ([System.IO.Path]::GetTempPath()) ("adguardian_test_snapshot_{0}.json" -f [Guid]::NewGuid().ToString('N'))
try {
    $null = Write-SnapshotJsonFile -Snapshot $mockSnapshot -OutputPath $tmpSnapshot -Depth 10
    $rawBytes = [System.IO.File]::ReadAllBytes($tmpSnapshot)
    $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)
    Assert-True (-not $hasBom) 'Archivo JSON emitido debe ser UTF-8 SIN BOM'

    $schemaPath = Join-Path $repoRoot 'contracts\schema.json'
    $pyCode = @"
import json, sys
import jsonschema
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    schema = json.load(f)
with open(sys.argv[2], 'r', encoding='utf-8') as f:
    data = json.load(f)
assert isinstance(data['metadata']['warnings'], list)
assert isinstance(data['computers'], list)
assert isinstance(data['users'][0]['service_principal_names'], list)
assert isinstance(data['users'][0]['privileged_groups'], list)
assert isinstance(data['domain']['password_policy']['fine_grained_policies'][0]['applies_to_dns'], list)
assert isinstance(data['privileged_groups'][0]['recursive_member_sids'], list)
jsonschema.validate(instance=data, schema=schema)
print('SCHEMA_VALID_OK')
"@
    $pyOut = & python -c $pyCode $schemaPath $tmpSnapshot 2>&1
    Assert-Equal 0 $LASTEXITCODE "Validacion Python jsonschema contra contracts/schema.json: $pyOut"
    Assert-True (($pyOut -join "`n") -match 'SCHEMA_VALID_OK') 'jsonschema debe confirmar SCHEMA_VALID_OK'
}
finally {
    if (Test-Path -LiteralPath $tmpSnapshot) {
        Remove-Item -LiteralPath $tmpSnapshot -Force
    }
}

Write-Host '=== [Test 6] Degradacion controlada a unknown ante fallos/timeouts de red ==='
$smbDown = Test-DcSmbSigning -TargetHost 'nonexistent-dc.invalid' -TimeoutMs 500
Assert-Equal 'unknown' $smbDown.status 'Test-DcSmbSigning ante host inalcanzable debe degradar a unknown'
Assert-Equal 'none' $smbDown.probe_method 'Test-DcSmbSigning ante fallo debe reportar probe_method=none'
Assert-True (-not [string]::IsNullOrWhiteSpace($smbDown.error)) 'Test-DcSmbSigning ante fallo debe poblar error'

$ldapDown = Test-DcLdapSigning -TargetHost 'nonexistent-dc.invalid' -TimeoutMs 500
Assert-Equal 'unknown' $ldapDown.status 'Test-DcLdapSigning ante host inalcanzable debe degradar a unknown'
Assert-Equal 'none' $ldapDown.probe_method 'Test-DcLdapSigning ante fallo debe reportar probe_method=none'
Assert-True (-not [string]::IsNullOrWhiteSpace($ldapDown.error)) 'Test-DcLdapSigning ante fallo debe poblar error'

$spoolDown = Test-DcPrintSpooler -TargetHost 'nonexistent-dc.invalid' -TimeoutMs 500
Assert-Equal 'unknown' $spoolDown.status 'Test-DcPrintSpooler ante host inalcanzable debe degradar a unknown'
Assert-True (-not [string]::IsNullOrWhiteSpace($spoolDown.error)) 'Test-DcPrintSpooler ante fallo debe poblar error'

Write-Host ''
Write-Host ("Resumen de pruebas unitarias: {0} aprobadas, {1} fallidas." -f $script:Passed, $script:Failed) -ForegroundColor Cyan
if ($script:Failed -gt 0) {
    exit 1
}
exit 0
