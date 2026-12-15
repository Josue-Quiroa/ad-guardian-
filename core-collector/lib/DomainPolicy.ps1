#Requires -Version 5.1
<#
.SYNOPSIS
    Recolector de politica de dominio, MAQ, FGPPs y GPOs en SYSVOL (GptTmpl.inf y Registry.pol).
.DESCRIPTION
    Obtiene configuracion de contrasenas y bloqueo del dominio, ms-DS-MachineAccountQuota,
    Fine-Grained Password Policies (con degradacion controlada sin privilegios) y parseo binario
    UTF-16LE de Registry.pol / GptTmpl.inf desde SYSVOL en modo 100% solo lectura.
#>

Set-StrictMode -Version Latest

function Convert-AdsiLargeInt64 {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value
    )

    if ($null -eq $Value) { return $null }
    try {
        if ($Value -is [int64] -or $Value -is [int32]) {
            return [int64]$Value
        }
        $t = $Value.GetType()
        if ($t.Name -eq '__ComObject') {
            $hi = $t.InvokeMember('HighPart', [System.Reflection.BindingFlags]::GetProperty, $null, $Value, $null)
            $lo = $t.InvokeMember('LowPart', [System.Reflection.BindingFlags]::GetProperty, $null, $Value, $null)
            return ([int64]$hi -shl 32) -bor ([uint32]$lo)
        }
        return [int64]$Value
    }
    catch {
        return $null
    }
}

function Convert-IntervalToDays {
    [CmdletBinding()]
    param(
        [AllowNull()][System.Nullable[int64]]$Interval100Ns
    )

    if ($null -eq $Interval100Ns) { return $null }
    $val = $Interval100Ns.Value
    # Int64.MinValue (-9223372036854775808) indica "nunca expira" en AD
    if ($val -eq [int64]::MinValue -or $val -eq [int64]::MaxValue) {
        return $null
    }
    if ($val -eq 0) { return 0 }
    $absVal = [Math]::Abs([decimal]$val)
    return [int][Math]::Floor($absVal / 864000000000)
}

function Convert-IntervalToMinutes {
    [CmdletBinding()]
    param(
        [AllowNull()][System.Nullable[int64]]$Interval100Ns
    )

    if ($null -eq $Interval100Ns) { return $null }
    $val = $Interval100Ns.Value
    if ($val -eq [int64]::MinValue -or $val -eq [int64]::MaxValue) {
        return $null
    }
    if ($val -eq 0) { return 0 }
    $absVal = [Math]::Abs([decimal]$val)
    return [int][Math]::Floor($absVal / 600000000)
}

function Parse-GptTmplInf {
    [CmdletBinding()]
    param(
        [AllowNull()][string]$Content
    )

    $result = [ordered]@{
        require_security_signature = $null
        ldap_server_integrity      = $null
        ldap_channel_binding       = $null
        spooler_start_mode         = $null
        registry_values            = @{}
        service_settings           = @{}
        system_access              = @{}
    }

    if ([string]::IsNullOrWhiteSpace($Content)) {
        return $result
    }

    $section = ''
    foreach ($rawLine in ($Content -split "\r?\n")) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrEmpty($line) -or $line.StartsWith(';') -or $line.StartsWith('#')) {
            continue
        }
        if ($line -match '^\[(.+)\]$') {
            $section = $Matches[1].Trim()
            continue
        }

        if ($section -ieq 'System Access' -and $line -match '^([^=]+)=(.+)$') {
            $k = $Matches[1].Trim()
            $v = $Matches[2].Trim()
            $result.system_access[$k] = $v
        }
        elseif ($section -ieq 'Registry Values' -and $line -match '^([^=]+)=(.+)$') {
            $regPath = $Matches[1].Trim()
            $regValSpec = $Matches[2].Trim()
            $result.registry_values[$regPath] = $regValSpec

            if ($regValSpec -match '^4,(\d+)$') {
                $dwordVal = [int]$Matches[1]
                if ($regPath -ieq 'MACHINE\System\CurrentControlSet\Services\LanManServer\Parameters\RequireSecuritySignature') {
                    $result.require_security_signature = ($dwordVal -ne 0)
                }
                elseif ($regPath -ieq 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LDAPServerIntegrity') {
                    $result.ldap_server_integrity = $dwordVal
                }
                elseif ($regPath -ieq 'MACHINE\System\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding') {
                    $result.ldap_channel_binding = $dwordVal
                }
                elseif ($regPath -ieq 'MACHINE\System\CurrentControlSet\Services\Spooler\Start') {
                    $result.spooler_start_mode = switch ($dwordVal) {
                        2 { 'auto' }
                        3 { 'manual' }
                        4 { 'disabled' }
                        default { 'unknown' }
                    }
                }
            }
        }
        elseif ($section -ieq 'Service General Setting' -and $line -match '^"([^"]+)",(\d+),') {
            $svcName = $Matches[1].Trim()
            $startup = [int]$Matches[2]
            $result.service_settings[$svcName] = $startup
            if ($svcName -ieq 'Spooler') {
                $result.spooler_start_mode = switch ($startup) {
                    2 { 'auto' }
                    3 { 'manual' }
                    4 { 'disabled' }
                    default { 'unknown' }
                }
            }
        }
    }

    return $result
}

function Parse-RegistryPolBytes {
    [CmdletBinding()]
    param(
        [AllowNull()][byte[]]$Bytes
    )

    $entries = New-Object 'System.Collections.Generic.List[hashtable]'

    if ($null -eq $Bytes -or $Bytes.Length -lt 8) {
        return [ordered]@{
            valid     = $false
            version   = $null
            truncated = $true
            error     = 'Buffer demasiado corto para cabecera PReg de Registry.pol (minimo 8 bytes).'
            entries   = [object[]]@()
        }
    }

    # Verificar firma magica PReg (0x50 0x52 0x65 0x67) y version LE 1 (0x01 0x00 0x00 0x00)
    if ($Bytes[0] -ne 0x50 -or $Bytes[1] -ne 0x52 -or $Bytes[2] -ne 0x65 -or $Bytes[3] -ne 0x67) {
        return [ordered]@{
            valid     = $false
            version   = $null
            truncated = $false
            error     = 'Firma invalida en Registry.pol: se esperaba cabecera PReg.'
            entries   = [object[]]@()
        }
    }

    $version = [System.BitConverter]::ToUInt32($Bytes, 4)
    if ($version -ne 1) {
        return [ordered]@{
            valid     = $false
            version   = [int64]$version
            truncated = $false
            error     = "Version no soportada de Registry.pol: $version (se esperaba 1)."
            entries   = [object[]]@()
        }
    }

    $offset = 8
    $len = $Bytes.Length
    $utf16 = [System.Text.Encoding]::Unicode

    $readUtf16Z = {
        param([int]$StartOffset)
        $pos = $StartOffset
        while (($pos + 1) -lt $len) {
            if ($Bytes[$pos] -eq 0x00 -and $Bytes[$pos + 1] -eq 0x00) {
                $strLen = $pos - $StartOffset
                $strVal = if ($strLen -gt 0) { $utf16.GetString($Bytes, $StartOffset, $strLen) } else { '' }
                return @{ ok = $true; text = $strVal; next = ($pos + 2) }
            }
            $pos += 2
        }
        return @{ ok = $false; text = $null; next = $pos }
    }

    $hasError = $false
    $isTruncated = $false
    $errorMsg = $null

    while ($offset -lt $len) {
        # Cada registro inicia con '[' UTF-16LE (0x5B 0x00)
        if (($offset + 2) -gt $len) {
            $hasError = $true; $isTruncated = $true
            $errorMsg = "Registro truncado en offset $offset al leer delimitador inicial '['."
            break
        }
        if ($Bytes[$offset] -ne 0x5B -or $Bytes[$offset + 1] -ne 0x00) {
            $hasError = $true
            $errorMsg = "Delimitador inicial '[' esperado en offset $offset."
            break
        }
        $offset += 2

        # 1) Key (UTF-16LE terminada en null)
        $keyRead = & $readUtf16Z $offset
        if (-not $keyRead.ok) {
            $hasError = $true; $isTruncated = $true
            $errorMsg = "Cadena 'key' truncada en offset $offset."
            break
        }
        $keyStr = $keyRead.text
        $offset = $keyRead.next

        # Delimitador ';' (0x3B 0x00)
        if (($offset + 2) -gt $len -or $Bytes[$offset] -ne 0x3B -or $Bytes[$offset + 1] -ne 0x00) {
            $hasError = $true; $isTruncated = (($offset + 2) -gt $len)
            $errorMsg = "Delimitador ';' esperado tras key en offset $offset."
            break
        }
        $offset += 2

        # 2) Value name (UTF-16LE terminada en null)
        $valRead = & $readUtf16Z $offset
        if (-not $valRead.ok) {
            $hasError = $true; $isTruncated = $true
            $errorMsg = "Cadena 'value' truncada en offset $offset."
            break
        }
        $valName = $valRead.text
        $offset = $valRead.next

        # Delimitador ';'
        if (($offset + 2) -gt $len -or $Bytes[$offset] -ne 0x3B -or $Bytes[$offset + 1] -ne 0x00) {
            $hasError = $true; $isTruncated = (($offset + 2) -gt $len)
            $errorMsg = "Delimitador ';' esperado tras value en offset $offset."
            break
        }
        $offset += 2

        # 3) Type (4 bytes uint32 LE)
        if (($offset + 4) -gt $len) {
            $hasError = $true; $isTruncated = $true
            $errorMsg = "Campo 'type' truncado en offset $offset."
            break
        }
        $regType = [System.BitConverter]::ToUInt32($Bytes, $offset)
        $offset += 4

        # Delimitador ';'
        if (($offset + 2) -gt $len -or $Bytes[$offset] -ne 0x3B -or $Bytes[$offset + 1] -ne 0x00) {
            $hasError = $true; $isTruncated = (($offset + 2) -gt $len)
            $errorMsg = "Delimitador ';' esperado tras type en offset $offset."
            break
        }
        $offset += 2

        # 4) Size (4 bytes uint32 LE)
        if (($offset + 4) -gt $len) {
            $hasError = $true; $isTruncated = $true
            $errorMsg = "Campo 'size' truncado en offset $offset."
            break
        }
        $dataSize = [System.BitConverter]::ToUInt32($Bytes, $offset)
        $offset += 4

        # Delimitador ';'
        if (($offset + 2) -gt $len -or $Bytes[$offset] -ne 0x3B -or $Bytes[$offset + 1] -ne 0x00) {
            $hasError = $true; $isTruncated = (($offset + 2) -gt $len)
            $errorMsg = "Delimitador ';' esperado tras size en offset $offset."
            break
        }
        $offset += 2

        # Validar tamano contra bytes restantes sin desbordamiento
        if ($dataSize -gt [uint32]($len - $offset)) {
            $hasError = $true; $isTruncated = $true
            $errorMsg = "Datos de registro truncados en offset $offset (requeridos $dataSize bytes, disponibles $($len - $offset))."
            break
        }

        $dataBytes = New-Object byte[] $dataSize
        if ($dataSize -gt 0) {
            [System.Buffer]::BlockCopy($Bytes, $offset, $dataBytes, 0, [int]$dataSize)
        }
        $offset += [int]$dataSize

        # Delimitador final ']' (0x5D 0x00)
        if (($offset + 2) -gt $len -or $Bytes[$offset] -ne 0x5D -or $Bytes[$offset + 1] -ne 0x00) {
            $hasError = $true; $isTruncated = (($offset + 2) -gt $len)
            $errorMsg = "Delimitador final ']' esperado en offset $offset."
            break
        }
        $offset += 2

        $decodedData = $null
        switch ($regType) {
            1 {
                # REG_SZ
                $decodedData = $utf16.GetString($dataBytes).TrimEnd([char]0)
            }
            2 {
                # REG_EXPAND_SZ
                $decodedData = $utf16.GetString($dataBytes).TrimEnd([char]0)
            }
            4 {
                # REG_DWORD (4 bytes LE)
                if ($dataBytes.Length -lt 4) {
                    $hasError = $true
                    $errorMsg = "Entrada REG_DWORD '$keyStr\$valName' con tamano invalido ($($dataBytes.Length) bytes)."
                    break
                }
                $decodedData = [int64][System.BitConverter]::ToUInt32($dataBytes, 0)
            }
            11 {
                # REG_QWORD (8 bytes LE)
                if ($dataBytes.Length -lt 8) {
                    $hasError = $true
                    $errorMsg = "Entrada REG_QWORD '$keyStr\$valName' con tamano invalido ($($dataBytes.Length) bytes)."
                    break
                }
                $decodedData = [System.BitConverter]::ToUInt64($dataBytes, 0)
            }
            default {
                $decodedData = $dataBytes
            }
        }
        if ($hasError) { break }

        $null = $entries.Add([ordered]@{
            key       = $keyStr
            value     = $valName
            type      = [int64]$regType
            size      = [int64]$dataSize
            data      = $decodedData
            raw_bytes = $dataBytes
        })
    }

    return [ordered]@{
        valid     = (-not $hasError)
        version   = [int64]$version
        truncated = $isTruncated
        error     = $errorMsg
        entries   = [object[]]$entries.ToArray()
    }
}

function Get-DomainPasswordPolicyAndMaq {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $domainEntry = $null
    $pscEntry = $null
    $coverage = 'complete'

    $maq = $null
    $minLen = $null
    $pwdHist = $null
    $maxAgeDays = $null
    $minAgeDays = $null
    $pwdProps = $null
    $lockThresh = $null
    $lockDurMins = $null
    $lockObsMins = $null
    $fgpps = New-Object 'System.Collections.Generic.List[hashtable]'

    try {
        $domainEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $DomainContext.server
        $res = Invoke-LdapPagedSearch -SearchRoot $domainEntry -Filter '(objectClass=*)' `
            -PropertiesToLoad @(
                'ms-DS-MachineAccountQuota', 'minPwdLength', 'pwdHistoryLength',
                'maxPwdAge', 'minPwdAge', 'pwdProperties', 'lockoutThreshold',
                'lockoutDuration', 'lockOutObservationWindow'
            ) `
            -SearchScope ([System.DirectoryServices.SearchScope]::Base) -TimeoutSeconds $TimeoutSeconds

        if ($res.Count -gt 0) {
            $p = $res[0].Properties
            $maqRaw = Get-FirstPropValue -Properties $p -Name 'ms-DS-MachineAccountQuota'
            if ($null -ne $maqRaw) { $maq = [int]$maqRaw }

            $minLenRaw = Get-FirstPropValue -Properties $p -Name 'minPwdLength'
            if ($null -ne $minLenRaw) { $minLen = [int]$minLenRaw }

            $pwdHistRaw = Get-FirstPropValue -Properties $p -Name 'pwdHistoryLength'
            if ($null -ne $pwdHistRaw) { $pwdHist = [int]$pwdHistRaw }

            $pwdPropsRaw = Get-FirstPropValue -Properties $p -Name 'pwdProperties'
            if ($null -ne $pwdPropsRaw) { $pwdProps = [int]$pwdPropsRaw }

            $lockThreshRaw = Get-FirstPropValue -Properties $p -Name 'lockoutThreshold'
            if ($null -ne $lockThreshRaw) { $lockThresh = [int]$lockThreshRaw }

            $maxAgeDays = Convert-IntervalToDays (Convert-AdsiLargeInt64 (Get-FirstPropValue -Properties $p -Name 'maxPwdAge'))
            $minAgeDays = Convert-IntervalToDays (Convert-AdsiLargeInt64 (Get-FirstPropValue -Properties $p -Name 'minPwdAge'))
            $lockDurMins = Convert-IntervalToMinutes (Convert-AdsiLargeInt64 (Get-FirstPropValue -Properties $p -Name 'lockoutDuration'))
            $lockObsMins = Convert-IntervalToMinutes (Convert-AdsiLargeInt64 (Get-FirstPropValue -Properties $p -Name 'lockOutObservationWindow'))
        }
        else {
            $coverage = 'failed'
        }
    }
    catch {
        $coverage = 'failed'
        if ($null -ne $Warnings) {
            $null = $Warnings.Add((New-CollectorWarning -Code 'DOMAIN_POLICY_FAILED' -Scope 'domain_policy' -Target $DomainContext.default_nc -Message "Error leyendo politica de dominio: $($_.Exception.Message)"))
        }
    }
    finally {
        if ($null -ne $domainEntry) { $domainEntry.Dispose() }
    }

    # Lectura de FGPPs (degradacion controlada si el usuario no tiene permisos)
    try {
        $pscDn = "CN=Password Settings Container,CN=System,$($DomainContext.default_nc)"
        $pscEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $pscDn -Server $DomainContext.server
        $psoRows = Invoke-LdapPagedSearch -SearchRoot $pscEntry -Filter '(objectClass=msDS-PasswordSettings)' `
            -PropertiesToLoad @(
                'name', 'distinguishedName', 'msDS-PasswordSettingsPrecedence',
                'msDS-MinimumPasswordLength', 'msDS-LockoutThreshold',
                'msDS-MaximumPasswordAge', 'msDS-PSOAppliesTo'
            ) `
            -SearchScope ([System.DirectoryServices.SearchScope]::OneLevel) -TimeoutSeconds $TimeoutSeconds

        foreach ($row in $psoRows) {
            $pp = $row.Properties
            $fgName = [string](Get-FirstPropValue -Properties $pp -Name 'name')
            $fgDn = [string](Get-FirstPropValue -Properties $pp -Name 'distinguishedName')
            if ([string]::IsNullOrWhiteSpace($fgName) -or [string]::IsNullOrWhiteSpace($fgDn)) { continue }

            $prec = Get-FirstPropValue -Properties $pp -Name 'msDS-PasswordSettingsPrecedence'
            $fgMin = Get-FirstPropValue -Properties $pp -Name 'msDS-MinimumPasswordLength'
            $fgLock = Get-FirstPropValue -Properties $pp -Name 'msDS-LockoutThreshold'
            $fgMaxDays = Convert-IntervalToDays (Convert-AdsiLargeInt64 (Get-FirstPropValue -Properties $pp -Name 'msDS-MaximumPasswordAge'))
            $applies = @((Get-AllPropValues -Properties $pp -Name 'msDS-PSOAppliesTo') | ForEach-Object { [string]$_ })

            $null = $fgpps.Add([ordered]@{
                name               = $fgName
                distinguished_name = $fgDn
                precedence         = if ($null -eq $prec) { 0 } else { [int]$prec }
                min_pwd_length     = if ($null -eq $fgMin) { 0 } else { [int]$fgMin }
                lockout_threshold  = if ($null -eq $fgLock) { 0 } else { [int]$fgLock }
                max_pwd_age_days   = $fgMaxDays
                applies_to_dns     = [object[]]$applies
            })
        }
    }
    catch {
        if ($coverage -eq 'complete') { $coverage = 'partial' }
        if ($null -ne $Warnings) {
            $null = $Warnings.Add((New-CollectorWarning -Code 'FGPP_READ_DEGRADED' -Scope 'domain_policy' -Target "CN=Password Settings Container,CN=System,$($DomainContext.default_nc)" -Message "No se pudieron leer FGPPs (requiere permisos delegados o admin): $($_.Exception.Message)"))
        }
    }
    finally {
        if ($null -ne $pscEntry) { $pscEntry.Dispose() }
    }

    return [ordered]@{
        machine_account_quota = $maq
        password_policy       = [ordered]@{
            min_pwd_length                  = $minLen
            pwd_history_length              = $pwdHist
            max_pwd_age_days                = $maxAgeDays
            min_pwd_age_days                = $minAgeDays
            pwd_properties                  = $pwdProps
            lockout_threshold               = $lockThresh
            lockout_duration_mins           = $lockDurMins
            lockout_observation_window_mins = $lockObsMins
            fine_grained_policies           = [object[]]$fgpps.ToArray()
        }
        coverage              = $coverage
    }
}

function Get-SysvolDcGpoSettings {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $out = [ordered]@{
        gpo_require_security_signature = $null
        gpo_ldap_server_integrity      = $null
        gpo_channel_binding            = 'unknown'
        gpo_spooler_start_mode         = 'unknown'
        coverage                       = 'complete'
    }

    $linkedGpoGuids = New-Object 'System.Collections.Generic.List[string]'
    $ouEntry = $null
    $domEntry = $null

    foreach ($dnToInspect in @("OU=Domain Controllers,$($DomainContext.default_nc)", $DomainContext.default_nc)) {
        $entry = $null
        try {
            $entry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $dnToInspect -Server $DomainContext.server
            $res = Invoke-LdapPagedSearch -SearchRoot $entry -Filter '(objectClass=*)' `
                -PropertiesToLoad @('gPLink') `
                -SearchScope ([System.DirectoryServices.SearchScope]::Base) -TimeoutSeconds $TimeoutSeconds
            if ($res.Count -gt 0) {
                $gpLink = [string](Get-FirstPropValue -Properties $res[0].Properties -Name 'gPLink')
                if (-not [string]::IsNullOrWhiteSpace($gpLink)) {
                    $matches = [regex]::Matches($gpLink, '\[LDAP://[Cc][Nn]=(\{[0-9a-fA-F-]+\}),[^;]+;(\d+)\]')
                    foreach ($m in $matches) {
                        $guid = $m.Groups[1].Value
                        $options = [int]$m.Groups[2].Value
                        # Bit 0 (1) = link deshabilitado
                        if (($options -band 1) -eq 0 -and -not $linkedGpoGuids.Contains($guid)) {
                            $null = $linkedGpoGuids.Add($guid)
                        }
                    }
                }
            }
        }
        catch {
            if ($null -ne $Warnings) {
                $null = $Warnings.Add((New-CollectorWarning -Code 'GPLINK_READ_FAILED' -Scope 'gpo_sysvol' -Target $dnToInspect -Message "No se pudo leer gPLink en '$dnToInspect': $($_.Exception.Message)"))
            }
        }
        finally {
            if ($null -ne $entry) { $entry.Dispose() }
        }
    }

    if ($linkedGpoGuids.Count -eq 0) {
        $out.coverage = 'partial'
        return $out
    }

    $sysvolHost = if (-not [string]::IsNullOrWhiteSpace($DomainContext.pdc_emulator)) { $DomainContext.pdc_emulator } else { $DomainContext.dns_root }
    $sysvolRoot = "\\$sysvolHost\SYSVOL\$($DomainContext.dns_root)\Policies"

    if (-not (Test-Path -LiteralPath $sysvolRoot)) {
        $out.coverage = 'failed'
        if ($null -ne $Warnings) {
            $null = $Warnings.Add((New-CollectorWarning -Code 'SYSVOL_UNREACHABLE' -Scope 'gpo_sysvol' -Target $sysvolRoot -Message "No se pudo acceder a SYSVOL en '$sysvolRoot'."))
        }
        return $out
    }

    $readErrors = 0
    foreach ($guid in $linkedGpoGuids) {
        $gpoBase = Join-Path $sysvolRoot $guid
        $gptInfPath = Join-Path $gpoBase 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
        $regPolPath = Join-Path $gpoBase 'Machine\Registry.pol'

        if (Test-Path -LiteralPath $gptInfPath) {
            try {
                $infContent = [System.IO.File]::ReadAllText($gptInfPath)
                $parsedInf = Parse-GptTmplInf -Content $infContent
                if ($null -ne $parsedInf.require_security_signature -and $null -eq $out.gpo_require_security_signature) {
                    $out.gpo_require_security_signature = $parsedInf.require_security_signature
                }
                if ($null -ne $parsedInf.ldap_server_integrity -and $null -eq $out.gpo_ldap_server_integrity) {
                    $out.gpo_ldap_server_integrity = $parsedInf.ldap_server_integrity
                }
                if ($null -ne $parsedInf.ldap_channel_binding -and $out.gpo_channel_binding -eq 'unknown') {
                    $out.gpo_channel_binding = switch ([int]$parsedInf.ldap_channel_binding) {
                        0 { 'never' }
                        1 { 'when_supported' }
                        2 { 'always' }
                        default { 'unknown' }
                    }
                }
                if ($null -ne $parsedInf.spooler_start_mode -and $out.gpo_spooler_start_mode -eq 'unknown') {
                    $out.gpo_spooler_start_mode = $parsedInf.spooler_start_mode
                }
            }
            catch {
                $readErrors++
                if ($null -ne $Warnings) {
                    $null = $Warnings.Add((New-CollectorWarning -Code 'GPTTMPL_PARSE_FAILED' -Scope 'gpo_sysvol' -Target $gptInfPath -Message "Error leyendo '$gptInfPath': $($_.Exception.Message)"))
                }
            }
        }

        if (Test-Path -LiteralPath $regPolPath) {
            try {
                $polBytes = [System.IO.File]::ReadAllBytes($regPolPath)
                $parsedPol = Parse-RegistryPolBytes -Bytes $polBytes
                if (-not $parsedPol.valid -and $null -ne $Warnings) {
                    $null = $Warnings.Add((New-CollectorWarning -Code 'REGISTRY_POL_MALFORMED' -Scope 'gpo_sysvol' -Target $regPolPath -Message "Registry.pol con errores en '$regPolPath': $($parsedPol.error)"))
                }
                foreach ($entry in $parsedPol.entries) {
                    if ($entry.type -ne 4) { continue }
                    $k = $entry.key
                    $v = $entry.value
                    $d = [int]$entry.data

                    if ($k -ieq 'System\CurrentControlSet\Services\LanManServer\Parameters' -and $v -ieq 'RequireSecuritySignature') {
                        if ($null -eq $out.gpo_require_security_signature) {
                            $out.gpo_require_security_signature = ($d -ne 0)
                        }
                    }
                    elseif ($k -ieq 'System\CurrentControlSet\Services\NTDS\Parameters' -and $v -ieq 'LDAPServerIntegrity') {
                        if ($null -eq $out.gpo_ldap_server_integrity) {
                            $out.gpo_ldap_server_integrity = $d
                        }
                    }
                    elseif ($k -ieq 'System\CurrentControlSet\Services\NTDS\Parameters' -and $v -ieq 'LdapEnforceChannelBinding') {
                        if ($out.gpo_channel_binding -eq 'unknown') {
                            $out.gpo_channel_binding = switch ($d) {
                                0 { 'never' }
                                1 { 'when_supported' }
                                2 { 'always' }
                                default { 'unknown' }
                            }
                        }
                    }
                    elseif ($k -ieq 'System\CurrentControlSet\Services\Spooler' -and $v -ieq 'Start') {
                        if ($out.gpo_spooler_start_mode -eq 'unknown') {
                            $out.gpo_spooler_start_mode = switch ($d) {
                                2 { 'auto' }
                                3 { 'manual' }
                                4 { 'disabled' }
                                default { 'unknown' }
                            }
                        }
                    }
                }
            }
            catch {
                $readErrors++
                if ($null -ne $Warnings) {
                    $null = $Warnings.Add((New-CollectorWarning -Code 'REGISTRY_POL_READ_FAILED' -Scope 'gpo_sysvol' -Target $regPolPath -Message "Error leyendo '$regPolPath': $($_.Exception.Message)"))
                }
            }
        }
    }

    if ($readErrors -gt 0) {
        $out.coverage = 'partial'
    }

    return $out
}
