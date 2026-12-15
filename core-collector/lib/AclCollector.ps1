#Requires -Version 5.1
<#
.SYNOPSIS
    Recolector de DACLs (nTSecurityDescriptor) sobre objetos criticos de Active Directory en modo solo lectura.
.DESCRIPTION
    Parsea descriptores de seguridad binarios mediante RawSecurityDescriptor (.NET), extrae permisos
    Allow/Deny con object_type_guid en minusculas y calcula sddl_hash SHA-256 sin RSAT.
#>

Set-StrictMode -Version Latest

function Get-Sha256HexLower {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Text
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $hash = $sha.ComputeHash($bytes)
        $sb = New-Object System.Text.StringBuilder(64)
        foreach ($b in $hash) {
            $null = $sb.Append($b.ToString('x2'))
        }
        return $sb.ToString()
    }
    finally {
        $sha.Dispose()
    }
}

function Convert-AccessMaskToRightsArray {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int64]$Mask
    )

    $rights = New-Object 'System.Collections.Generic.List[string]'
    $map = @(
        @{ Bit = [int64]0x10000000; Name = 'GenericAll' },
        @{ Bit = [int64]0x40000000; Name = 'GenericWrite' },
        @{ Bit = [int64]0x20000000; Name = 'GenericExecute' },
        @{ Bit = [int64]2147483648; Name = 'GenericRead' },
        @{ Bit = [int64]0x00040000; Name = 'WriteDacl' },
        @{ Bit = [int64]0x00080000; Name = 'WriteOwner' },
        @{ Bit = [int64]0x00010000; Name = 'Delete' },
        @{ Bit = [int64]0x00020000; Name = 'ReadControl' },
        @{ Bit = [int64]0x00000001; Name = 'CreateChild' },
        @{ Bit = [int64]0x00000002; Name = 'DeleteChild' },
        @{ Bit = [int64]0x00000004; Name = 'ListChildren' },
        @{ Bit = [int64]0x00000008; Name = 'Self' },
        @{ Bit = [int64]0x00000010; Name = 'ReadProperty' },
        @{ Bit = [int64]0x00000020; Name = 'WriteProperty' },
        @{ Bit = [int64]0x00000040; Name = 'DeleteTree' },
        @{ Bit = [int64]0x00000080; Name = 'ListObject' },
        @{ Bit = [int64]0x00000100; Name = 'ExtendedRight' }
    )

    foreach ($entry in $map) {
        if (($Mask -band $entry.Bit) -eq $entry.Bit) {
            $null = $rights.Add($entry.Name)
        }
    }

    if ($rights.Count -eq 0 -and $Mask -ne 0) {
        $null = $rights.Add(("0x{0:x8}" -f $Mask))
    }

    return , ([object[]]$rights.ToArray())
}

function Convert-AceFlagsToInheritanceType {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.Security.AccessControl.AceFlags]$AceFlags
    )

    $flagsInt = [int]$AceFlags
    $ci = ($flagsInt -band [int][System.Security.AccessControl.AceFlags]::ContainerInherit) -ne 0
    $io = ($flagsInt -band [int][System.Security.AccessControl.AceFlags]::InheritOnly) -ne 0
    $np = ($flagsInt -band [int][System.Security.AccessControl.AceFlags]::NoPropagateInherit) -ne 0

    if (-not $ci) { return 'None' }
    if ($io -and $np) { return 'Children' }
    if ($io) { return 'Descendents' }
    if ($np) { return 'SelfAndChildren' }
    return 'All'
}

function Get-WellKnownTrusteeInfo {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Sid
    )

    $known = @{
        'S-1-1-0'      = 'Everyone'
        'S-1-3-0'      = 'Creator Owner'
        'S-1-5-7'      = 'Anonymous Logon'
        'S-1-5-9'      = 'Enterprise Domain Controllers'
        'S-1-5-10'     = 'Self'
        'S-1-5-11'     = 'Authenticated Users'
        'S-1-5-18'     = 'Local System'
        'S-1-5-19'     = 'Local Service'
        'S-1-5-20'     = 'Network Service'
        'S-1-5-32-544' = 'BUILTIN\Administrators'
        'S-1-5-32-545' = 'BUILTIN\Users'
        'S-1-5-32-548' = 'BUILTIN\Account Operators'
        'S-1-5-32-549' = 'BUILTIN\Server Operators'
        'S-1-5-32-550' = 'BUILTIN\Print Operators'
        'S-1-5-32-551' = 'BUILTIN\Backup Operators'
        'S-1-5-32-552' = 'BUILTIN\Replicators'
        'S-1-5-32-554' = 'BUILTIN\Pre-Windows 2000 Compatible Access'
        'S-1-5-32-561' = 'BUILTIN\Terminal Server License Servers'
        'S-1-5-32-562' = 'BUILTIN\Distributed COM Users'
    }

    if ($known.ContainsKey($Sid)) {
        return @{
            name = $known[$Sid]
            type = 'well_known'
        }
    }

    if ($Sid -match '^S-1-(0|1|2|3|5-\d+$|5-32-)') {
        return @{
            name = $null
            type = 'well_known'
        }
    }

    return $null
}

function Parse-SecurityDescriptorDacl {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][byte[]]$SdBytes,
        [Parameter(Mandatory = $true)][string]$TargetDn,
        [Parameter(Mandatory = $true)][string]$TargetName,
        [AllowNull()][string]$TargetSid,
        [Parameter(Mandatory = $true)][ValidateSet('domain_root', 'admin_sd_holder', 'privileged_group', 'privileged_user', 'dc_ou', 'gpo')][string]$TargetCategory,
        [AllowNull()][scriptblock]$TrusteeResolver = $null
    )

    $entries = New-Object 'System.Collections.Generic.List[hashtable]'
    if ($null -eq $SdBytes -or $SdBytes.Length -lt 20) {
        return , ([object[]]@())
    }

    $rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($SdBytes, 0)
    if ($null -eq $rsd.DiscretionaryAcl) {
        return , ([object[]]@())
    }

    $sddl = $rsd.GetSddlForm([System.Security.AccessControl.AccessControlSections]::All)
    $sddlHash = Get-Sha256HexLower -Text $sddl

    foreach ($ace in $rsd.DiscretionaryAcl) {
        if (-not ($ace -is [System.Security.AccessControl.QualifiedAce])) {
            continue
        }

        $acType = switch ($ace.AceType) {
            ([System.Security.AccessControl.AceType]::AccessAllowed) { 'Allow' }
            ([System.Security.AccessControl.AceType]::AccessAllowedObject) { 'Allow' }
            ([System.Security.AccessControl.AceType]::AccessDenied) { 'Deny' }
            ([System.Security.AccessControl.AceType]::AccessDeniedObject) { 'Deny' }
            default { $null }
        }
        if ($null -eq $acType) { continue }

        $trusteeSid = $ace.SecurityIdentifier.Value
        if ($trusteeSid -notmatch '^S-1-\d+(-\d+)+$') { continue }

        $maskBytes = [System.BitConverter]::GetBytes([int]$ace.AccessMask)
        $uMask = [int64][System.BitConverter]::ToUInt32($maskBytes, 0)
        $rightsArray = Convert-AccessMaskToRightsArray -Mask $uMask

        $objGuid = $null
        if ($ace -is [System.Security.AccessControl.ObjectAce]) {
            $hasObjGuid = ([int]$ace.ObjectAceFlags -band [int][System.Security.AccessControl.ObjectAceFlags]::ObjectAceTypePresent) -ne 0
            if ($hasObjGuid -and $ace.ObjectAceType -ne [Guid]::Empty) {
                $objGuid = $ace.ObjectAceType.ToString('D').ToLowerInvariant()
            }
        }

        $isInherited = ([int]$ace.AceFlags -band [int][System.Security.AccessControl.AceFlags]::Inherited) -ne 0
        $inheritanceType = Convert-AceFlagsToInheritanceType -AceFlags $ace.AceFlags

        $trusteeName = $null
        $trusteeType = 'unknown'
        $wk = Get-WellKnownTrusteeInfo -Sid $trusteeSid
        if ($null -ne $wk) {
            $trusteeName = $wk.name
            $trusteeType = $wk.type
        }
        elseif ($null -ne $TrusteeResolver) {
            $resolved = & $TrusteeResolver $trusteeSid
            if ($null -ne $resolved) {
                $trusteeName = $resolved.name
                $trusteeType = $resolved.type
            }
        }

        $null = $entries.Add([ordered]@{
            target_dn               = $TargetDn
            target_name             = $TargetName
            target_sid              = if ([string]::IsNullOrWhiteSpace($TargetSid)) { $null } else { $TargetSid }
            target_category         = $TargetCategory
            trustee_sid             = $trusteeSid
            trustee_name            = $trusteeName
            trustee_type            = $trusteeType
            access_control_type     = $acType
            active_directory_rights = [object[]]$rightsArray
            rights_mask             = [int64]$uMask
            object_type_guid        = $objGuid
            inheritance_type        = $inheritanceType
            is_inherited            = [bool]$isInherited
            sddl_hash               = $sddlHash
        })
    }

    return , ([object[]]$entries.ToArray())
}

function Get-CriticalObjectAcls {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [object[]]$PrivilegedGroups = @(),
        [object[]]$Users = @(),
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $aclEntries = New-Object 'System.Collections.Generic.List[hashtable]'
    $trusteeCache = @{}

    # Poblar cache de trustees desde usuarios, grupos y DCs ya recolectados
    foreach ($u in $Users) {
        if ($null -ne $u -and -not [string]::IsNullOrWhiteSpace($u.object_sid)) {
            $trusteeCache[$u.object_sid] = @{ name = $u.sam_account_name; type = 'user' }
        }
    }
    foreach ($g in $PrivilegedGroups) {
        if ($null -ne $g -and -not [string]::IsNullOrWhiteSpace($g.sid)) {
            $trusteeCache[$g.sid] = @{ name = $g.name; type = 'group' }
        }
    }

    # Cargar grupos/equipos adicionales por SID bajo demanda en cache
    $resolveTrustee = {
        param([string]$Sid)
        if ($trusteeCache.ContainsKey($Sid)) {
            return $trusteeCache[$Sid]
        }

        $rootEntry = $null
        try {
            $rootEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $DomainContext.server
            $res = Invoke-LdapPagedSearch -SearchRoot $rootEntry -Filter "(objectSid=$Sid)" `
                -PropertiesToLoad @('sAMAccountName', 'name', 'objectClass') `
                -SearchScope ([System.DirectoryServices.SearchScope]::Subtree) -TimeoutSeconds $TimeoutSeconds
            if ($res.Count -gt 0) {
                $p = $res[0].Properties
                $classes = @((Get-AllPropValues -Properties $p -Name 'objectClass') | ForEach-Object { ([string]$_).ToLowerInvariant() })
                $tName = [string](Get-FirstPropValue -Properties $p -Name 'sAMAccountName')
                if ([string]::IsNullOrWhiteSpace($tName)) {
                    $tName = [string](Get-FirstPropValue -Properties $p -Name 'name')
                }
                $tType = 'unknown'
                if ($classes -contains 'group') { $tType = 'group' }
                elseif ($classes -contains 'computer') { $tType = 'computer' }
                elseif ($classes -contains 'user') { $tType = 'user' }

                $rec = @{ name = $tName; type = $tType }
                $trusteeCache[$Sid] = $rec
                return $rec
            }
        }
        catch {
            # Degradacion silenciosa para resolucion de nombre de trustee
        }
        finally {
            if ($null -ne $rootEntry) { $rootEntry.Dispose() }
        }

        # Intentar Translate NTAccount para SIDs locales/well-known no listados
        try {
            $secId = New-Object System.Security.Principal.SecurityIdentifier($Sid)
            $nt = $secId.Translate([System.Security.Principal.NTAccount]).Value
            $rec = @{ name = $nt; type = 'well_known' }
            $trusteeCache[$Sid] = $rec
            return $rec
        }
        catch {
            $trusteeCache[$Sid] = @{ name = $null; type = 'unknown' }
            return $trusteeCache[$Sid]
        }
    }

    $targets = New-Object 'System.Collections.Generic.List[hashtable]'
    $null = $targets.Add(@{ dn = $DomainContext.default_nc; name = $DomainContext.dns_root; sid = $DomainContext.domain_sid; category = 'domain_root' })
    $null = $targets.Add(@{ dn = "CN=AdminSDHolder,CN=System,$($DomainContext.default_nc)"; name = 'AdminSDHolder'; sid = $null; category = 'admin_sd_holder' })
    $null = $targets.Add(@{ dn = "OU=Domain Controllers,$($DomainContext.default_nc)"; name = 'Domain Controllers OU'; sid = $null; category = 'dc_ou' })

    foreach ($pg in $PrivilegedGroups) {
        $null = $targets.Add(@{ dn = $pg.distinguished_name; name = $pg.name; sid = $pg.sid; category = 'privileged_group' })
    }
    foreach ($pu in ($Users | Where-Object { $_.is_privileged -eq $true })) {
        $null = $targets.Add(@{ dn = $pu.distinguished_name; name = $pu.sam_account_name; sid = $pu.object_sid; category = 'privileged_user' })
    }

    # Enumerar GPOs en CN=Policies,CN=System,<defaultNC>
    $policiesEntry = $null
    try {
        $policiesDn = "CN=Policies,CN=System,$($DomainContext.default_nc)"
        $policiesEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $policiesDn -Server $DomainContext.server
        $gpos = Invoke-LdapPagedSearch -SearchRoot $policiesEntry -Filter '(objectClass=groupPolicyContainer)' `
            -PropertiesToLoad @('distinguishedName', 'displayName', 'name') `
            -SearchScope ([System.DirectoryServices.SearchScope]::OneLevel) -TimeoutSeconds $TimeoutSeconds
        foreach ($gpo in $gpos) {
            $gDn = [string](Get-FirstPropValue -Properties $gpo.Properties -Name 'distinguishedName')
            $gName = [string](Get-FirstPropValue -Properties $gpo.Properties -Name 'displayName')
            if ([string]::IsNullOrWhiteSpace($gName)) {
                $gName = [string](Get-FirstPropValue -Properties $gpo.Properties -Name 'name')
            }
            if (-not [string]::IsNullOrWhiteSpace($gDn)) {
                $null = $targets.Add(@{ dn = $gDn; name = $gName; sid = $null; category = 'gpo' })
            }
        }
    }
    catch {
        if ($null -ne $Warnings) {
            $null = $Warnings.Add((New-CollectorWarning -Code 'GPO_ENUM_FAILED' -Scope 'acls_critical_objects' -Target "CN=Policies,CN=System,$($DomainContext.default_nc)" -Message "No se pudieron enumerar GPOs para ACLs: $($_.Exception.Message)"))
        }
    }
    finally {
        if ($null -ne $policiesEntry) { $policiesEntry.Dispose() }
    }

    $failedTargets = 0
    foreach ($t in $targets) {
        $tEntry = $null
        try {
            $tEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $t.dn -Server $DomainContext.server
            $res = Invoke-LdapPagedSearch -SearchRoot $tEntry -Filter '(objectClass=*)' `
                -PropertiesToLoad @('nTSecurityDescriptor') `
                -SearchScope ([System.DirectoryServices.SearchScope]::Base) `
                -TimeoutSeconds $TimeoutSeconds `
                -SecurityMasks ([System.DirectoryServices.SecurityMasks]::Dacl)

            if ($res.Count -gt 0) {
                $sdBytes = [byte[]](Get-FirstPropValue -Properties $res[0].Properties -Name 'nTSecurityDescriptor')
                if ($null -ne $sdBytes -and $sdBytes.Length -gt 0) {
                    $parsed = Parse-SecurityDescriptorDacl -SdBytes $sdBytes -TargetDn $t.dn -TargetName $t.name `
                        -TargetSid $t.sid -TargetCategory $t.category -TrusteeResolver $resolveTrustee
                    foreach ($item in $parsed) {
                        $null = $aclEntries.Add($item)
                    }
                }
            }
        }
        catch {
            $failedTargets++
            if ($null -ne $Warnings) {
                $null = $Warnings.Add((New-CollectorWarning -Code 'ACL_READ_FAILED' -Scope 'acls_critical_objects' -Target $t.dn -Message "No se pudo leer DACL de '$($t.dn)': $($_.Exception.Message)"))
            }
        }
        finally {
            if ($null -ne $tEntry) { $tEntry.Dispose() }
        }
    }

    $coverage = 'complete'
    if ($failedTargets -gt 0) {
        $coverage = if ($aclEntries.Count -eq 0) { 'failed' } else { 'partial' }
    }

    return [ordered]@{
        acl_entries = [object[]]$aclEntries.ToArray()
        coverage    = $coverage
    }
}
