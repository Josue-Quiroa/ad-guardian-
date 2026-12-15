#Requires -Version 5.1
<#
.SYNOPSIS
    Utilidades nativas .NET y ADSI de solo lectura para recoleccion de Active Directory sin RSAT.
.DESCRIPTION
    Provee funciones de consulta LDAP paginada (PageSize = 1000, SizeLimit = 0) con liberacion
    explicita de recursos (Dispose), deteccion de grupos privilegiados por SID/RID con proteccion
    contra ciclos, y recoleccion de usuarios, equipos y controladores de dominio.
#>

Set-StrictMode -Version Latest

function New-CollectorWarning {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Code,
        [Parameter(Mandatory = $true)][string]$Scope,
        [AllowNull()][string]$Target,
        [Parameter(Mandatory = $true)][string]$Message
    )

    return [ordered]@{
        code    = $Code
        scope   = $Scope
        target  = if ([string]::IsNullOrWhiteSpace($Target)) { $null } else { $Target }
        message = $Message
    }
}

function Convert-SidBytesToString {
    [CmdletBinding()]
    param(
        [AllowNull()][byte[]]$Bytes
    )

    if ($null -eq $Bytes -or $Bytes.Length -lt 8) {
        return $null
    }

    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier($Bytes, 0)
        return $sid.Value
    }
    catch {
        return $null
    }
}

function Convert-ToUInt32Safe {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value
    )

    if ($null -eq $Value) {
        return $null
    }

    try {
        $i64 = [int64]$Value
        if ($i64 -lt 0) {
            $bytes = [System.BitConverter]::GetBytes([int32]$i64)
            return [int64][System.BitConverter]::ToUInt32($bytes, 0)
        }
        return $i64
    }
    catch {
        return $null
    }
}

function Convert-FileTimeToUtcIso {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value
    )

    if ($null -eq $Value) {
        return $null
    }

    try {
        [int64]$ft = 0
        if ($Value -is [int64] -or $Value -is [int32]) {
            $ft = [int64]$Value
        }
        else {
            # Soporte para objetos COM LargeInteger si ADSI devuelve __ComObject
            $type = $Value.GetType()
            if ($type.Name -eq '__ComObject') {
                $high = $type.InvokeMember('HighPart', [System.Reflection.BindingFlags]::GetProperty, $null, $Value, $null)
                $low = $type.InvokeMember('LowPart', [System.Reflection.BindingFlags]::GetProperty, $null, $Value, $null)
                $ft = ([int64]$high -shl 32) -bor ([uint32]$low)
            }
            else {
                $ft = [int64]$Value
            }
        }

        if ($ft -le 0 -or $ft -eq [int64]::MaxValue) {
            return $null
        }

        return [DateTime]::FromFileTimeUtc($ft).ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    catch {
        return $null
    }
}

function Convert-DateTimeToUtcIso {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value
    )

    if ($null -eq $Value) {
        return $null
    }

    try {
        if ($Value -is [DateTime]) {
            return $Value.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        $parsed = [DateTime]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AdjustToUniversal)
        return $parsed.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    catch {
        return $null
    }
}

function Get-FirstPropValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Properties,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if ($null -eq $Properties) { return $null }
    if ($Properties -is [System.Collections.IDictionary]) {
        if ($Properties.Contains($Name)) {
            $v = $Properties[$Name]
            if ($v -is [System.Array] -and $v.Count -gt 0) { return $v[0] }
            return $v
        }
        return $null
    }
    if ($Properties.Contains($Name) -and $Properties[$Name].Count -gt 0) {
        return $Properties[$Name][0]
    }
    return $null
}

function Get-AllPropValues {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Properties,
        [Parameter(Mandatory = $true)][string]$Name
    )

    $list = New-Object 'System.Collections.Generic.List[object]'
    if ($null -eq $Properties) {
        return , ([object[]]@())
    }

    if ($Properties -is [System.Collections.IDictionary]) {
        if ($Properties.Contains($Name) -and $null -ne $Properties[$Name]) {
            foreach ($item in @($Properties[$Name])) {
                if ($null -ne $item) { $null = $list.Add($item) }
            }
        }
        return , ([object[]]$list.ToArray())
    }

    if ($Properties.Contains($Name) -and $Properties[$Name].Count -gt 0) {
        foreach ($item in $Properties[$Name]) {
            if ($null -ne $item) { $null = $list.Add($item) }
        }
    }
    return , ([object[]]$list.ToArray())
}

function New-AdsiDirectoryEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$DistinguishedNameOrPath,
        [string]$Server = ''
    )

    $path = $DistinguishedNameOrPath
    if ($path -notmatch '^LDAP://') {
        if ([string]::IsNullOrWhiteSpace($Server)) {
            $path = "LDAP://$path"
        }
        else {
            $path = "LDAP://$Server/$path"
        }
    }

    return New-Object System.DirectoryServices.DirectoryEntry($path)
}

function Invoke-LdapPagedSearch {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][System.DirectoryServices.DirectoryEntry]$SearchRoot,
        [Parameter(Mandatory = $true)][string]$Filter,
        [Parameter(Mandatory = $true)][string[]]$PropertiesToLoad,
        [System.DirectoryServices.SearchScope]$SearchScope = [System.DirectoryServices.SearchScope]::Subtree,
        [int]$TimeoutSeconds = 60,
        [System.Nullable[System.DirectoryServices.SecurityMasks]]$SecurityMasks = $null
    )

    $searcher = $null
    $results = $null
    $records = New-Object 'System.Collections.Generic.List[hashtable]'

    try {
        $searcher = New-Object System.DirectoryServices.DirectorySearcher($SearchRoot)
        $searcher.Filter = $Filter
        $searcher.SearchScope = $SearchScope
        $searcher.PageSize = 1000
        $searcher.SizeLimit = 0
        $searcher.CacheResults = $false
        $searcher.ServerTimeLimit = [TimeSpan]::FromSeconds($TimeoutSeconds)
        $searcher.ClientTimeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
        $searcher.ReferralChasing = [System.DirectoryServices.ReferralChasingOption]::None

        foreach ($prop in $PropertiesToLoad) {
            if (-not [string]::IsNullOrWhiteSpace($prop)) {
                $null = $searcher.PropertiesToLoad.Add($prop)
            }
        }

        if ($null -ne $SecurityMasks) {
            $searcher.SecurityMasks = $SecurityMasks.Value
        }

        $results = $searcher.FindAll()
        foreach ($sr in $results) {
            $entryProps = @{}
            foreach ($propName in $sr.Properties.PropertyNames) {
                $vals = New-Object 'System.Collections.Generic.List[object]'
                foreach ($v in $sr.Properties[$propName]) {
                    $null = $vals.Add($v)
                }
                $entryProps[$propName] = [object[]]$vals.ToArray()
            }
            $null = $records.Add(@{
                Path       = $sr.Path
                Properties = $entryProps
            })
        }
    }
    finally {
        if ($null -ne $results) {
            $results.Dispose()
        }
        if ($null -ne $searcher) {
            $searcher.Dispose()
        }
    }

    return , ([object[]]$records.ToArray())
}

function Get-DomainFunctionalLevelName {
    [CmdletBinding()]
    param(
        [int]$Level
    )

    switch ($Level) {
        0 { return 'Windows 2000' }
        1 { return 'Windows Server 2003 Interim' }
        2 { return 'Windows Server 2003' }
        3 { return 'Windows Server 2008' }
        4 { return 'Windows Server 2008 R2' }
        5 { return 'Windows Server 2012' }
        6 { return 'Windows Server 2012 R2' }
        7 { return 'Windows Server 2016' }
        10 { return 'Windows Server 2025' }
        default { return "Nivel Funcional $Level" }
    }
}

function Read-DirectoryDomainContext {
    [CmdletBinding()]
    param(
        [string]$Server = '',
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $rootDse = $null
    $domainEntry = $null
    $partitionsEntry = $null
    $pdcServerEntry = $null

    try {
        $rootDsePath = if ([string]::IsNullOrWhiteSpace($Server)) { 'LDAP://RootDSE' } else { "LDAP://$Server/RootDSE" }
        $rootDse = New-Object System.DirectoryServices.DirectoryEntry($rootDsePath)
        $rootDse.RefreshCache(@('defaultNamingContext', 'rootDomainNamingContext', 'configurationNamingContext', 'domainFunctionality', 'dnsHostName'))

        $defaultNc = [string]($rootDse.Properties['defaultNamingContext'][0])
        $rootDomainNc = [string]($rootDse.Properties['rootDomainNamingContext'][0])
        $configNc = [string]($rootDse.Properties['configurationNamingContext'][0])
        $funcLevel = [int]($rootDse.Properties['domainFunctionality'][0])
        $boundDcDns = [string]($rootDse.Properties['dnsHostName'][0])

        $domainEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $defaultNc -Server $Server
        $domainProps = Invoke-LdapPagedSearch -SearchRoot $domainEntry -Filter '(objectClass=*)' `
            -PropertiesToLoad @('objectSid', 'fSMORoleOwner', 'distinguishedName') `
            -SearchScope ([System.DirectoryServices.SearchScope]::Base) -TimeoutSeconds $TimeoutSeconds

        if ($domainProps.Count -eq 0) {
            throw "No se pudo leer el objeto raiz del dominio ($defaultNc)."
        }

        $domSidBytes = [byte[]](Get-FirstPropValue -Properties $domainProps[0].Properties -Name 'objectSid')
        $domainSid = Convert-SidBytesToString -Bytes $domSidBytes
        if ([string]::IsNullOrWhiteSpace($domainSid)) {
            throw "No se pudo decodificar objectSid del dominio ($defaultNc)."
        }

        # Resolver PDC Emulator desde fSMORoleOwner (CN=NTDS Settings,CN=<DC>,CN=Servers,...)
        $pdcEmulator = $null
        $fsmoOwnerDn = [string](Get-FirstPropValue -Properties $domainProps[0].Properties -Name 'fSMORoleOwner')
        if (-not [string]::IsNullOrWhiteSpace($fsmoOwnerDn) -and $fsmoOwnerDn -match '^CN=NTDS Settings,(.+)$') {
            $serverObjDn = $Matches[1]
            try {
                $pdcServerEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $serverObjDn -Server $Server
                $pdcSearch = Invoke-LdapPagedSearch -SearchRoot $pdcServerEntry -Filter '(objectClass=*)' `
                    -PropertiesToLoad @('dNSHostName', 'name') `
                    -SearchScope ([System.DirectoryServices.SearchScope]::Base) -TimeoutSeconds $TimeoutSeconds
                if ($pdcSearch.Count -gt 0) {
                    $pdcEmulator = [string](Get-FirstPropValue -Properties $pdcSearch[0].Properties -Name 'dNSHostName')
                    if ([string]::IsNullOrWhiteSpace($pdcEmulator)) {
                        $pdcEmulator = [string](Get-FirstPropValue -Properties $pdcSearch[0].Properties -Name 'name')
                    }
                }
            }
            catch {
                if ($null -ne $Warnings) {
                    $null = $Warnings.Add((New-CollectorWarning -Code 'PDC_RESOLVE_FAILED' -Scope 'domain' -Target $fsmoOwnerDn -Message "No se pudo resolver el nombre DNS del PDC Emulator: $($_.Exception.Message)"))
                }
            }
        }

        # Resolver dns_root, netbios_name y forest_dns_root desde CN=Partitions
        $partitionsDn = "CN=Partitions,$configNc"
        $partitionsEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $partitionsDn -Server $Server
        $crossRefs = Invoke-LdapPagedSearch -SearchRoot $partitionsEntry -Filter '(objectClass=crossRef)' `
            -PropertiesToLoad @('nCName', 'dnsRoot', 'nETBIOSName') `
            -SearchScope ([System.DirectoryServices.SearchScope]::OneLevel) -TimeoutSeconds $TimeoutSeconds

        $dnsRoot = $null
        $netbiosName = $null
        $forestDnsRoot = $null

        foreach ($cr in $crossRefs) {
            $nc = [string](Get-FirstPropValue -Properties $cr.Properties -Name 'nCName')
            $crDns = [string](Get-FirstPropValue -Properties $cr.Properties -Name 'dnsRoot')
            $crNb = [string](Get-FirstPropValue -Properties $cr.Properties -Name 'nETBIOSName')
            if ($nc -ieq $defaultNc) {
                $dnsRoot = $crDns
                $netbiosName = $crNb
            }
            if ($nc -ieq $rootDomainNc) {
                $forestDnsRoot = $crDns
            }
        }

        if ([string]::IsNullOrWhiteSpace($dnsRoot)) {
            # Derivar desde DN (DC=corp,DC=local -> corp.local)
            $dcParts = @($defaultNc -split ',' | Where-Object { $_ -match '^DC=' } | ForEach-Object { $_ -replace '^DC=', '' })
            $dnsRoot = $dcParts -join '.'
        }
        if ([string]::IsNullOrWhiteSpace($forestDnsRoot)) {
            $forestDnsRoot = $dnsRoot
        }
        if ([string]::IsNullOrWhiteSpace($netbiosName)) {
            $netbiosName = ($dnsRoot -split '\.')[0].ToUpperInvariant()
        }

        return [ordered]@{
            server                = $Server
            bound_dc_dns          = $boundDcDns
            default_nc            = $defaultNc
            root_domain_nc        = $rootDomainNc
            config_nc             = $configNc
            dns_root              = $dnsRoot
            netbios_name          = $netbiosName
            forest_dns_root       = $forestDnsRoot
            domain_sid            = $domainSid
            functional_level      = $funcLevel
            functional_level_name = Get-DomainFunctionalLevelName -Level $funcLevel
            pdc_emulator          = $pdcEmulator
        }
    }
    finally {
        if ($null -ne $pdcServerEntry) { $pdcServerEntry.Dispose() }
        if ($null -ne $partitionsEntry) { $partitionsEntry.Dispose() }
        if ($null -ne $domainEntry) { $domainEntry.Dispose() }
        if ($null -ne $rootDse) { $rootDse.Dispose() }
    }
}

function Get-WellKnownPrivilegedGroupSids {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$DomainSid
    )

    # Identificacion independiente del idioma del SO mediante SID/RID canonicos
    return , ([string[]]@(
        "$DomainSid-512", # Domain Admins
        "$DomainSid-519", # Enterprise Admins
        "$DomainSid-518", # Schema Admins
        "$DomainSid-516", # Domain Controllers
        "$DomainSid-521", # Read-only Domain Controllers
        "$DomainSid-520", # Group Policy Creator Owners
        "$DomainSid-498", # Enterprise Read-only Domain Controllers
        "$DomainSid-526", # Key Admins
        "$DomainSid-527", # Enterprise Key Admins
        'S-1-5-32-544',   # Builtin\Administrators
        'S-1-5-32-548',   # Account Operators
        'S-1-5-32-549',   # Server Operators
        'S-1-5-32-550',   # Print Operators
        'S-1-5-32-551',   # Backup Operators
        'S-1-5-32-552'    # Replicators
    ))
}

function Resolve-PrivilegedGroupMembersRecursive {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$RootGroupDn,
        [Parameter(Mandatory = $true)][scriptblock]$ResolveEntryByDn
    )

    # Expansion recursiva BFS con proteccion estricta contra ciclos (HashSet de DNs visitados)
    $visitedDns = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $memberSids = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $queue = New-Object 'System.Collections.Generic.Queue[string]'

    $null = $visitedDns.Add($RootGroupDn)
    $rootObj = & $ResolveEntryByDn $RootGroupDn
    $directCount = 0

    if ($null -ne $rootObj -and $null -ne $rootObj.members) {
        $directCount = @($rootObj.members).Count
        foreach ($mDn in @($rootObj.members)) {
            if (-not [string]::IsNullOrWhiteSpace($mDn) -and -not $visitedDns.Contains($mDn)) {
                $null = $visitedDns.Add($mDn)
                $queue.Enqueue($mDn)
            }
        }
    }

    while ($queue.Count -gt 0) {
        $currentDn = $queue.Dequeue()
        $entry = & $ResolveEntryByDn $currentDn
        if ($null -eq $entry) { continue }

        if ($entry.is_group) {
            foreach ($childDn in @($entry.members)) {
                if (-not [string]::IsNullOrWhiteSpace($childDn) -and -not $visitedDns.Contains($childDn)) {
                    $null = $visitedDns.Add($childDn)
                    $queue.Enqueue($childDn)
                }
            }
        }
        else {
            if (-not [string]::IsNullOrWhiteSpace($entry.sid)) {
                $null = $memberSids.Add($entry.sid)
            }
        }
    }

    return [ordered]@{
        direct_member_count   = $directCount
        recursive_member_sids = [string[]]@($memberSids)
    }
}

function Read-DirectoryPrivilegedGroups {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $targetSids = Get-WellKnownPrivilegedGroupSids -DomainSid $DomainContext.domain_sid
    $dnCache = @{}
    $groupsOut = New-Object 'System.Collections.Generic.List[hashtable]'
    $sidToGroupNames = @{}

    # Precargar todos los grupos del dominio en una sola busqueda paginada para evitar N+1 LDAP
    $domainEntry = $null
    try {
        $domainEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $DomainContext.server
        $allGroups = Invoke-LdapPagedSearch -SearchRoot $domainEntry -Filter '(objectCategory=group)' `
            -PropertiesToLoad @('name', 'sAMAccountName', 'distinguishedName', 'objectSid', 'member') `
            -SearchScope ([System.DirectoryServices.SearchScope]::Subtree) -TimeoutSeconds $TimeoutSeconds

        foreach ($g in $allGroups) {
            $gDn = [string](Get-FirstPropValue -Properties $g.Properties -Name 'distinguishedName')
            $gName = [string](Get-FirstPropValue -Properties $g.Properties -Name 'name')
            if ([string]::IsNullOrWhiteSpace($gName)) {
                $gName = [string](Get-FirstPropValue -Properties $g.Properties -Name 'sAMAccountName')
            }
            $gSid = Convert-SidBytesToString -Bytes ([byte[]](Get-FirstPropValue -Properties $g.Properties -Name 'objectSid'))
            $gMembers = @((Get-AllPropValues -Properties $g.Properties -Name 'member') | ForEach-Object { [string]$_ })

            if (-not [string]::IsNullOrWhiteSpace($gDn)) {
                $dnCache[$gDn] = @{
                    dn       = $gDn
                    name     = $gName
                    sid      = $gSid
                    is_group = $true
                    members  = $gMembers
                }
            }
        }
    }
    finally {
        if ($null -ne $domainEntry) { $domainEntry.Dispose() }
    }

    $resolveByDn = {
        param([string]$Dn)
        if ($dnCache.ContainsKey($Dn)) {
            return $dnCache[$Dn]
        }

        # Resolucion bajo demanda para miembros fuera del cache (usuarios, equipos, FSPs)
        $entryObj = $null
        try {
            $entryObj = New-AdsiDirectoryEntry -DistinguishedNameOrPath $Dn -Server $DomainContext.server
            $res = Invoke-LdapPagedSearch -SearchRoot $entryObj -Filter '(objectClass=*)' `
                -PropertiesToLoad @('objectSid', 'objectClass', 'member', 'name', 'sAMAccountName') `
                -SearchScope ([System.DirectoryServices.SearchScope]::Base) -TimeoutSeconds $TimeoutSeconds
            if ($res.Count -gt 0) {
                $props = $res[0].Properties
                $classes = @((Get-AllPropValues -Properties $props -Name 'objectClass') | ForEach-Object { [string]$_ })
                $isGrp = $classes -contains 'group'
                $sidVal = Convert-SidBytesToString -Bytes ([byte[]](Get-FirstPropValue -Properties $props -Name 'objectSid'))
                $mems = if ($isGrp) { @((Get-AllPropValues -Properties $props -Name 'member') | ForEach-Object { [string]$_ }) } else { @() }
                $rec = @{
                    dn       = $Dn
                    name     = [string](Get-FirstPropValue -Properties $props -Name 'name')
                    sid      = $sidVal
                    is_group = $isGrp
                    members  = $mems
                }
                $dnCache[$Dn] = $rec
                return $rec
            }
        }
        catch {
            if ($null -ne $Warnings) {
                $null = $Warnings.Add((New-CollectorWarning -Code 'GROUP_MEMBER_RESOLVE_FAILED' -Scope 'ldap_groups' -Target $Dn -Message "No se pudo resolver miembro '$Dn': $($_.Exception.Message)"))
            }
        }
        finally {
            if ($null -ne $entryObj) { $entryObj.Dispose() }
        }
        $dnCache[$Dn] = $null
        return $null
    }

    # Indexar grupos cargados por SID
    $bySid = @{}
    foreach ($val in $dnCache.Values) {
        if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace($val.sid)) {
            $bySid[$val.sid] = $val
        }
    }

    foreach ($privSid in $targetSids) {
        if (-not $bySid.ContainsKey($privSid)) { continue }
        $grp = $bySid[$privSid]
        $expanded = Resolve-PrivilegedGroupMembersRecursive -RootGroupDn $grp.dn -ResolveEntryByDn $resolveByDn

        $null = $groupsOut.Add([ordered]@{
            name                  = $grp.name
            sid                   = $grp.sid
            distinguished_name    = $grp.dn
            direct_member_count   = [int]$expanded.direct_member_count
            recursive_member_sids = [object[]]@($expanded.recursive_member_sids)
        })

        foreach ($mSid in $expanded.recursive_member_sids) {
            if (-not $sidToGroupNames.ContainsKey($mSid)) {
                $sidToGroupNames[$mSid] = New-Object 'System.Collections.Generic.List[string]'
            }
            if (-not $sidToGroupNames[$mSid].Contains($grp.name)) {
                $null = $sidToGroupNames[$mSid].Add($grp.name)
            }
        }
    }

    return [ordered]@{
        privileged_groups   = [object[]]$groupsOut.ToArray()
        sid_to_group_names  = $sidToGroupNames
        dn_cache            = $dnCache
    }
}

function Read-DirectoryDomainControllers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $domainEntry = $null
    $dcs = New-Object 'System.Collections.Generic.List[hashtable]'

    try {
        $domainEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $DomainContext.server
        $filter = '(&(objectCategory=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=8192)(primaryGroupID=516)(primaryGroupID=521)))'
        $rawDcs = Invoke-LdapPagedSearch -SearchRoot $domainEntry -Filter $filter `
            -PropertiesToLoad @('dNSHostName', 'sAMAccountName', 'distinguishedName', 'objectSid', 'operatingSystem', 'userAccountControl', 'primaryGroupID') `
            -SearchScope ([System.DirectoryServices.SearchScope]::Subtree) -TimeoutSeconds $TimeoutSeconds

        foreach ($row in $rawDcs) {
            $props = $row.Properties
            $sam = [string](Get-FirstPropValue -Properties $props -Name 'sAMAccountName')
            $dn = [string](Get-FirstPropValue -Properties $props -Name 'distinguishedName')
            $dnsHost = [string](Get-FirstPropValue -Properties $props -Name 'dNSHostName')
            if ([string]::IsNullOrWhiteSpace($dnsHost)) {
                $dnsHost = "$($sam.TrimEnd('$')).$($DomainContext.dns_root)"
            }
            $sid = Convert-SidBytesToString -Bytes ([byte[]](Get-FirstPropValue -Properties $props -Name 'objectSid'))
            if ([string]::IsNullOrWhiteSpace($sid)) { continue }

            $os = Get-FirstPropValue -Properties $props -Name 'operatingSystem'
            $uac = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'userAccountControl')
            if ($null -eq $uac) { $uac = 0 }
            $pgid = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'primaryGroupID')
            $isRodc = ($pgid -eq 521) -or (($uac -band 0x04000000) -ne 0)
            $isPdc = (-not [string]::IsNullOrWhiteSpace($DomainContext.pdc_emulator)) -and ($dnsHost -ieq $DomainContext.pdc_emulator)

            $ipv4 = $null
            try {
                $addrs = [System.Net.Dns]::GetHostAddresses($dnsHost)
                foreach ($a in $addrs) {
                    if ($a.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
                        $ipv4 = $a.IPAddressToString
                        break
                    }
                }
            }
            catch {
                if ($null -ne $Warnings) {
                    $null = $Warnings.Add((New-CollectorWarning -Code 'DC_DNS_RESOLVE_FAILED' -Scope 'domain_controllers' -Target $dnsHost -Message "No se pudo resolver IPv4 para DC '$dnsHost': $($_.Exception.Message)"))
                }
            }

            $null = $dcs.Add([ordered]@{
                hostname          = $dnsHost
                sam_account_name  = $sam
                distinguished_name = $dn
                object_sid        = $sid
                operating_system  = if ($null -eq $os) { $null } else { [string]$os }
                is_rodc           = [bool]$isRodc
                is_pdc_emulator   = [bool]$isPdc
                ipv4_address      = $ipv4
            })
        }
    }
    finally {
        if ($null -ne $domainEntry) { $domainEntry.Dispose() }
    }

    return , ([object[]]$dcs.ToArray())
}

function Read-DirectoryUsers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [Parameter(Mandatory = $true)][hashtable]$SidToGroupNames,
        [string[]]$DcHostnames = @(),
        [switch]$QueryAllDcsForLastLogon,
        [int]$TimeoutSeconds = 60,
        [System.Collections.IList]$Warnings = $null
    )

    $domainEntry = $null
    $users = New-Object 'System.Collections.Generic.List[hashtable]'
    $perUserMaxLastLogon = @{}

    # Consulta opcional de lastLogon (no replicado) en cada DC
    if ($QueryAllDcsForLastLogon -and $DcHostnames.Count -gt 0) {
        foreach ($dcHost in $DcHostnames) {
            $dcEntry = $null
            try {
                $dcEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $dcHost
                $dcRows = Invoke-LdapPagedSearch -SearchRoot $dcEntry `
                    -Filter '(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount))' `
                    -PropertiesToLoad @('objectSid', 'lastLogon') `
                    -SearchScope ([System.DirectoryServices.SearchScope]::Subtree) -TimeoutSeconds $TimeoutSeconds

                foreach ($r in $dcRows) {
                    $uSid = Convert-SidBytesToString -Bytes ([byte[]](Get-FirstPropValue -Properties $r.Properties -Name 'objectSid'))
                    if ([string]::IsNullOrWhiteSpace($uSid)) { continue }
                    $llRaw = Get-FirstPropValue -Properties $r.Properties -Name 'lastLogon'
                    if ($null -ne $llRaw) {
                        $llVal = [int64]$llRaw
                        if ($llVal -gt 0 -and (-not $perUserMaxLastLogon.ContainsKey($uSid) -or $llVal -gt $perUserMaxLastLogon[$uSid])) {
                            $perUserMaxLastLogon[$uSid] = $llVal
                        }
                    }
                }
            }
            catch {
                if ($null -ne $Warnings) {
                    $null = $Warnings.Add((New-CollectorWarning -Code 'DC_LASTLOGON_QUERY_FAILED' -Scope 'ldap_users' -Target $dcHost -Message "No se pudo consultar lastLogon en DC '$dcHost': $($_.Exception.Message)"))
                }
            }
            finally {
                if ($null -ne $dcEntry) { $dcEntry.Dispose() }
            }
        }
    }

    try {
        $domainEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $DomainContext.server
        $filter = '(|(&(objectCategory=person)(objectClass=user))(objectClass=msDS-GroupManagedServiceAccount)(objectClass=msDS-ManagedServiceAccount))'
        $propsToLoad = @(
            'sAMAccountName', 'distinguishedName', 'objectSid', 'userPrincipalName', 'displayName',
            'userAccountControl', 'adminCount', 'servicePrincipalName', 'msDS-SupportedEncryptionTypes',
            'pwdLastSet', 'lastLogon', 'lastLogonTimestamp', 'whenCreated', 'objectClass', 'primaryGroupID'
        )

        $rawUsers = Invoke-LdapPagedSearch -SearchRoot $domainEntry -Filter $filter -PropertiesToLoad $propsToLoad `
            -SearchScope ([System.DirectoryServices.SearchScope]::Subtree) -TimeoutSeconds $TimeoutSeconds

        foreach ($row in $rawUsers) {
            $props = $row.Properties
            $sam = [string](Get-FirstPropValue -Properties $props -Name 'sAMAccountName')
            $dn = [string](Get-FirstPropValue -Properties $props -Name 'distinguishedName')
            $sid = Convert-SidBytesToString -Bytes ([byte[]](Get-FirstPropValue -Properties $props -Name 'objectSid'))
            if ([string]::IsNullOrWhiteSpace($sam) -or [string]::IsNullOrWhiteSpace($dn) -or [string]::IsNullOrWhiteSpace($sid)) {
                continue
            }

            $uac = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'userAccountControl')
            if ($null -eq $uac) { $uac = 0 }

            $classes = @((Get-AllPropValues -Properties $props -Name 'objectClass') | ForEach-Object { ([string]$_).ToLowerInvariant() })
            $accountType = 'user'
            if ($sam -ieq 'krbtgt') {
                $accountType = 'krbtgt'
            }
            elseif ($classes -contains 'msds-groupmanagedserviceaccount') {
                $accountType = 'gmsa'
            }
            elseif ($classes -contains 'msds-managedserviceaccount') {
                $accountType = 'smsa'
            }
            elseif ($sid -eq "$($DomainContext.domain_sid)-500") {
                $accountType = 'builtin_admin'
            }
            elseif (($uac -band 0x0800) -ne 0) {
                $accountType = 'trust'
            }

            $adminCountRaw = Get-FirstPropValue -Properties $props -Name 'adminCount'
            $adminCount = if ($null -eq $adminCountRaw) { $null } else { [int]$adminCountRaw }

            $privGroups = @()
            if ($SidToGroupNames.ContainsKey($sid)) {
                $privGroups = [string[]]@($SidToGroupNames[$sid].ToArray())
            }
            $pgid = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'primaryGroupID')
            $isPriv = ($privGroups.Count -gt 0) -or ($adminCount -eq 1) -or ($accountType -eq 'builtin_admin') -or ($pgid -in @(512, 518, 519))

            $spns = @((Get-AllPropValues -Properties $props -Name 'servicePrincipalName') | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrEmpty($_) })
            $encTypes = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'msDS-SupportedEncryptionTypes')

            $pwdLastSet = Convert-FileTimeToUtcIso (Get-FirstPropValue -Properties $props -Name 'pwdLastSet')
            $whenCreated = Convert-DateTimeToUtcIso (Get-FirstPropValue -Properties $props -Name 'whenCreated')

            $lastLogonIso = $null
            $lastLogonSource = 'never'
            if ($perUserMaxLastLogon.ContainsKey($sid)) {
                $lastLogonIso = Convert-FileTimeToUtcIso $perUserMaxLastLogon[$sid]
                if ($null -ne $lastLogonIso) { $lastLogonSource = 'lastLogon_dc_max' }
            }
            if ($null -eq $lastLogonIso) {
                $llt = Convert-FileTimeToUtcIso (Get-FirstPropValue -Properties $props -Name 'lastLogonTimestamp')
                if ($null -ne $llt) {
                    $lastLogonIso = $llt
                    $lastLogonSource = 'lastLogonTimestamp'
                }
                else {
                    $ll = Convert-FileTimeToUtcIso (Get-FirstPropValue -Properties $props -Name 'lastLogon')
                    if ($null -ne $ll) {
                        $lastLogonIso = $ll
                        $lastLogonSource = 'lastLogon_dc_max'
                    }
                }
            }

            $upn = Get-FirstPropValue -Properties $props -Name 'userPrincipalName'
            $disp = Get-FirstPropValue -Properties $props -Name 'displayName'

            $null = $users.Add([ordered]@{
                sam_account_name           = $sam
                distinguished_name         = $dn
                object_sid                 = $sid
                user_principal_name        = if ($null -eq $upn) { $null } else { [string]$upn }
                display_name               = if ($null -eq $disp) { $null } else { [string]$disp }
                enabled                    = (($uac -band 0x0002) -eq 0)
                user_account_control       = [int64]$uac
                account_type               = $accountType
                admin_count                = $adminCount
                is_privileged              = [bool]$isPriv
                privileged_groups          = [object[]]$privGroups
                service_principal_names    = [object[]]$spns
                supported_encryption_types = $encTypes
                pwd_last_set_utc           = $pwdLastSet
                last_logon_utc             = $lastLogonIso
                last_logon_source          = $lastLogonSource
                when_created_utc           = $whenCreated
                password_never_expires     = (($uac -band 0x10000) -ne 0)
                dont_req_preauth           = (($uac -band 0x400000) -ne 0)
                trusted_for_delegation     = (($uac -band 0x80000) -ne 0)
            })
        }
    }
    finally {
        if ($null -ne $domainEntry) { $domainEntry.Dispose() }
    }

    return , ([object[]]$users.ToArray())
}

function Read-DirectoryComputers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][hashtable]$DomainContext,
        [int]$TimeoutSeconds = 60
    )

    $domainEntry = $null
    $computers = New-Object 'System.Collections.Generic.List[hashtable]'

    try {
        $domainEntry = New-AdsiDirectoryEntry -DistinguishedNameOrPath $DomainContext.default_nc -Server $DomainContext.server
        $filter = '(&(objectCategory=computer)(!(objectClass=msDS-GroupManagedServiceAccount))(!(objectClass=msDS-ManagedServiceAccount)))'
        $propsToLoad = @('sAMAccountName', 'dNSHostName', 'distinguishedName', 'objectSid', 'operatingSystem', 'userAccountControl', 'primaryGroupID', 'lastLogonTimestamp')

        $rawComputers = Invoke-LdapPagedSearch -SearchRoot $domainEntry -Filter $filter -PropertiesToLoad $propsToLoad `
            -SearchScope ([System.DirectoryServices.SearchScope]::Subtree) -TimeoutSeconds $TimeoutSeconds

        foreach ($row in $rawComputers) {
            $props = $row.Properties
            $sam = [string](Get-FirstPropValue -Properties $props -Name 'sAMAccountName')
            $dn = [string](Get-FirstPropValue -Properties $props -Name 'distinguishedName')
            $sid = Convert-SidBytesToString -Bytes ([byte[]](Get-FirstPropValue -Properties $props -Name 'objectSid'))
            if ([string]::IsNullOrWhiteSpace($sam) -or [string]::IsNullOrWhiteSpace($dn) -or [string]::IsNullOrWhiteSpace($sid)) {
                continue
            }

            $dnsHost = Get-FirstPropValue -Properties $props -Name 'dNSHostName'
            $os = Get-FirstPropValue -Properties $props -Name 'operatingSystem'
            $uac = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'userAccountControl')
            if ($null -eq $uac) { $uac = 0 }
            $pgid = Convert-ToUInt32Safe (Get-FirstPropValue -Properties $props -Name 'primaryGroupID')
            $isDc = ($pgid -eq 516) -or ($pgid -eq 521) -or (($uac -band 0x2000) -ne 0)

            $null = $computers.Add([ordered]@{
                sam_account_name       = $sam
                dns_host_name          = if ($null -eq $dnsHost) { $null } else { [string]$dnsHost }
                distinguished_name     = $dn
                object_sid             = $sid
                operating_system       = if ($null -eq $os) { $null } else { [string]$os }
                enabled                = (($uac -band 0x0002) -eq 0)
                user_account_control   = [int64]$uac
                primary_group_id       = $pgid
                is_domain_controller   = [bool]$isDc
                trusted_for_delegation = (($uac -band 0x80000) -ne 0)
                last_logon_utc         = Convert-FileTimeToUtcIso (Get-FirstPropValue -Properties $props -Name 'lastLogonTimestamp')
            })
        }
    }
    finally {
        if ($null -ne $domainEntry) { $domainEntry.Dispose() }
    }

    return , ([object[]]$computers.ToArray())
}
