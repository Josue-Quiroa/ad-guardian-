#Requires -Version 5.1
<#
.SYNOPSIS
    Serializador JSON seguro para PowerShell 5.1 conforme a contracts/schema.json.
.DESCRIPTION
    Garantiza que las colecciones de 0 y 1 elementos se serialicen siempre como arreglos JSON ([])
    y no colapsen a null o escalar en PowerShell 5.1, forzando -Depth 10 y codificacion UTF-8 sin BOM.
#>

Set-StrictMode -Version Latest

function ConvertTo-JsonArraySafe {
    [CmdletBinding()]
    param(
        [AllowNull()]$Value
    )

    if ($null -eq $Value) {
        return , ([object[]]@())
    }

    if ($Value -is [string]) {
        return , ([object[]]@($Value))
    }

    $list = New-Object 'System.Collections.Generic.List[object]'
    foreach ($item in @($Value)) {
        if ($null -ne $item) {
            $null = $list.Add($item)
        }
    }
    return , ([object[]]$list.ToArray())
}

function Normalize-SnapshotArrays {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot
    )

    if ($null -ne $Snapshot.metadata) {
        $Snapshot.metadata.warnings = ConvertTo-JsonArraySafe $Snapshot.metadata.warnings
    }

    if ($null -ne $Snapshot.domain -and $null -ne $Snapshot.domain.password_policy) {
        $fgpps = ConvertTo-JsonArraySafe $Snapshot.domain.password_policy.fine_grained_policies
        foreach ($fg in $fgpps) {
            $fg.applies_to_dns = ConvertTo-JsonArraySafe $fg.applies_to_dns
        }
        $Snapshot.domain.password_policy.fine_grained_policies = $fgpps
    }

    $Snapshot.domain_controllers = ConvertTo-JsonArraySafe $Snapshot.domain_controllers

    $users = ConvertTo-JsonArraySafe $Snapshot.users
    foreach ($u in $users) {
        $u.privileged_groups = ConvertTo-JsonArraySafe $u.privileged_groups
        $u.service_principal_names = ConvertTo-JsonArraySafe $u.service_principal_names
    }
    $Snapshot.users = $users

    $Snapshot.computers = ConvertTo-JsonArraySafe $Snapshot.computers

    $privGroups = ConvertTo-JsonArraySafe $Snapshot.privileged_groups
    foreach ($pg in $privGroups) {
        $pg.recursive_member_sids = ConvertTo-JsonArraySafe $pg.recursive_member_sids
    }
    $Snapshot.privileged_groups = $privGroups

    $acls = ConvertTo-JsonArraySafe $Snapshot.acl_entries
    foreach ($a in $acls) {
        $a.active_directory_rights = ConvertTo-JsonArraySafe $a.active_directory_rights
    }
    $Snapshot.acl_entries = $acls

    return $Snapshot
}

function ConvertTo-SafeJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [int]$Depth = 10
    )

    $normalized = Normalize-SnapshotArrays -Snapshot $Snapshot
    return ($normalized | ConvertTo-Json -Depth $Depth)
}

function Write-SnapshotJsonFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [Parameter(Mandatory = $true)][string]$OutputPath,
        [int]$Depth = 10
    )

    $fullPath = [System.IO.Path]::GetFullPath($OutputPath)
    $parentDir = [System.IO.Path]::GetDirectoryName($fullPath)
    if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
        $null = New-Item -ItemType Directory -Path $parentDir -Force
    }

    $jsonText = ConvertTo-SafeJson -Snapshot $Snapshot -Depth $Depth
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($fullPath, $jsonText, $utf8NoBom)

    return $fullPath
}
