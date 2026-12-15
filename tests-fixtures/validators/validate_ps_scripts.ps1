<#
.SYNOPSIS
    Validador AST PowerShell 5.1+ para scripts generados por ad-guardian-engine.
.DESCRIPTION
    Verifica sintaxis AST (Parser::ParseFile), CmdletBinding(SupportsShouldProcess),
    cero dependencias de RSAT/ActiveDirectory, emparejamiento remediate/rollback,
    integridad SHA-256 contra manifest.sha256, restriccion de ACL NTFS en backups,
    proteccion anti-inyeccion, validacion de SIDs y nota AES obligatoria en AD-001.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$Path,

    [switch]$RequireManifest,
    [switch]$SkipManifest,
    [switch]$SkipBackupAclCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-PsScriptAst {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [switch]$SkipBackupAcl
    )

    $issues = New-Object System.Collections.Generic.List[string]
    $resolved = (Resolve-Path -LiteralPath $FilePath).Path
    $leaf = [System.IO.Path]::GetFileName($resolved)
    $rawContent = [System.IO.File]::ReadAllText($resolved, [System.Text.Encoding]::UTF8)

    if ($rawContent.IndexOf([char]0) -ge 0) {
        $issues.Add("Contiene byte nulo (\0) prohibido.")
    }

    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($resolved, [ref]$tokens, [ref]$parseErrors)

    if ($parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($err in $parseErrors) {
            $issues.Add("Error de sintaxis PS (linea $($err.Extent.StartLineNumber)): $($err.Message)")
        }
        return [PSCustomObject]@{
            File   = $resolved
            Passed = $false
            Issues = $issues.ToArray()
        }
    }

    # 1. Verificar [CmdletBinding(SupportsShouldProcess = $true)]
    $hasSupportsShouldProcess = $false
    if ($ast.ParamBlock -and $ast.ParamBlock.Attributes) {
        foreach ($attr in $ast.ParamBlock.Attributes) {
            if ($attr.TypeName.Name -eq 'CmdletBinding') {
                foreach ($named in $attr.NamedArguments) {
                    if ($named.ArgumentName -eq 'SupportsShouldProcess') {
                        if ($null -eq $named.Argument -or $named.Argument.Extent.Text -match '\$true') {
                            $hasSupportsShouldProcess = $true
                        }
                    }
                }
            }
        }
    }
    if (-not $hasSupportsShouldProcess) {
        $issues.Add("Falta [CmdletBinding(SupportsShouldProcess = `$true)] en el bloque param().")
    }

    # 2. Verificar CERO RSAT (ActiveDirectory / Get-AD* / Set-AD* / etc.)
    $cmdAsts = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($cmd in $cmdAsts) {
        $cmdName = $cmd.GetCommandName()
        if ($cmdName) {
            if ($cmdName -match '^(Get|Set|New|Remove|Add|Clear|Enable|Disable|Unlock|Reset|Search|Rename|Move|Restore)-AD') {
                $issues.Add("Uso prohibido de cmdlet RSAT: '$cmdName'.")
            }
            if ($cmdName -match '^(Invoke-Expression|iex|Start-Process)$') {
                $issues.Add("Uso prohibido de '$cmdName' (riesgo de inyeccion).")
            }
            if ($cmdName -eq 'Import-Module') {
                foreach ($elem in $cmd.CommandElements) {
                    if ($elem.Extent.Text -match 'ActiveDirectory') {
                        $issues.Add("Importacion prohibida del modulo RSAT ActiveDirectory.")
                    }
                }
            }
        }
    }

    $usingModules = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.UsingStatementAst] }, $true)
    foreach ($u in $usingModules) {
        if ($u.Extent.Text -match 'ActiveDirectory') {
            $issues.Add("Directiva 'using module ActiveDirectory' prohibida.")
        }
    }

    # 3. Anti-inyeccion: prohibir subexpresiones $(...) o $env: dentro de cadenas expandibles "..."
    $expandables = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)
    foreach ($exp in $expandables) {
        foreach ($nested in $exp.NestedExpressions) {
            if ($nested -is [System.Management.Automation.Language.SubExpressionAst]) {
                if ($nested.Extent.Text -match '\$env:' -or $nested.Extent.Text -match 'Start-Process') {
                    $issues.Add("Subexpresion peligrosa sin sanear en cadena expandible: $($nested.Extent.Text)")
                }
            }
            if ($nested -is [System.Management.Automation.Language.VariableExpressionAst]) {
                if ($nested.VariablePath.UserPath -match '^env:') {
                    $issues.Add("Variable de entorno en cadena expandible: $($nested.Extent.Text)")
                }
            }
        }
    }

    # 4. Validacion estricta de SIDs embebidos en asignaciones o parametros que parezcan SID
    $sidPattern = '^S-1-\d+(-\d+)+$'
    $assignments = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
    foreach ($assign in $assignments) {
        if ($assign.Left.Extent.Text -match 'Sid$' -and $assign.Right -is [System.Management.Automation.Language.CommandExpressionAst]) {
            $expr = $assign.Right.Expression
            if ($expr -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $val = $expr.Value
                if ($val -and ($val -notmatch $sidPattern)) {
                    $issues.Add("SID invalido asignado a '$($assign.Left.Extent.Text)': '$val'.")
                }
            }
        }
    }
    $strLiterals = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)
    foreach ($lit in $strLiterals) {
        if ($lit.Value -match '^S-1-' -and ($lit.Value -notmatch $sidPattern)) {
            $issues.Add("Literal con formato de SID invalido: '$($lit.Value)'.")
        }
    }

    # 5. Restriccion ACL NTFS para backups (obligatorio en remediate_*.ps1 o scripts que escriben backup_)
    $isRemediate = $leaf -match '^remediate_'
    $writesBackup = ($rawContent -match 'backup_') -and ($rawContent -match 'ConvertTo-Json|WriteAllText|Out-File|Set-Content')
    if (-not $SkipBackupAcl -and ($isRemediate -or $writesBackup)) {
        $hasBackupRef = $rawContent -match 'backup_'
        $hasAclProtection = $rawContent -match 'SetAccessRuleProtection\(\s*\$true\s*,\s*\$false\s*\)'
        $hasAdminSid = $rawContent -match 'S-1-5-32-544'
        $hasCurrentUser = $rawContent -match 'WindowsIdentity.*GetCurrent\(\)'

        if (-not $hasBackupRef) {
            $issues.Add("Script de remediacion no referencia archivo de respaldo 'backup_...'.")
        }
        if (-not $hasAclProtection) {
            $issues.Add("Falta restriccion de herencia NTFS 'SetAccessRuleProtection(`$true, `$false)' para backups.")
        }
        if (-not $hasAdminSid) {
            $issues.Add("Falta SID 'S-1-5-32-544' (BUILTIN\\Administrators) en ACL del backup.")
        }
        if (-not $hasCurrentUser) {
            $issues.Add("Falta identidad del usuario ejecutor actual (WindowsIdentity::GetCurrent()) en ACL del backup.")
        }
    }

    # 6. Nota obligatoria AD-001 (AES solo endurece TGS y no elimina Kerberoasting)
    if ($leaf -match '^remediate_AD-001\.ps1$') {
        $hasAes = $rawContent -match 'AES'
        $hasNoElimina = $rawContent -match '(?i)no\s+(elimina|previene)'
        $hasFinalFix = $rawContent -match '(?i)(25\s*caracteres|gMSA|remoci[oó]n\s+del\s+SPN|quitar\s+el\s+SPN)'
        if (-not ($hasAes -and $hasNoElimina -and $hasFinalFix)) {
            $issues.Add("remediate_AD-001.ps1 debe explicitar que AES no elimina Kerberoasting y mencionar remediacion definitiva (>25 caracteres, gMSA o remocion del SPN).")
        }
    }

    return [PSCustomObject]@{
        File   = $resolved
        Passed = ($issues.Count -eq 0)
        Issues = $issues.ToArray()
    }
}

$targetResolved = (Resolve-Path -LiteralPath $Path).Path
$allErrors = New-Object System.Collections.Generic.List[string]

if (Test-Path -LiteralPath $targetResolved -PathType Leaf) {
    $res = Test-PsScriptAst -FilePath $targetResolved -SkipBackupAcl:$SkipBackupAclCheck
    if (-not $res.Passed) {
        foreach ($iss in $res.Issues) {
            $allErrors.Add("$($res.File): $iss")
        }
    }
}
else {
    $psFiles = @(Get-ChildItem -LiteralPath $targetResolved -Filter '*.ps1' -File | Sort-Object Name)
    if ($psFiles.Count -eq 0) {
        $allErrors.Add("No se encontraron archivos .ps1 en '$targetResolved'.")
    }

    foreach ($f in $psFiles) {
        $res = Test-PsScriptAst -FilePath $f.FullName -SkipBackupAcl:$SkipBackupAclCheck
        if (-not $res.Passed) {
            foreach ($iss in $res.Issues) {
                $allErrors.Add("$($f.Name): $iss")
            }
        }
    }

    # Verificar emparejamiento remediate_<RULE_ID>.ps1 <-> rollback_<RULE_ID>.ps1
    $remediateIds = @{}
    $rollbackIds = @{}
    foreach ($f in $psFiles) {
        if ($f.Name -match '^remediate_(AD-\d{3})\.ps1$') {
            $remediateIds[$Matches[1]] = $f.Name
        }
        elseif ($f.Name -match '^rollback_(AD-\d{3})\.ps1$') {
            $rollbackIds[$Matches[1]] = $f.Name
        }
    }

    foreach ($rid in $remediateIds.Keys) {
        if (-not $rollbackIds.ContainsKey($rid)) {
            $allErrors.Add("Falta script de rollback emparejado para '$($remediateIds[$rid])' (esperado rollback_${rid}.ps1).")
        }
    }
    foreach ($rid in $rollbackIds.Keys) {
        if (-not $remediateIds.ContainsKey($rid)) {
            $allErrors.Add("Falta script de remediacion emparejado para '$($rollbackIds[$rid])' (esperado remediate_${rid}.ps1).")
        }
    }

    # Verificar manifest.sha256
    $manifestPath = Join-Path $targetResolved 'manifest.sha256'
    if (-not $SkipManifest) {
        if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
            $manifestLines = Get-Content -LiteralPath $manifestPath -Encoding UTF8 | Where-Object { $_ -and $_.Trim() -ne '' }
            $manifestEntries = @{}
            foreach ($line in $manifestLines) {
                if ($line.Trim() -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                    $hash = $Matches[1].ToLowerInvariant()
                    $name = [System.IO.Path]::GetFileName($Matches[2].Trim())
                    $manifestEntries[$name] = $hash
                }
                else {
                    $allErrors.Add("Linea invalida en manifest.sha256: '$line'.")
                }
            }

            foreach ($f in $psFiles) {
                if (-not $manifestEntries.ContainsKey($f.Name)) {
                    $allErrors.Add("El archivo '$($f.Name)' no esta registrado en manifest.sha256.")
                }
                else {
                    $actualHash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
                    if ($actualHash -ne $manifestEntries[$f.Name]) {
                        $allErrors.Add("Hash SHA-256 no coincide para '$($f.Name)': esperado $($manifestEntries[$f.Name]), actual $actualHash.")
                    }
                }
            }

            foreach ($entryName in $manifestEntries.Keys) {
                $expectedFile = Join-Path $targetResolved $entryName
                if (-not (Test-Path -LiteralPath $expectedFile -PathType Leaf)) {
                    $allErrors.Add("manifest.sha256 referencia archivo inexistente: '$entryName'.")
                }
            }
        }
        elseif ($RequireManifest) {
            $allErrors.Add("Falta el archivo obligatorio manifest.sha256 en '$targetResolved'.")
        }
    }
}

if ($allErrors.Count -gt 0) {
    foreach ($e in $allErrors) {
        Write-Host "[FAIL] $e"
    }
    exit 1
}

Write-Host "[PASS] Validacion PS AST y seguridad exitosa: $targetResolved"
exit 0
