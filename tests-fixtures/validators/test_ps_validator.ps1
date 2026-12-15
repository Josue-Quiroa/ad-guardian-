<#
.SYNOPSIS
    Auto-pruebas positivas y negativas para validate_ps_scripts.ps1 (PowerShell 5.1+).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$validatorPath = Join-Path $PSScriptRoot 'validate_ps_scripts.ps1'
if (-not (Test-Path -LiteralPath $validatorPath -PathType Leaf)) {
    throw "No se encontro el validador en $validatorPath"
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("adg-ps-selftest-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

$passed = 0
$failed = 0

function Invoke-ValidatorExpect {
    param(
        [string]$Name,
        [string]$TargetPath,
        [bool]$ExpectPass,
        [switch]$RequireManifest
    )

    $psArgs = @(
        '-NoProfile',
        '-ExecutionPolicy', 'Bypass',
        '-File', $validatorPath,
        '-Path', $TargetPath
    )
    if ($RequireManifest) {
        $psArgs += '-RequireManifest'
    }

    $output = & powershell.exe @psArgs 2>&1
    $exitCode = $LASTEXITCODE
    $actualPass = ($exitCode -eq 0)

    if ($actualPass -eq $ExpectPass) {
        $script:passed++
        Write-Host "[OK] $Name (esperado=$ExpectPass, actual=$actualPass)"
    }
    else {
        $script:failed++
        Write-Host "[ERROR] $Name (esperado=$ExpectPass, actual=$actualPass)"
        $output | ForEach-Object { Write-Host "        $_" }
    }
}

try {
    $validRemediateAd001 = @'
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$TargetSamAccountName = 'svc_xss''; Start-Process calc.exe; #'
)
Set-StrictMode -Version Latest
# NOTA: Habilitar AES (0x18) solo endurece el cifrado del TGS y NO elimina Kerberoasting
# si la contraseña es débil; remediación definitiva: contraseña >25 caracteres, gMSA o remoción del SPN.
$backupDir = '.\backups'
$backupFile = Join-Path $backupDir 'backup_AD-001_test.json'
$acl = New-Object System.Security.AccessControl.FileSecurity
$acl.SetAccessRuleProtection($true, $false)
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$rule1 = New-Object System.Security.AccessControl.FileSystemAccessRule($currentUser, 'FullControl', 'Allow')
$rule2 = New-Object System.Security.AccessControl.FileSystemAccessRule($adminSid, 'FullControl', 'Allow')
$acl.AddAccessRule($rule1)
$acl.AddAccessRule($rule2)
$payload = @{ rule = 'AD-001' } | ConvertTo-Json
if ($PSCmdlet.ShouldProcess($TargetSamAccountName, 'Harden AES')) {
    Write-Output "AES endurecido (no elimina Kerberoasting si la contraseña es débil)"
}
'@

    $validRollbackAd001 = @'
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$BackupPath
)
Set-StrictMode -Version Latest
if ($PSCmdlet.ShouldProcess($BackupPath, 'Rollback AD-001')) {
    Write-Output 'Rollback ejecutado'
}
'@

    # Caso positivo: par remediate + rollback + manifest.sha256 validos
    $posDir = Join-Path $tempRoot 'positive_dir'
    New-Item -ItemType Directory -Path $posDir -Force | Out-Null
    $pRem = Join-Path $posDir 'remediate_AD-001.ps1'
    $pRol = Join-Path $posDir 'rollback_AD-001.ps1'
    [System.IO.File]::WriteAllText($pRem, $validRemediateAd001, (New-Object System.Text.UTF8Encoding $false))
    [System.IO.File]::WriteAllText($pRol, $validRollbackAd001, (New-Object System.Text.UTF8Encoding $false))
    $hRem = (Get-FileHash -LiteralPath $pRem -Algorithm SHA256).Hash.ToLowerInvariant()
    $hRol = (Get-FileHash -LiteralPath $pRol -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifest = "$hRem  remediate_AD-001.ps1`n$hRol  rollback_AD-001.ps1`n"
    [System.IO.File]::WriteAllText((Join-Path $posDir 'manifest.sha256'), $manifest, (New-Object System.Text.UTF8Encoding $false))

    Invoke-ValidatorExpect -Name 'PS Positive: valid AD-001 pair + manifest' -TargetPath $posDir -ExpectPass $true -RequireManifest

    # Negativo 1: RSAT Get-ADUser
    $negRsat = Join-Path $tempRoot 'neg_rsat.ps1'
    $cRsat = $validRollbackAd001 + "`nGet-ADUser -Filter *`n"
    [System.IO.File]::WriteAllText($negRsat, $cRsat, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: RSAT Get-ADUser fails' -TargetPath $negRsat -ExpectPass $false

    # Negativo 2: Import-Module ActiveDirectory
    $negMod = Join-Path $tempRoot 'neg_import_ad.ps1'
    $cMod = "Import-Module ActiveDirectory`n" + $validRollbackAd001
    [System.IO.File]::WriteAllText($negMod, $cMod, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: Import-Module ActiveDirectory fails' -TargetPath $negMod -ExpectPass $false

    # Negativo 3: Falta SupportsShouldProcess
    $negShould = Join-Path $tempRoot 'neg_no_shouldprocess.ps1'
    $cShould = @'
param([string]$Target = 'test')
Write-Output $Target
'@
    [System.IO.File]::WriteAllText($negShould, $cShould, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: missing SupportsShouldProcess fails' -TargetPath $negShould -ExpectPass $false

    # Negativo 4a: Inyeccion PowerShell valida sintacticamente (comilla sin escapar + comentario #)
    $negInjection = Join-Path $tempRoot 'neg_cmd_injection.ps1'
    $cInjection = @'
[CmdletBinding(SupportsShouldProcess = $true)]
param()
$user = 'svc_xss'; Start-Process calc.exe; #'
'@
    [System.IO.File]::WriteAllText($negInjection, $cInjection, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: command injection payload fails' -TargetPath $negInjection -ExpectPass $false

    # Negativo 4b: Error de sintaxis PS (comilla sin cerrar)
    $negSyntax = Join-Path $tempRoot 'neg_syntax_error.ps1'
    $cSyntax = @'
[CmdletBinding(SupportsShouldProcess = $true)]
param()
$user = 'svc_xss'; Write-Output 'unclosed
'@
    [System.IO.File]::WriteAllText($negSyntax, $cSyntax, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: PS syntax error fails' -TargetPath $negSyntax -ExpectPass $false

    # Negativo 5: SID invalido embebido
    $negSid = Join-Path $tempRoot 'neg_bad_sid.ps1'
    $cSid = $validRollbackAd001 + "`n`$TrusteeSid = 'S-1-5-INVALID'`n"
    [System.IO.File]::WriteAllText($negSid, $cSid, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: bad SID fails' -TargetPath $negSid -ExpectPass $false

    # Negativo 6: Remediate sin restriccion de ACL NTFS en backups
    $negAclDir = Join-Path $tempRoot 'neg_no_acl'
    New-Item -ItemType Directory -Path $negAclDir -Force | Out-Null
    $negAclFile = Join-Path $negAclDir 'remediate_AD-002.ps1'
    $cNoAcl = @'
[CmdletBinding(SupportsShouldProcess = $true)]
param()
$b = @{ rule = 'AD-002' } | ConvertTo-Json
Set-Content -Path '.\backups\backup_AD-002.json' -Value $b
'@
    [System.IO.File]::WriteAllText($negAclFile, $cNoAcl, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: missing backup NTFS ACL fails' -TargetPath $negAclFile -ExpectPass $false

    # Negativo 7: AD-001 sin nota AES
    $negAd001Dir = Join-Path $tempRoot 'neg_ad001_caveat'
    New-Item -ItemType Directory -Path $negAd001Dir -Force | Out-Null
    $negAd001File = Join-Path $negAd001Dir 'remediate_AD-001.ps1'
    $cNoCaveat = $validRemediateAd001 -replace 'NO elimina Kerberoasting', 'resuelve el problema' -replace 'no elimina Kerberoasting', 'resuelve todo'
    [System.IO.File]::WriteAllText($negAd001File, $cNoCaveat, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: AD-001 missing AES caveat fails' -TargetPath $negAd001File -ExpectPass $false

    # Negativo 8: Hash SHA-256 corrupto en manifest.sha256
    $negHashDir = Join-Path $tempRoot 'neg_bad_hash'
    Copy-Item -LiteralPath $posDir -Destination $negHashDir -Recurse -Force
    $badHash = ('0' * 64) + "  remediate_AD-001.ps1`n$hRol  rollback_AD-001.ps1`n"
    [System.IO.File]::WriteAllText((Join-Path $negHashDir 'manifest.sha256'), $badHash, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: manifest.sha256 mismatch fails' -TargetPath $negHashDir -ExpectPass $false -RequireManifest

    # Negativo 9: Rollback faltante (sin par)
    $negUnpairedDir = Join-Path $tempRoot 'neg_unpaired'
    New-Item -ItemType Directory -Path $negUnpairedDir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $negUnpairedDir 'remediate_AD-001.ps1'), $validRemediateAd001, (New-Object System.Text.UTF8Encoding $false))
    Invoke-ValidatorExpect -Name 'PS Negative: missing paired rollback fails' -TargetPath $negUnpairedDir -ExpectPass $false
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Resumen PS self-tests: $passed passed, $failed failed."
if ($failed -gt 0) {
    exit 1
}
exit 0
