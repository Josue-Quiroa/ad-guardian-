<#
.SYNOPSIS
    Ejecutor E2E de ad-guardian (Fase 2) y suite de validacion de contratos/validadores.
.DESCRIPTION
    Ejecuta las auto-pruebas de los 3 validadores, valida los 4 fixtures contra
    contracts/schema.json y, en modo E2E completo, ejecuta ad-guardian-engine y
    ad-guardian-report sobre los 4 fixtures verificando golden_assertions.json,
    scripts PowerShell generados, manifest.sha256 y reportes HTML offline.
#>
[CmdletBinding()]
param(
    [string]$EnginePath,
    [string]$ReportPath,
    [string]$OutputDir,
    [switch]$ValidateOnly,
    [switch]$KeepArtifacts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$testsFixturesRoot = $PSScriptRoot
$repoRoot = Split-Path -Parent $testsFixturesRoot
$schemaPath = Join-Path $repoRoot 'contracts\schema.json'
$fixturesDir = Join-Path $testsFixturesRoot 'fixtures'
$goldenPath = Join-Path $testsFixturesRoot 'expected\golden_assertions.json'
$validatorsDir = Join-Path $testsFixturesRoot 'validators'

$validateSchemaPy = Join-Path $validatorsDir 'validate_schema.py'
$validatePsPs1 = Join-Path $validatorsDir 'validate_ps_scripts.ps1'
$validateHtmlPy = Join-Path $validatorsDir 'validate_html_report.py'
$testValidatorsPy = Join-Path $validatorsDir 'test_validators.py'

function Resolve-BinaryPath {
    param(
        [string]$ExplicitPath,
        [string]$BinaryName,
        [string[]]$CandidateRelativePaths
    )

    if ($ExplicitPath) {
        if (-not (Test-Path -LiteralPath $ExplicitPath -PathType Leaf)) {
            throw "No se encontro el binario especificado en '$ExplicitPath'."
        }
        return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }

    foreach ($rel in $CandidateRelativePaths) {
        $cand = Join-Path $repoRoot $rel
        if (Test-Path -LiteralPath $cand -PathType Leaf) {
            return (Resolve-Path -LiteralPath $cand).Path
        }
    }

    $inPath = Get-Command -Name $BinaryName -ErrorAction SilentlyContinue
    if ($inPath) {
        return $inPath.Source
    }

    return $null
}

function Assert-GoldenAssertions {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FixtureName,
        [Parameter(Mandatory = $true)]
        [psobject]$AuditResult,
        [Parameter(Mandatory = $true)]
        [psobject]$Expected
    )

    $summary = $AuditResult.summary
    $breakdown = $summary.score_breakdown

    if ($summary.risk_score -lt $Expected.risk_score_min -or $summary.risk_score -gt $Expected.risk_score_max) {
        throw "[$FixtureName] risk_score=$($summary.risk_score) fuera del rango esperado [$($Expected.risk_score_min)..$($Expected.risk_score_max)]."
    }
    if ($summary.risk_level -ne $Expected.risk_level) {
        throw "[$FixtureName] risk_level='$($summary.risk_level)' != esperado '$($Expected.risk_level)'."
    }
    if ($summary.coverage_confidence -ne $Expected.coverage_confidence) {
        throw "[$FixtureName] coverage_confidence='$($summary.coverage_confidence)' != esperado '$($Expected.coverage_confidence)'."
    }
    if ($breakdown.rules_passed -ne $Expected.rules_passed) {
        throw "[$FixtureName] rules_passed=$($breakdown.rules_passed) != esperado $($Expected.rules_passed)."
    }
    if ($breakdown.rules_failed -ne $Expected.rules_failed) {
        throw "[$FixtureName] rules_failed=$($breakdown.rules_failed) != esperado $($Expected.rules_failed)."
    }
    if ($breakdown.rules_indeterminate -ne $Expected.rules_indeterminate) {
        throw "[$FixtureName] rules_indeterminate=$($breakdown.rules_indeterminate) != esperado $($Expected.rules_indeterminate)."
    }

    $findingsById = @{}
    foreach ($f in $AuditResult.findings) {
        $findingsById[$f.rule_id] = $f
    }

    foreach ($prop in $Expected.expected_findings.PSObject.Properties) {
        $ruleId = $prop.Name
        $ruleExp = $prop.Value
        if (-not $findingsById.ContainsKey($ruleId)) {
            throw "[$FixtureName] Falta hallazgo para la regla '$ruleId'."
        }
        $actual = $findingsById[$ruleId]
        if ($actual.status -ne $ruleExp.status) {
            throw "[$FixtureName][$ruleId] status='$($actual.status)' != esperado '$($ruleExp.status)'."
        }
        if ($ruleExp.PSObject.Properties['severity'] -and ($actual.severity -ne $ruleExp.severity)) {
            throw "[$FixtureName][$ruleId] severity='$($actual.severity)' != esperado '$($ruleExp.severity)'."
        }
        if ($ruleExp.PSObject.Properties['affected_count'] -and ($actual.affected_count -ne $ruleExp.affected_count)) {
            throw "[$FixtureName][$ruleId] affected_count=$($actual.affected_count) != esperado $($ruleExp.affected_count)."
        }
        if ($ruleExp.PSObject.Properties['min_affected_count'] -and ($actual.affected_count -lt $ruleExp.min_affected_count)) {
            throw "[$FixtureName][$ruleId] affected_count=$($actual.affected_count) < minimo esperado $($ruleExp.min_affected_count)."
        }
    }
}

Write-Host '=== [1/3] Ejecutando auto-pruebas de los 3 validadores ==='
& python $testValidatorsPy
if ($LASTEXITCODE -ne 0) {
    throw "Fallaron las auto-pruebas de los validadores (exit $LASTEXITCODE)."
}

Write-Host '=== [2/3] Validando los 4 fixtures contra contracts/schema.json ==='
$fixtureFiles = @(Get-ChildItem -LiteralPath $fixturesDir -Filter '*.json' -File | Sort-Object Name)
$fixtureArgs = @($validateSchemaPy, '--schema', $schemaPath, '--expect-type', 'snapshot') + ($fixtureFiles | ForEach-Object { $_.FullName })
& python @fixtureArgs
if ($LASTEXITCODE -ne 0) {
    throw "Fallo la validacion de esquema para los fixtures (exit $LASTEXITCODE)."
}

if ($ValidateOnly) {
    Write-Host '[PASS] Modo -ValidateOnly completado con exito.'
    exit 0
}

Write-Host '=== [3/3] Ejecutando pipeline E2E completo (rules-engine -> reporting -> validadores) ==='
$engineExe = Resolve-BinaryPath -ExplicitPath $EnginePath -BinaryName 'ad-guardian-engine' -CandidateRelativePaths @(
    'target\release\ad-guardian-engine.exe',
    'target\debug\ad-guardian-engine.exe',
    'target\rules-engine\release\ad-guardian-engine.exe',
    'target\rules-engine\debug\ad-guardian-engine.exe'
)
$reportExe = Resolve-BinaryPath -ExplicitPath $ReportPath -BinaryName 'ad-guardian-report' -CandidateRelativePaths @(
    'target\release\ad-guardian-report.exe',
    'target\debug\ad-guardian-report.exe',
    'target\reporting\release\ad-guardian-report.exe',
    'target\reporting\debug\ad-guardian-report.exe'
)

if (-not $engineExe) {
    throw 'No se encontro ad-guardian-engine.exe. Compile en Fase 2 o pase -EnginePath (o use -ValidateOnly).'
}
if (-not $reportExe) {
    throw 'No se encontro ad-guardian-report.exe. Compile en Fase 2 o pase -ReportPath (o use -ValidateOnly).'
}

$golden = Get-Content -LiteralPath $goldenPath -Raw -Encoding UTF8 | ConvertFrom-Json

$createdTempDir = $false
if (-not $OutputDir) {
    $OutputDir = Join-Path ([System.IO.Path]::GetTempPath()) ("adg-e2e-" + [Guid]::NewGuid().ToString('N'))
    $createdTempDir = $true
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# PNG valido 1x1 para probar --logo-path sin dependencias externas
$logoPngPath = Join-Path $OutputDir 'test_logo.png'
$pngBytes = [Convert]::FromBase64String('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=')
[System.IO.File]::WriteAllBytes($logoPngPath, $pngBytes)

try {
    foreach ($fx in $fixtureFiles) {
        $fxName = $fx.Name
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($fxName)
        $fxOutDir = Join-Path $OutputDir $baseName
        $remDir = Join-Path $fxOutDir 'remediation'
        $auditJson = Join-Path $fxOutDir 'audit_result.json'
        $reportHtml = Join-Path $fxOutDir 'report.html'

        New-Item -ItemType Directory -Path $remDir -Force | Out-Null
        Write-Host "--- E2E Fixture: $fxName ---"

        & $engineExe --input $fx.FullName --output $auditJson --remediation-dir $remDir
        if ($LASTEXITCODE -ne 0) {
            throw "ad-guardian-engine fallo para '$fxName' (exit $LASTEXITCODE)."
        }

        & python $validateSchemaPy --schema $schemaPath --expect-type audit_result $auditJson
        if ($LASTEXITCODE -ne 0) {
            throw "AuditResult de '$fxName' no cumple contracts/schema.json."
        }

        $auditObj = Get-Content -LiteralPath $auditJson -Raw -Encoding UTF8 | ConvertFrom-Json
        $expectedObj = $golden.fixtures.$fxName
        if (-not $expectedObj) {
            throw "No hay entrada en golden_assertions.json para '$fxName'."
        }

        Assert-GoldenAssertions -FixtureName $fxName -AuditResult $auditObj -Expected $expectedObj

        $generatedPs = @(Get-ChildItem -LiteralPath $remDir -Filter '*.ps1' -File -ErrorAction SilentlyContinue)
        if ($expectedObj.expect_remediation_scripts) {
            if ($generatedPs.Count -eq 0) {
                throw "[$fxName] Se esperaban scripts de remediacion en '$remDir' y no se genero ninguno."
            }
            & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $validatePsPs1 -Path $remDir -RequireManifest
            if ($LASTEXITCODE -ne 0) {
                throw "[$fxName] Fallo validate_ps_scripts.ps1 sobre '$remDir'."
            }
        }

        & $reportExe --input $auditJson --output $reportHtml --client-name 'Cliente <script>alert(1)</script>' --msp-name 'MSP Segura & Co' --logo-path $logoPngPath
        if ($LASTEXITCODE -ne 0) {
            throw "ad-guardian-report fallo para '$fxName' (exit $LASTEXITCODE)."
        }

        $htmlArgs = @(
            $validateHtmlPy,
            $reportHtml,
            '--expect-logo',
            '--forbidden-raw', '<script>alert(1)</script>',
            '--expected-escaped', '&lt;script&gt;alert(1)&lt;/script&gt;'
        )
        if ($expectedObj.PSObject.Properties['forbidden_raw_html_substrings']) {
            foreach ($s in $expectedObj.forbidden_raw_html_substrings) {
                $htmlArgs += @('--forbidden-raw', $s)
            }
        }
        if ($expectedObj.PSObject.Properties['expected_escaped_html_substrings']) {
            foreach ($s in $expectedObj.expected_escaped_html_substrings) {
                $htmlArgs += @('--expected-escaped', $s)
            }
        }

        & python @htmlArgs
        if ($LASTEXITCODE -ne 0) {
            throw "[$fxName] Fallo validate_html_report.py sobre '$reportHtml'."
        }

        Write-Host "[PASS] E2E completo para $fxName (score=$($auditObj.summary.risk_score), level=$($auditObj.summary.risk_level), coverage=$($auditObj.summary.coverage_confidence))."
    }
}
finally {
    if ($createdTempDir -and (-not $KeepArtifacts) -and (Test-Path -LiteralPath $OutputDir)) {
        Remove-Item -LiteralPath $OutputDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host '[PASS] Suite E2E ad-guardian completada al 100%.'
exit 0
