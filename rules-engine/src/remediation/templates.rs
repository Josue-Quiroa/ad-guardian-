//! Plantillas PowerShell 5.1 Zero-Trust (sin RSAT) para remediación y rollback.

use crate::model::{Language, RuleId};
use crate::rules::{
    AclTarget, DcTarget, DelegationTarget, RemediationContext, RemediationSeed, StaleUserTarget,
    UserTarget,
};
use crate::EngineError;

use super::{ps_single_quoted_literal, validate_guid, validate_sid};

/// Renderiza el par `(remediate_<RULE_ID>.ps1, rollback_<RULE_ID>.ps1)` para un hallazgo fallido.
pub fn render_rule_scripts(
    seed: &RemediationSeed,
    language: Language,
) -> Result<(String, String), EngineError> {
    match &seed.context {
        RemediationContext::Ad001 { targets } => render_ad001(targets, language),
        RemediationContext::Ad002 { targets } => render_ad002(targets, language),
        RemediationContext::Ad003 { dcs } => render_ad003(dcs, language),
        RemediationContext::Ad004 { dcs } => render_ad004(dcs, language),
        RemediationContext::Ad005 { targets } => render_ad005(targets, language),
        RemediationContext::Ad006 { targets } => render_ad006(targets, language),
        RemediationContext::Ad007 {
            domain_dn,
            pdc_emulator,
            min_pwd_length,
            lockout_threshold,
            machine_account_quota,
        } => render_ad007(
            domain_dn,
            pdc_emulator.as_deref(),
            *min_pwd_length,
            *lockout_threshold,
            *machine_account_quota,
            language,
        ),
        RemediationContext::Ad008 { aces } => render_ad008(aces, language),
    }
}

fn ps_backup_helper(rule_id: RuleId, language: Language) -> String {
    let rule = rule_id.as_str();
    let msg_created = match language {
        Language::Es => "Respaldo seguro creado con ACL NTFS restringida (usuario actual + S-1-5-32-544):",
        Language::En => "Secure backup created with restricted NTFS ACL (current user + S-1-5-32-544):",
    };
    format!(
        r#"function New-SecureBackupFile {{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Payload,
        [Parameter(Mandatory = $true)]
        [string]$BackupDirectory
    )

    if (-not (Test-Path -LiteralPath $BackupDirectory)) {{
        $null = New-Item -Path $BackupDirectory -ItemType Directory -Force
    }}

    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
    $fileName = 'backup_{rule}_' + $timestamp + '.json'
    $backupPath = Join-Path -Path $BackupDirectory -ChildPath $fileName

    $jsonContent = $Payload | ConvertTo-Json -Depth 10
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($backupPath, $jsonContent, $utf8NoBom)

    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)

    $currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $adminsSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')

    $userRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $currentUserSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )
    $adminsRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $adminsSid,
        [System.Security.AccessControl.FileSystemRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow
    )

    $acl.AddAccessRule($userRule)
    $acl.AddAccessRule($adminsRule)
    [System.IO.File]::SetAccessControl($backupPath, $acl)

    Write-Host ('{msg_created} ' + $backupPath) -ForegroundColor Cyan
    return $backupPath
}}

function Find-AdEntryBySid {{
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ObjectSid
    )

    if ($ObjectSid -notmatch '^S-1-\d+(-\d+)+$') {{
        throw ('SID inválido: ' + $ObjectSid)
    }}

    $entry = New-Object System.DirectoryServices.DirectoryEntry(('LDAP://<SID=' + $ObjectSid + '>'))
    $null = $entry.NativeObject
    return $entry
}}"#
    )
}

fn ps_header(rule_id: RuleId, description_es: &str, description_en: &str, language: Language) -> String {
    let desc = match language {
        Language::Es => description_es,
        Language::En => description_en,
    };
    format!(
        "<#\n.SYNOPSIS\n  ad-guardian - {rule}: {desc}\n.NOTES\n  Solo .NET / ADSI / CIM nativo (sin RSAT). Soporta -WhatIf y -Confirm.\n#>\n#Requires -Version 5.1\n",
        rule = rule_id.as_str()
    )
}

fn format_user_targets_array(targets: &[UserTarget]) -> Result<String, EngineError> {
    let mut items = Vec::new();
    for t in targets {
        validate_sid(&t.object_sid)?;
        let Ok(sam_lit) = ps_single_quoted_literal(&t.sam_account_name) else {
            continue;
        };
        let Ok(dn_lit) = ps_single_quoted_literal(&t.distinguished_name) else {
            continue;
        };
        let sid_lit = ps_single_quoted_literal(&t.object_sid)?;
        items.push(format!(
            "    @{{ SamAccountName = {sam_lit}; DistinguishedName = {dn_lit}; ObjectSid = {sid_lit} }}"
        ));
    }
    if items.is_empty() {
        Ok("@()".to_string())
    } else {
        Ok(format!("@(\n{}\n)", items.join(",\n")))
    }
}

fn render_ad001(targets: &[UserTarget], language: Language) -> Result<(String, String), EngineError> {
    let targets_ps = format_user_targets_array(targets)?;
    let backup_helper = ps_backup_helper(RuleId::Ad001, language);

    let caveat_msg = match language {
        Language::Es => "ADVERTENCIA CRÍTICA AD-001: -Mode HardenEncryption habilita AES (0x18) sin romper servicios, pero habilitar AES SOLO endurece el cifrado del TGS y NO elimina Kerberoasting si la contraseña es débil. Remediación definitiva: contraseña aleatoria >25 caracteres, migración a gMSA o remoción del SPN con -Mode ClearSpn -ConfirmClearSpn -TargetSamAccountName.",
        Language::En => "CRITICAL CAVEAT AD-001: -Mode HardenEncryption enables AES (0x18) safely without breaking services, but enabling AES ONLY hardens TGS encryption and does NOT eliminate Kerberoasting if the password is weak. Definitive remediation: random password >25 characters, gMSA migration, or SPN removal via -Mode ClearSpn -ConfirmClearSpn -TargetSamAccountName.",
    };

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('HardenEncryption', 'ClearSpn')]
    [string]$Mode = 'HardenEncryption',

    [switch]$ConfirmClearSpn,

    [string]$TargetSamAccountName,

    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

$targets = {targets_ps}

Write-Warning '{caveat_msg}'

if ($Mode -eq 'ClearSpn') {{
    if (-not $ConfirmClearSpn -or [string]::IsNullOrWhiteSpace($TargetSamAccountName)) {{
        throw 'Para eliminar SPNs debe especificar explícitamente -ConfirmClearSpn y -TargetSamAccountName.'
    }}
    $targets = @($targets | Where-Object {{ $_.SamAccountName -eq $TargetSamAccountName }})
    if ($targets.Count -eq 0) {{
        throw ('La cuenta especificada no está en la lista de objetivos AD-001: ' + $TargetSamAccountName)
    }}
}} elseif (-not [string]::IsNullOrWhiteSpace($TargetSamAccountName)) {{
    $targets = @($targets | Where-Object {{ $_.SamAccountName -eq $TargetSamAccountName }})
}}

$backupItems = New-Object System.Collections.ArrayList

foreach ($t in $targets) {{
    $entry = Find-AdEntryBySid -ObjectSid $t.ObjectSid
    try {{
        $currentEnc = $null
        if ($entry.Properties.Contains('msDS-SupportedEncryptionTypes') -and $entry.Properties['msDS-SupportedEncryptionTypes'].Count -gt 0) {{
            $currentEnc = [int]$entry.Properties['msDS-SupportedEncryptionTypes'][0]
        }}
        $currentSpns = @()
        if ($entry.Properties.Contains('servicePrincipalName')) {{
            foreach ($s in $entry.Properties['servicePrincipalName']) {{
                $currentSpns += [string]$s
            }}
        }}

        if ($Mode -eq 'HardenEncryption') {{
            $desiredEnc = if ($null -eq $currentEnc) {{ 24 }} else {{ $currentEnc -bor 24 }}
            if ($null -ne $currentEnc -and (($currentEnc -band 24) -eq 24)) {{
                Write-Host ('[OK] ' + $t.SamAccountName + ' ya tiene habilitado AES (0x18). Sin cambios.') -ForegroundColor Green
                continue
            }}

            $null = $backupItems.Add([ordered]@{{
                ObjectSid = $t.ObjectSid
                SamAccountName = $t.SamAccountName
                DistinguishedName = $t.DistinguishedName
                PreviousSupportedEncryptionTypes = $currentEnc
                PreviousServicePrincipalNames = @($currentSpns)
            }})

            if ($PSCmdlet.ShouldProcess($t.DistinguishedName, ('Habilitar AES (0x18) en msDS-SupportedEncryptionTypes -> ' + $desiredEnc))) {{
                $entry.Properties['msDS-SupportedEncryptionTypes'].Value = $desiredEnc
                $entry.CommitChanges()
                Write-Host ('[APLICADO] AES (0x18) habilitado en ' + $t.SamAccountName + '. Recuerde: esto NO elimina Kerberoasting si la contraseña es débil.') -ForegroundColor Yellow
            }}
        }} elseif ($Mode -eq 'ClearSpn') {{
            if ($currentSpns.Count -eq 0) {{
                Write-Host ('[OK] ' + $t.SamAccountName + ' ya no posee SPNs.') -ForegroundColor Green
                continue
            }}

            $null = $backupItems.Add([ordered]@{{
                ObjectSid = $t.ObjectSid
                SamAccountName = $t.SamAccountName
                DistinguishedName = $t.DistinguishedName
                PreviousSupportedEncryptionTypes = $currentEnc
                PreviousServicePrincipalNames = @($currentSpns)
            }})

            if ($PSCmdlet.ShouldProcess($t.DistinguishedName, 'Eliminar todos los servicePrincipalName (SPN)')) {{
                $entry.Properties['servicePrincipalName'].Clear()
                $entry.CommitChanges()
                Write-Host ('[APLICADO] SPNs eliminados en ' + $t.SamAccountName) -ForegroundColor Yellow
            }}
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-001'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        mode = $Mode
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad001,
            "Remediación de cuentas Kerberoastables (-Mode HardenEncryption seguro por defecto)",
            "Remediation for Kerberoastable accounts (-Mode HardenEncryption safe default)",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-001') {{
    throw ('El respaldo no corresponde a AD-001: ' + $backup.rule_id)
}}

foreach ($item in $backup.items) {{
    $entry = Find-AdEntryBySid -ObjectSid $item.ObjectSid
    try {{
        if ($PSCmdlet.ShouldProcess($item.DistinguishedName, 'Restaurar msDS-SupportedEncryptionTypes y servicePrincipalName')) {{
            if ($null -eq $item.PreviousSupportedEncryptionTypes) {{
                if ($entry.Properties.Contains('msDS-SupportedEncryptionTypes')) {{
                    $entry.Properties['msDS-SupportedEncryptionTypes'].Clear()
                }}
            }} else {{
                $entry.Properties['msDS-SupportedEncryptionTypes'].Value = [int]$item.PreviousSupportedEncryptionTypes
            }}

            $entry.Properties['servicePrincipalName'].Clear()
            foreach ($spn in @($item.PreviousServicePrincipalNames)) {{
                if (-not [string]::IsNullOrWhiteSpace([string]$spn)) {{
                    $null = $entry.Properties['servicePrincipalName'].Add([string]$spn)
                }}
            }}
            $entry.CommitChanges()
            Write-Host ('[ROLLBACK OK] Restaurado ' + $item.SamAccountName) -ForegroundColor Green
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad001,
            "Rollback de cuentas Kerberoastables desde respaldo JSON",
            "Rollback for Kerberoastable accounts from JSON backup",
            language
        )
    );

    Ok((remediate, rollback))
}

fn render_ad002(targets: &[UserTarget], language: Language) -> Result<(String, String), EngineError> {
    let targets_ps = format_user_targets_array(targets)?;
    let backup_helper = ps_backup_helper(RuleId::Ad002, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

$DONT_REQ_PREAUTH = 0x400000
$targets = {targets_ps}
$backupItems = New-Object System.Collections.ArrayList

foreach ($t in $targets) {{
    $entry = Find-AdEntryBySid -ObjectSid $t.ObjectSid
    try {{
        $uac = [int]$entry.Properties['userAccountControl'][0]
        if (($uac -band $DONT_REQ_PREAUTH) -eq 0) {{
            Write-Host ('[OK] ' + $t.SamAccountName + ' ya exige pre-autenticación Kerberos.') -ForegroundColor Green
            continue
        }}

        $null = $backupItems.Add([ordered]@{{
            ObjectSid = $t.ObjectSid
            SamAccountName = $t.SamAccountName
            DistinguishedName = $t.DistinguishedName
            PreviousUserAccountControl = $uac
            HadDontReqPreauth = $true
        }})

        $newUac = $uac -band (-bnot $DONT_REQ_PREAUTH)
        if ($PSCmdlet.ShouldProcess($t.DistinguishedName, 'Limpiar bit DONT_REQ_PREAUTH (0x400000)')) {{
            $entry.Properties['userAccountControl'].Value = $newUac
            $entry.CommitChanges()
            Write-Host ('[APLICADO] Pre-autenticación Kerberos habilitada en ' + $t.SamAccountName) -ForegroundColor Yellow
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-002'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad002,
            "Habilita pre-autenticación Kerberos limpiando DONT_REQ_PREAUTH (0x400000)",
            "Enables Kerberos pre-authentication by clearing DONT_REQ_PREAUTH (0x400000)",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-002') {{
    throw ('El respaldo no corresponde a AD-002: ' + $backup.rule_id)
}}

$DONT_REQ_PREAUTH = 0x400000

foreach ($item in $backup.items) {{
    $entry = Find-AdEntryBySid -ObjectSid $item.ObjectSid
    try {{
        $currentUac = [int]$entry.Properties['userAccountControl'][0]
        $restoredUac = if ([bool]$item.HadDontReqPreauth) {{
            $currentUac -bor $DONT_REQ_PREAUTH
        }} else {{
            $currentUac -band (-bnot $DONT_REQ_PREAUTH)
        }}

        if ($PSCmdlet.ShouldProcess($item.DistinguishedName, 'Restaurar bit DONT_REQ_PREAUTH (0x400000)')) {{
            $entry.Properties['userAccountControl'].Value = $restoredUac
            $entry.CommitChanges()
            Write-Host ('[ROLLBACK OK] Restaurado bit 0x400000 en ' + $item.SamAccountName) -ForegroundColor Green
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad002,
            "Rollback quirúrgico del bit DONT_REQ_PREAUTH (0x400000)",
            "Surgical rollback of DONT_REQ_PREAUTH bit (0x400000)",
            language
        )
    );

    Ok((remediate, rollback))
}

fn format_dc_targets_array(dcs: &[DcTarget]) -> Result<String, EngineError> {
    let mut items = Vec::new();
    for dc in dcs {
        validate_sid(&dc.object_sid)?;
        let Ok(host_lit) = ps_single_quoted_literal(&dc.hostname) else {
            continue;
        };
        let Ok(sam_lit) = ps_single_quoted_literal(&dc.sam_account_name) else {
            continue;
        };
        let sid_lit = ps_single_quoted_literal(&dc.object_sid)?;
        items.push(format!(
            "    @{{ Hostname = {host_lit}; SamAccountName = {sam_lit}; ObjectSid = {sid_lit}; SmbNeedsFix = {}; LdapNeedsFix = {} }}",
            if dc.smb_not_required { "$true" } else { "$false" },
            if dc.ldap_not_required { "$true" } else { "$false" },
        ));
    }
    if items.is_empty() {
        Ok("@()".to_string())
    } else {
        Ok(format!("@(\n{}\n)", items.join(",\n")))
    }
}

fn render_ad003(dcs: &[DcTarget], language: Language) -> Result<(String, String), EngineError> {
    let dcs_ps = format_dc_targets_array(dcs)?;
    let backup_helper = ps_backup_helper(RuleId::Ad003, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('AuditEvents', 'Enforce')]
    [string]$Phase = 'AuditEvents',

    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

function Set-RemoteRegistryDword {{
    param(
        [string]$ComputerName,
        [string]$SubKeyPath,
        [string]$ValueName,
        [int]$DesiredValue
    )
    $baseKey = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
    try {{
        $subKey = $baseKey.OpenSubKey($SubKeyPath, $true)
        if ($null -eq $subKey) {{
            $subKey = $baseKey.CreateSubKey($SubKeyPath)
        }}
        try {{
            $prev = $subKey.GetValue($ValueName, $null)
            $subKey.SetValue($ValueName, $DesiredValue, [Microsoft.Win32.RegistryValueKind]::DWord)
            return $prev
        }} finally {{
            $subKey.Dispose()
        }}
    }} finally {{
        $baseKey.Dispose()
    }}
}}

function Get-RemoteRegistryDword {{
    param(
        [string]$ComputerName,
        [string]$SubKeyPath,
        [string]$ValueName
    )
    $baseKey = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $ComputerName)
    try {{
        $subKey = $baseKey.OpenSubKey($SubKeyPath, $false)
        if ($null -eq $subKey) {{ return $null }}
        try {{
            return $subKey.GetValue($ValueName, $null)
        }} finally {{
            $subKey.Dispose()
        }}
    }} finally {{
        $baseKey.Dispose()
    }}
}}

$dcs = {dcs_ps}
$backupItems = New-Object System.Collections.ArrayList

foreach ($dc in $dcs) {{
    $hostName = $dc.Hostname

    if ($Phase -eq 'AuditEvents') {{
        $diagPath = 'SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics'
        $prevDiag = Get-RemoteRegistryDword -ComputerName $hostName -SubKeyPath $diagPath -ValueName '16 LDAP Interface Events'
        if ($prevDiag -eq 2) {{
            Write-Host ('[OK] ' + $hostName + ' ya tiene habilitado 16 LDAP Interface Events = 2 (Event ID 2889).') -ForegroundColor Green
            continue
        }}

        $null = $backupItems.Add([ordered]@{{
            Hostname = $hostName
            SubKeyPath = $diagPath
            ValueName = '16 LDAP Interface Events'
            PreviousValue = $prevDiag
        }})

        if ($PSCmdlet.ShouldProcess($hostName, 'Habilitar Event ID 2889 (16 LDAP Interface Events = 2)')) {{
            $null = Set-RemoteRegistryDword -ComputerName $hostName -SubKeyPath $diagPath -ValueName '16 LDAP Interface Events' -DesiredValue 2
            Write-Host ('[AUDITORÍA] Habilitado Event ID 2889 en ' + $hostName + '. Supervise durante 7-14 días antes de usar -Phase Enforce.') -ForegroundColor Yellow
        }}
    }} elseif ($Phase -eq 'Enforce') {{
        if ($dc.SmbNeedsFix) {{
            $smbPath = 'SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
            $prevSmb = Get-RemoteRegistryDword -ComputerName $hostName -SubKeyPath $smbPath -ValueName 'RequireSecuritySignature'
            if ($prevSmb -eq 1) {{
                Write-Host ('[OK] ' + $hostName + ' ya tiene RequireSecuritySignature = 1.') -ForegroundColor Green
            }} else {{
                $null = $backupItems.Add([ordered]@{{
                    Hostname = $hostName
                    SubKeyPath = $smbPath
                    ValueName = 'RequireSecuritySignature'
                    PreviousValue = $prevSmb
                }})
                if ($PSCmdlet.ShouldProcess($hostName, 'Forzar firma SMB (RequireSecuritySignature = 1)')) {{
                    $null = Set-RemoteRegistryDword -ComputerName $hostName -SubKeyPath $smbPath -ValueName 'RequireSecuritySignature' -DesiredValue 1
                    Write-Host ('[APLICADO] Firma SMB exigida en ' + $hostName) -ForegroundColor Yellow
                }}
            }}
        }}

        if ($dc.LdapNeedsFix) {{
            $ldapPath = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
            $prevLdap = Get-RemoteRegistryDword -ComputerName $hostName -SubKeyPath $ldapPath -ValueName 'LDAPServerIntegrity'
            if ($prevLdap -eq 2) {{
                Write-Host ('[OK] ' + $hostName + ' ya tiene LDAPServerIntegrity = 2.') -ForegroundColor Green
            }} else {{
                $null = $backupItems.Add([ordered]@{{
                    Hostname = $hostName
                    SubKeyPath = $ldapPath
                    ValueName = 'LDAPServerIntegrity'
                    PreviousValue = $prevLdap
                }})
                if ($PSCmdlet.ShouldProcess($hostName, 'Forzar firma LDAP (LDAPServerIntegrity = 2)')) {{
                    $null = Set-RemoteRegistryDword -ComputerName $hostName -SubKeyPath $ldapPath -ValueName 'LDAPServerIntegrity' -DesiredValue 2
                    Write-Host ('[APLICADO] Firma LDAP exigida en ' + $hostName) -ForegroundColor Yellow
                }}
            }}
        }}
    }}
}}

Write-Host 'GUÍA GPO OBLIGATORIA: Consolide estos ajustes en Default Domain Controllers Policy -> Configuración del equipo > Directivas > Configuración de Windows > Configuración de seguridad > Directivas locales > Opciones de seguridad: "Servidor de red Microsoft: firmar comunicaciones digitalmente (siempre) = Habilitado" y "Controlador de dominio: requisitos de firma del servidor LDAP = Requerir firma".' -ForegroundColor Cyan

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-003'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        phase = $Phase
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad003,
            "Auditoría (Event ID 2889) y exigencia de firma SMB/LDAP en Domain Controllers",
            "Audit (Event ID 2889) and enforcement of SMB/LDAP signing on Domain Controllers",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-003') {{
    throw ('El respaldo no corresponde a AD-003: ' + $backup.rule_id)
}}

foreach ($item in $backup.items) {{
    if ($PSCmdlet.ShouldProcess($item.Hostname, ('Restaurar registro ' + $item.SubKeyPath + '\' + $item.ValueName))) {{
        $baseKey = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [string]$item.Hostname)
        try {{
            $subKey = $baseKey.OpenSubKey([string]$item.SubKeyPath, $true)
            if ($null -ne $subKey) {{
                try {{
                    if ($null -eq $item.PreviousValue) {{
                        $subKey.DeleteValue([string]$item.ValueName, $false)
                    }} else {{
                        $subKey.SetValue([string]$item.ValueName, [int]$item.PreviousValue, [Microsoft.Win32.RegistryValueKind]::DWord)
                    }}
                }} finally {{
                    $subKey.Dispose()
                }}
            }}
        }} finally {{
            $baseKey.Dispose()
        }}
        Write-Host ('[ROLLBACK OK] Restaurado ' + $item.ValueName + ' en ' + $item.Hostname) -ForegroundColor Green
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad003,
            "Rollback de valores de registro de firma SMB/LDAP en DCs",
            "Rollback of SMB/LDAP signing registry values on DCs",
            language
        )
    );

    Ok((remediate, rollback))
}

fn render_ad004(dcs: &[DcTarget], language: Language) -> Result<(String, String), EngineError> {
    let dcs_ps = format_dc_targets_array(dcs)?;
    let backup_helper = ps_backup_helper(RuleId::Ad004, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$Force,

    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

$dcs = {dcs_ps}
$backupItems = New-Object System.Collections.ArrayList

# Guardia pre-vuelo: consultar Win32_Printer (Shared=True) en todos los DCs afectados
foreach ($dc in $dcs) {{
    $hostName = $dc.Hostname
    $sharedPrinters = @(Get-CimInstance -ComputerName $hostName -ClassName Win32_Printer -Filter 'Shared = True' -ErrorAction Stop)
    if ($sharedPrinters.Count -gt 0 -and -not $Force) {{
        $names = ($sharedPrinters | ForEach-Object {{ $_.Name }}) -join ', '
        throw ('GUARDIA PRE-VUELO: El DC ' + $hostName + ' aloja impresoras compartidas (' + $names + '). Migre las impresoras antes de deshabilitar Spooler o ejecute con -Force.')
    }}
}}

foreach ($dc in $dcs) {{
    $hostName = $dc.Hostname
    $svc = Get-CimInstance -ComputerName $hostName -ClassName Win32_Service -Filter "Name = 'Spooler'" -ErrorAction Stop
    if ($null -eq $svc) {{
        Write-Warning ('No se encontró el servicio Spooler en ' + $hostName)
        continue
    }}

    if ($svc.State -eq 'Stopped' -and $svc.StartMode -eq 'Disabled') {{
        Write-Host ('[OK] Spooler en ' + $hostName + ' ya está detenido y deshabilitado.') -ForegroundColor Green
        continue
    }}

    $null = $backupItems.Add([ordered]@{{
        Hostname = $hostName
        PreviousState = [string]$svc.State
        PreviousStartMode = [string]$svc.StartMode
    }})

    if ($PSCmdlet.ShouldProcess($hostName, 'Detener y deshabilitar servicio Print Spooler (Spooler)')) {{
        if ($svc.State -eq 'Running') {{
            $resStop = Invoke-CimMethod -InputObject $svc -MethodName StopService
            if ($resStop.ReturnValue -ne 0 -and $resStop.ReturnValue -ne 5) {{
                throw ('Error deteniendo Spooler en ' + $hostName + '. Código CIM: ' + $resStop.ReturnValue)
            }}
        }}
        if ($svc.StartMode -ne 'Disabled') {{
            $resMode = Invoke-CimMethod -InputObject $svc -MethodName ChangeStartMode -Arguments @{{ StartMode = 'Disabled' }}
            if ($resMode.ReturnValue -ne 0) {{
                throw ('Error deshabilitando Spooler en ' + $hostName + '. Código CIM: ' + $resMode.ReturnValue)
            }}
        }}
        Write-Host ('[APLICADO] Spooler detenido y deshabilitado en ' + $hostName) -ForegroundColor Yellow
    }}
}}

Write-Host 'GUÍA GPO: Configure en Default Domain Controllers Policy -> Plantillas administrativas > Impresoras > "Permitir que el Administrador de trabajos de impresión acepte conexiones de cliente" = Deshabilitado.' -ForegroundColor Cyan

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-004'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad004,
            "Detiene y deshabilita Print Spooler en DCs con guardia previa Win32_Printer (Shared=True)",
            "Stops and disables Print Spooler on DCs with Win32_Printer (Shared=True) pre-flight guard",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-004') {{
    throw ('El respaldo no corresponde a AD-004: ' + $backup.rule_id)
}}

foreach ($item in $backup.items) {{
    if ($PSCmdlet.ShouldProcess($item.Hostname, ('Restaurar Spooler StartMode=' + $item.PreviousStartMode + ' State=' + $item.PreviousState))) {{
        $svc = Get-CimInstance -ComputerName ([string]$item.Hostname) -ClassName Win32_Service -Filter "Name = 'Spooler'" -ErrorAction Stop
        $targetStartMode = switch ([string]$item.PreviousStartMode) {{
            'Auto' {{ 'Automatic' }}
            default {{ [string]$item.PreviousStartMode }}
        }}
        $null = Invoke-CimMethod -InputObject $svc -MethodName ChangeStartMode -Arguments @{{ StartMode = $targetStartMode }}
        if ($item.PreviousState -eq 'Running') {{
            $null = Invoke-CimMethod -InputObject $svc -MethodName StartService
        }}
        Write-Host ('[ROLLBACK OK] Spooler restaurado en ' + $item.Hostname) -ForegroundColor Green
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad004,
            "Rollback de estado y StartMode de Print Spooler en DCs",
            "Rollback of Print Spooler service state and StartMode on DCs",
            language
        )
    );

    Ok((remediate, rollback))
}

fn render_ad005(targets: &[DelegationTarget], language: Language) -> Result<(String, String), EngineError> {
    let mut items = Vec::new();
    for t in targets {
        validate_sid(&t.object_sid)?;
        let Ok(sam_lit) = ps_single_quoted_literal(&t.sam_account_name) else {
            continue;
        };
        let Ok(dn_lit) = ps_single_quoted_literal(&t.distinguished_name) else {
            continue;
        };
        let sid_lit = ps_single_quoted_literal(&t.object_sid)?;
        let type_lit = ps_single_quoted_literal(&t.object_type)?;
        items.push(format!(
            "    @{{ SamAccountName = {sam_lit}; DistinguishedName = {dn_lit}; ObjectSid = {sid_lit}; ObjectType = {type_lit} }}"
        ));
    }
    let targets_ps = if items.is_empty() {
        "@()".to_string()
    } else {
        format!("@(\n{}\n)", items.join(",\n"))
    };
    let backup_helper = ps_backup_helper(RuleId::Ad005, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$TargetSamAccountName,

    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

$TRUSTED_FOR_DELEGATION = 0x80000
$targets = {targets_ps}

if (-not [string]::IsNullOrWhiteSpace($TargetSamAccountName)) {{
    $targets = @($targets | Where-Object {{ $_.SamAccountName -eq $TargetSamAccountName }})
}}

$backupItems = New-Object System.Collections.ArrayList

foreach ($t in $targets) {{
    $entry = Find-AdEntryBySid -ObjectSid $t.ObjectSid
    try {{
        $uac = [int]$entry.Properties['userAccountControl'][0]
        if (($uac -band $TRUSTED_FOR_DELEGATION) -eq 0) {{
            Write-Host ('[OK] ' + $t.SamAccountName + ' ya no tiene TRUSTED_FOR_DELEGATION (0x80000).') -ForegroundColor Green
            continue
        }}

        $null = $backupItems.Add([ordered]@{{
            ObjectSid = $t.ObjectSid
            SamAccountName = $t.SamAccountName
            DistinguishedName = $t.DistinguishedName
            PreviousUserAccountControl = $uac
            HadTrustedForDelegation = $true
        }})

        $newUac = $uac -band (-bnot $TRUSTED_FOR_DELEGATION)
        if ($PSCmdlet.ShouldProcess($t.DistinguishedName, 'Limpiar bit TRUSTED_FOR_DELEGATION (0x80000)')) {{
            $entry.Properties['userAccountControl'].Value = $newUac
            $entry.CommitChanges()
            Write-Host ('[APLICADO] Unconstrained Delegation removida de ' + $t.SamAccountName + '. Migre a Constrained Delegation o RBCD si requiere doble salto.') -ForegroundColor Yellow
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-005'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad005,
            "Limpia TRUSTED_FOR_DELEGATION (0x80000) en objetos no-DC",
            "Clears TRUSTED_FOR_DELEGATION (0x80000) on non-DC objects",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-005') {{
    throw ('El respaldo no corresponde a AD-005: ' + $backup.rule_id)
}}

$TRUSTED_FOR_DELEGATION = 0x80000

foreach ($item in $backup.items) {{
    $entry = Find-AdEntryBySid -ObjectSid $item.ObjectSid
    try {{
        $currentUac = [int]$entry.Properties['userAccountControl'][0]
        $restoredUac = if ([bool]$item.HadTrustedForDelegation) {{
            $currentUac -bor $TRUSTED_FOR_DELEGATION
        }} else {{
            $currentUac -band (-bnot $TRUSTED_FOR_DELEGATION)
        }}

        if ($PSCmdlet.ShouldProcess($item.DistinguishedName, 'Restaurar bit TRUSTED_FOR_DELEGATION (0x80000)')) {{
            $entry.Properties['userAccountControl'].Value = $restoredUac
            $entry.CommitChanges()
            Write-Host ('[ROLLBACK OK] Restaurado bit 0x80000 en ' + $item.SamAccountName) -ForegroundColor Green
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad005,
            "Rollback quirúrgico del bit TRUSTED_FOR_DELEGATION (0x80000)",
            "Surgical rollback of TRUSTED_FOR_DELEGATION bit (0x80000)",
            language
        )
    );

    Ok((remediate, rollback))
}

fn render_ad006(targets: &[StaleUserTarget], language: Language) -> Result<(String, String), EngineError> {
    let mut items = Vec::new();
    for t in targets {
        validate_sid(&t.object_sid)?;
        let Ok(sam_lit) = ps_single_quoted_literal(&t.sam_account_name) else {
            continue;
        };
        let Ok(dn_lit) = ps_single_quoted_literal(&t.distinguished_name) else {
            continue;
        };
        let sid_lit = ps_single_quoted_literal(&t.object_sid)?;
        let stale_flag = if t.inactive_days.map(|d| d > 90).unwrap_or(false) {
            "$true"
        } else {
            "$false"
        };
        let pne_flag = if t.password_never_expires {
            "$true"
        } else {
            "$false"
        };
        items.push(format!(
            "    @{{ SamAccountName = {sam_lit}; DistinguishedName = {dn_lit}; ObjectSid = {sid_lit}; IsStaleOver90Days = {stale_flag}; HasPwdNeverExpires = {pne_flag} }}"
        ));
    }
    let targets_ps = if items.is_empty() {
        "@()".to_string()
    } else {
        format!("@(\n{}\n)", items.join(",\n"))
    };
    let backup_helper = ps_backup_helper(RuleId::Ad006, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [switch]$DisableInactiveAccounts,
    [switch]$ClearPasswordNeverExpires,
    [switch]$AllowImmediateExpiration,
    [string]$TargetSamAccountName,
    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

if (-not $DisableInactiveAccounts -and -not $ClearPasswordNeverExpires) {{
    $ClearPasswordNeverExpires = $true
}}

$UAC_ACCOUNTDISABLE = 0x0002
$UAC_DONT_EXPIRE_PASSWORD = 0x10000
$currentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# Obtener maxPwdAge del dominio para validar expiración inmediata antes de limpiar 0x10000
$maxPwdAgeDays = $null
$rootDse = New-Object System.DirectoryServices.DirectoryEntry('LDAP://RootDSE')
try {{
    $defaultNc = [string]$rootDse.Properties['defaultNamingContext'][0]
    $domainEntry = New-Object System.DirectoryServices.DirectoryEntry(('LDAP://' + $defaultNc))
    try {{
        if ($domainEntry.Properties.Contains('maxPwdAge') -and $domainEntry.Properties['maxPwdAge'].Count -gt 0) {{
            $largeInt = $domainEntry.Properties['maxPwdAge'][0]
            $high = $largeInt.GetType().InvokeMember('HighPart', 'GetProperty', $null, $largeInt, $null)
            $low = $largeInt.GetType().InvokeMember('LowPart', 'GetProperty', $null, $largeInt, $null)
            $ticks = ([int64]$high -shl 32) -bor ([uint32]$low)
            if ($ticks -lt 0) {{
                $maxPwdAgeDays = ([timespan]::FromTicks([math]::Abs($ticks))).TotalDays
            }}
        }}
    }} finally {{
        if ($null -ne $domainEntry) {{ $domainEntry.Dispose() }}
    }}
}} finally {{
    if ($null -ne $rootDse) {{ $rootDse.Dispose() }}
}}

$targets = {targets_ps}
if (-not [string]::IsNullOrWhiteSpace($TargetSamAccountName)) {{
    $targets = @($targets | Where-Object {{ $_.SamAccountName -eq $TargetSamAccountName }})
}}

$backupItems = New-Object System.Collections.ArrayList

foreach ($t in $targets) {{
    $entry = Find-AdEntryBySid -ObjectSid $t.ObjectSid
    try {{
        $uac = [int]$entry.Properties['userAccountControl'][0]
        $newUac = $uac
        $changed = $false

        if ($ClearPasswordNeverExpires -and (($uac -band $UAC_DONT_EXPIRE_PASSWORD) -ne 0)) {{
            $wouldExpireImmediately = $false
            if ($null -ne $maxPwdAgeDays -and $entry.Properties.Contains('pwdLastSet') -and $entry.Properties['pwdLastSet'].Count -gt 0) {{
                $pls = $entry.Properties['pwdLastSet'][0]
                $h = $pls.GetType().InvokeMember('HighPart', 'GetProperty', $null, $pls, $null)
                $l = $pls.GetType().InvokeMember('LowPart', 'GetProperty', $null, $pls, $null)
                $ft = ([int64]$h -shl 32) -bor ([uint32]$l)
                if ($ft -gt 0) {{
                    $pwdSetUtc = [datetime]::FromFileTimeUtc($ft)
                    $ageDays = ((Get-Date).ToUniversalTime() - $pwdSetUtc).TotalDays
                    if ($ageDays -ge $maxPwdAgeDays) {{
                        $wouldExpireImmediately = $true
                    }}
                }}
            }}

            if ($wouldExpireImmediately -and -not $AllowImmediateExpiration) {{
                Write-Warning ('[GUARDIA] Se omite limpiar DONT_EXPIRE_PASSWORD en ' + $t.SamAccountName + ' porque pwdLastSet supera maxPwdAge y expiraría de inmediato. Rote la contraseña o use -AllowImmediateExpiration.')
            }} else {{
                $newUac = $newUac -band (-bnot $UAC_DONT_EXPIRE_PASSWORD)
                $changed = $true
            }}
        }}

        if ($DisableInactiveAccounts -and $t.IsStaleOver90Days -and (($newUac -band $UAC_ACCOUNTDISABLE) -eq 0)) {{
            # Guardias obligatorias: nunca deshabilitar RID -500 ni el usuario ejecutor actual
            if ($t.ObjectSid -match '-500$') {{
                Write-Warning ('[GUARDIA] Jamás se deshabilita la cuenta integrada RID -500 (' + $t.SamAccountName + ').')
            }} elseif ($t.ObjectSid -eq $currentUserSid) {{
                Write-Warning ('[GUARDIA] Jamás se deshabilita la cuenta del usuario ejecutor actual (' + $t.SamAccountName + ').')
            }} else {{
                $newUac = $newUac -bor $UAC_ACCOUNTDISABLE
                $changed = $true
            }}
        }}

        if (-not $changed) {{
            Write-Host ('[OK] Sin cambios aplicables para ' + $t.SamAccountName) -ForegroundColor Green
            continue
        }}

        $null = $backupItems.Add([ordered]@{{
            ObjectSid = $t.ObjectSid
            SamAccountName = $t.SamAccountName
            DistinguishedName = $t.DistinguishedName
            PreviousUserAccountControl = $uac
            NewUserAccountControl = $newUac
        }})

        if ($PSCmdlet.ShouldProcess($t.DistinguishedName, ('Actualizar userAccountControl de ' + $uac + ' a ' + $newUac))) {{
            $entry.Properties['userAccountControl'].Value = $newUac
            $entry.CommitChanges()
            Write-Host ('[APLICADO] Actualizada higiene de cuenta en ' + $t.SamAccountName) -ForegroundColor Yellow
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-006'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad006,
            "Higiene de cuentas privilegiadas con guardias para RID -500, usuario actual y maxPwdAge",
            "Privileged account hygiene with guards for RID -500, current user, and maxPwdAge",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-006') {{
    throw ('El respaldo no corresponde a AD-006: ' + $backup.rule_id)
}}

$MASK_BITS = 0x0002 -bor 0x10000

foreach ($item in $backup.items) {{
    $entry = Find-AdEntryBySid -ObjectSid $item.ObjectSid
    try {{
        $currentUac = [int]$entry.Properties['userAccountControl'][0]
        $prevBits = ([int]$item.PreviousUserAccountControl) -band $MASK_BITS
        $restoredUac = ($currentUac -band (-bnot $MASK_BITS)) -bor $prevBits

        if ($PSCmdlet.ShouldProcess($item.DistinguishedName, 'Restaurar bits ACCOUNTDISABLE (0x0002) y DONT_EXPIRE_PASSWORD (0x10000)')) {{
            $entry.Properties['userAccountControl'].Value = $restoredUac
            $entry.CommitChanges()
            Write-Host ('[ROLLBACK OK] Restaurados bits de UAC en ' + $item.SamAccountName) -ForegroundColor Green
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad006,
            "Rollback exacto de bits 0x0002 y 0x10000 en cuentas privilegiadas",
            "Exact rollback of 0x0002 and 0x10000 bits on privileged accounts",
            language
        )
    );

    Ok((remediate, rollback))
}

fn render_ad007(
    domain_dn: &str,
    pdc_emulator: Option<&str>,
    min_pwd_length: Option<u32>,
    lockout_threshold: Option<u32>,
    machine_account_quota: Option<u32>,
    language: Language,
) -> Result<(String, String), EngineError> {
    let dn_lit = ps_single_quoted_literal(domain_dn)
        .unwrap_or_else(|_| "'INVALID_DOMAIN_DN'".to_string());
    let pdc_lit = ps_single_quoted_literal(pdc_emulator.unwrap_or("PDC Emulator"))
        .unwrap_or_else(|_| "'PDC Emulator'".to_string());
    let backup_helper = ps_backup_helper(RuleId::Ad007, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [switch]$ApplyMachineAccountQuota,
    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

$domainDn = {dn_lit}
$pdcEmulator = {pdc_lit}
$backupItems = New-Object System.Collections.ArrayList

if ($ApplyMachineAccountQuota) {{
    $domainEntry = New-Object System.DirectoryServices.DirectoryEntry(('LDAP://' + $domainDn))
    try {{
        $currentMaq = $null
        if ($domainEntry.Properties.Contains('ms-DS-MachineAccountQuota') -and $domainEntry.Properties['ms-DS-MachineAccountQuota'].Count -gt 0) {{
            $currentMaq = [int]$domainEntry.Properties['ms-DS-MachineAccountQuota'][0]
        }}
        if ($currentMaq -eq 0) {{
            Write-Host '[OK] ms-DS-MachineAccountQuota ya es 0.' -ForegroundColor Green
        }} else {{
            $null = $backupItems.Add([ordered]@{{
                DomainDn = $domainDn
                PreviousMachineAccountQuota = $currentMaq
            }})
            if ($PSCmdlet.ShouldProcess($domainDn, 'Establecer ms-DS-MachineAccountQuota = 0')) {{
                $domainEntry.Properties['ms-DS-MachineAccountQuota'].Value = 0
                $domainEntry.CommitChanges()
                Write-Host '[APLICADO] ms-DS-MachineAccountQuota fijado en 0.' -ForegroundColor Yellow
            }}
        }}
    }} finally {{
        if ($null -ne $domainEntry) {{ $domainEntry.Dispose() }}
    }}
}} else {{
    Write-Host 'Para aplicar el cambio de cuota de equipos ejecute con -ApplyMachineAccountQuota (soporta -WhatIf).' -ForegroundColor Cyan
}}

Write-Host ('GUÍA DEFAULT DOMAIN POLICY (PDC Emulator: ' + $pdcEmulator + '):') -ForegroundColor Cyan
Write-Host ('  Valores observados -> minPwdLength={min_len:?}, lockoutThreshold={lockout:?}, ms-DS-MachineAccountQuota={maq:?}') -ForegroundColor Cyan
Write-Host '  1. Abra GPMC.msc en el PDC Emulator y edite "Default Domain Policy".' -ForegroundColor Cyan
Write-Host '  2. Configuración del equipo > Directivas > Configuración de Windows > Configuración de seguridad > Directivas de cuenta > Directiva de contraseñas: Longitud mínima de contraseña >= 12 (recomendado 14).' -ForegroundColor Cyan
Write-Host '  3. Directiva de bloqueo de cuenta: Umbral de bloqueo de cuenta = 5 intentos no válidos; Duración = 15 min; Restablecer contador = 15 min.' -ForegroundColor Cyan

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-007'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad007,
            "Fija ms-DS-MachineAccountQuota = 0 vía ADSI y muestra guía exacta de Default Domain Policy",
            "Sets ms-DS-MachineAccountQuota = 0 via ADSI and prints Default Domain Policy guidance",
            language
        ),
        min_len = min_pwd_length,
        lockout = lockout_threshold,
        maq = machine_account_quota
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-007') {{
    throw ('El respaldo no corresponde a AD-007: ' + $backup.rule_id)
}}

foreach ($item in $backup.items) {{
    if ($PSCmdlet.ShouldProcess([string]$item.DomainDn, ('Restaurar ms-DS-MachineAccountQuota = ' + $item.PreviousMachineAccountQuota))) {{
        $domainEntry = New-Object System.DirectoryServices.DirectoryEntry(('LDAP://' + [string]$item.DomainDn))
        try {{
            if ($null -eq $item.PreviousMachineAccountQuota) {{
                $domainEntry.Properties['ms-DS-MachineAccountQuota'].Clear()
            }} else {{
                $domainEntry.Properties['ms-DS-MachineAccountQuota'].Value = [int]$item.PreviousMachineAccountQuota
            }}
            $domainEntry.CommitChanges()
            Write-Host '[ROLLBACK OK] Restaurado ms-DS-MachineAccountQuota.' -ForegroundColor Green
        }} finally {{
            if ($null -ne $domainEntry) {{ $domainEntry.Dispose() }}
        }}
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad007,
            "Rollback de ms-DS-MachineAccountQuota desde respaldo JSON",
            "Rollback of ms-DS-MachineAccountQuota from JSON backup",
            language
        )
    );

    Ok((remediate, rollback))
}

fn render_ad008(aces: &[AclTarget], language: Language) -> Result<(String, String), EngineError> {
    let mut items = Vec::new();
    for ace in aces {
        validate_sid(&ace.trustee_sid)?;
        if let Some(guid) = &ace.object_type_guid {
            validate_guid(guid)?;
        }
        let Ok(dn_lit) = ps_single_quoted_literal(&ace.target_dn) else {
            continue;
        };
        let Ok(name_lit) = ps_single_quoted_literal(&ace.target_name) else {
            continue;
        };
        let sid_lit = ps_single_quoted_literal(&ace.trustee_sid)?;
        let guid_lit = match &ace.object_type_guid {
            Some(g) => ps_single_quoted_literal(g)?,
            None => "$null".to_string(),
        };
        let inh_lit = ps_single_quoted_literal(&ace.inheritance_type)
            .unwrap_or_else(|_| "'None'".to_string());
        items.push(format!(
            "    @{{ TargetDn = {dn_lit}; TargetName = {name_lit}; TrusteeSid = {sid_lit}; RightsMask = {}; ObjectTypeGuid = {guid_lit}; InheritanceType = {inh_lit} }}",
            ace.rights_mask
        ));
    }
    let aces_ps = if items.is_empty() {
        "@()".to_string()
    } else {
        format!("@(\n{}\n)", items.join(",\n"))
    };
    let backup_helper = ps_backup_helper(RuleId::Ad008, language);

    let remediate = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [string]$TargetDn,
    [string]$TrusteeSid,
    [string]$BackupDir = (Join-Path -Path $PSScriptRoot -ChildPath 'backups')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

{backup_helper}

$aceTargets = {aces_ps}

if (-not [string]::IsNullOrWhiteSpace($TargetDn)) {{
    $aceTargets = @($aceTargets | Where-Object {{ $_.TargetDn -eq $TargetDn }})
}}
if (-not [string]::IsNullOrWhiteSpace($TrusteeSid)) {{
    if ($TrusteeSid -notmatch '^S-1-\d+(-\d+)+$') {{
        throw ('TrusteeSid inválido: ' + $TrusteeSid)
    }}
    $aceTargets = @($aceTargets | Where-Object {{ $_.TrusteeSid -eq $TrusteeSid }})
}}

$backupItems = New-Object System.Collections.ArrayList

foreach ($target in $aceTargets) {{
    $entry = New-Object System.DirectoryServices.DirectoryEntry(('LDAP://' + $target.TargetDn))
    try {{
        $sec = $entry.ObjectSecurity
        $fullSddl = $sec.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)
        $rules = $sec.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier])

        $matchedRules = @()
        foreach ($r in $rules) {{
            if ($r.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {{ continue }}
            if ($r.IdentityReference.Value -ne $target.TrusteeSid) {{ continue }}
            $rGuid = if ($r.ObjectType -eq [Guid]::Empty) {{ $null }} else {{ $r.ObjectType.ToString().ToLowerInvariant() }}
            $tGuid = if ($null -eq $target.ObjectTypeGuid) {{ $null }} else {{ ([string]$target.ObjectTypeGuid).ToLowerInvariant() }}
            if ($rGuid -eq $tGuid) {{
                $matchedRules += $r
            }}
        }}

        if ($matchedRules.Count -eq 0) {{
            Write-Host ('[OK] ACE ya ausente en ' + $target.TargetName + ' para ' + $target.TrusteeSid) -ForegroundColor Green
            continue
        }}

        foreach ($ruleToRemove in $matchedRules) {{
            $null = $backupItems.Add([ordered]@{{
                TargetDn = $target.TargetDn
                TrusteeSid = $target.TrusteeSid
                FullAccessSddl = $fullSddl
                ActiveDirectoryRights = [int]$ruleToRemove.ActiveDirectoryRights
                AccessControlType = 'Allow'
                ObjectTypeGuid = $ruleToRemove.ObjectType.ToString()
                InheritanceType = $ruleToRemove.InheritanceType.ToString()
                InheritedObjectTypeGuid = $ruleToRemove.InheritedObjectType.ToString()
            }})

            if ($PSCmdlet.ShouldProcess($target.TargetDn, ('RemoveAccessRuleSpecific para ' + $target.TrusteeSid))) {{
                $removed = $sec.RemoveAccessRuleSpecific($ruleToRemove)
                if ($removed) {{
                    $entry.CommitChanges()
                    Write-Host ('[APLICADO] ACE removido en ' + $target.TargetName + ' para ' + $target.TrusteeSid) -ForegroundColor Yellow
                }}
            }}
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}

if ($backupItems.Count -gt 0 -and -not $WhatIfPreference) {{
    $payload = [ordered]@{{
        rule_id = 'AD-008'
        created_at_utc = (Get-Date).ToUniversalTime().ToString('o')
        items = @($backupItems)
    }}
    $null = New-SecureBackupFile -Payload $payload -BackupDirectory $BackupDir
}}
"#,
        header = ps_header(
            RuleId::Ad008,
            "Remoción quirúrgica de ACEs peligrosos vía RemoveAccessRuleSpecific con respaldo de SDDL",
            "Surgical removal of dangerous ACEs via RemoveAccessRuleSpecific with full SDDL backup",
            language
        )
    );

    let rollback = format!(
        r#"{header}[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$BackupPath,

    [switch]$RestoreFullSddl
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $BackupPath)) {{
    throw ('No existe el archivo de respaldo: ' + $BackupPath)
}}

$backup = Get-Content -LiteralPath $BackupPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($backup.rule_id -ne 'AD-008') {{
    throw ('El respaldo no corresponde a AD-008: ' + $backup.rule_id)
}}

foreach ($item in $backup.items) {{
    $entry = New-Object System.DirectoryServices.DirectoryEntry(('LDAP://' + [string]$item.TargetDn))
    try {{
        $sec = $entry.ObjectSecurity
        if ($RestoreFullSddl) {{
            if ($PSCmdlet.ShouldProcess([string]$item.TargetDn, 'Restaurar SDDL completo previo (Access)')) {{
                $sec.SetSecurityDescriptorSddlForm([string]$item.FullAccessSddl, [System.Security.AccessControl.AccessControlSections]::Access)
                $entry.CommitChanges()
                Write-Host ('[ROLLBACK OK] SDDL restaurado en ' + $item.TargetDn) -ForegroundColor Green
            }}
        }} else {{
            $sid = New-Object System.Security.Principal.SecurityIdentifier([string]$item.TrusteeSid)
            $rights = [System.DirectoryServices.ActiveDirectoryRights]([int]$item.ActiveDirectoryRights)
            $act = [System.Security.AccessControl.AccessControlType]::Allow
            $objGuid = [Guid]::Parse([string]$item.ObjectTypeGuid)
            $inhType = [System.Enum]::Parse([System.DirectoryServices.ActiveDirectorySecurityInheritance], [string]$item.InheritanceType)
            $inhGuid = [Guid]::Parse([string]$item.InheritedObjectTypeGuid)

            $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, $rights, $act, $objGuid, $inhType, $inhGuid)
            if ($PSCmdlet.ShouldProcess([string]$item.TargetDn, ('Re-agregar ACE exacto para ' + $item.TrusteeSid))) {{
                $sec.AddAccessRule($rule)
                $entry.CommitChanges()
                Write-Host ('[ROLLBACK OK] ACE restaurado en ' + $item.TargetDn + ' para ' + $item.TrusteeSid) -ForegroundColor Green
            }}
        }}
    }} finally {{
        if ($null -ne $entry) {{ $entry.Dispose() }}
    }}
}}
"#,
        header = ps_header(
            RuleId::Ad008,
            "Rollback de ACEs o restauración completa de SDDL desde respaldo JSON",
            "Rollback of ACEs or full SDDL restoration from JSON backup",
            language
        )
    );

    Ok((remediate, rollback))
}
