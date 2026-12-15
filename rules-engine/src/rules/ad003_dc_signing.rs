//! Regla AD-003: Firma SMB y LDAP requerida en Domain Controllers.

use serde_json::Map;

use crate::model::{
    AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language, RemediationTier,
    RuleId, Severity, SigningStatus, Snapshot,
};

use super::{
    ev_bool, ev_str, make_finding, tr, DcTarget, RemediationContext, RemediationSeed,
    RuleEvaluation,
};

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Firma SMB o LDAP no exigida en Domain Controllers",
        "SMB or LDAP signing not required on Domain Controllers",
    )
    .to_string();
    let category = tr(
        language,
        "Endurecimiento de Controladores de Dominio",
        "Domain Controller Hardening",
    )
    .to_string();
    let mitre = vec!["T1557.001".to_string(), "T1187".to_string()];

    let mut failed_objects = Vec::new();
    let mut unknown_objects = Vec::new();
    let mut dc_targets = Vec::new();
    let mut any_rwdc_fail = false;

    for dc in &snapshot.domain_controllers {
        let smb_bad = dc.smb_signing.status == SigningStatus::NotRequired;
        let ldap_bad = dc.ldap_signing.status == SigningStatus::NotRequired;
        let smb_unknown = dc.smb_signing.status == SigningStatus::Unknown;
        let ldap_unknown = dc.ldap_signing.status == SigningStatus::Unknown;

        if smb_bad || ldap_bad {
            if !dc.is_rodc {
                any_rwdc_fail = true;
            }

            let mut evidence = Map::new();
            ev_str(&mut evidence, "hostname", &dc.hostname);
            ev_bool(&mut evidence, "is_rodc", dc.is_rodc);
            ev_str(
                &mut evidence,
                "smb_signing_status",
                match dc.smb_signing.status {
                    SigningStatus::Required => "required",
                    SigningStatus::NotRequired => "not_required",
                    SigningStatus::Unknown => "unknown",
                },
            );
            ev_str(
                &mut evidence,
                "ldap_signing_status",
                match dc.ldap_signing.status {
                    SigningStatus::Required => "required",
                    SigningStatus::NotRequired => "not_required",
                    SigningStatus::Unknown => "unknown",
                },
            );
            ev_str(
                &mut evidence,
                "ldap_channel_binding",
                match dc.ldap_signing.channel_binding {
                    crate::model::ChannelBindingStatus::Always => "always",
                    crate::model::ChannelBindingStatus::WhenSupported => "when_supported",
                    crate::model::ChannelBindingStatus::Never => "never",
                    crate::model::ChannelBindingStatus::Unknown => "unknown",
                },
            );

            let tag = match (smb_bad, ldap_bad, dc.is_rodc) {
                (true, true, false) => "rwdc_smb_and_ldap_unsigned",
                (true, false, false) => "rwdc_smb_unsigned",
                (false, true, false) => "rwdc_ldap_unsigned",
                (true, true, true) => "rodc_smb_and_ldap_unsigned",
                (true, false, true) => "rodc_smb_unsigned",
                (false, true, true) => "rodc_ldap_unsigned",
                _ => "dc_signing_issue",
            };

            failed_objects.push(AffectedObject {
                id: dc.object_sid.clone(),
                display_name: dc.hostname.clone(),
                distinguished_name: Some(dc.distinguished_name.clone()),
                object_type: "domain_controller".to_string(),
                risk_tag: Some(tag.to_string()),
                evidence,
            });

            dc_targets.push(DcTarget {
                hostname: dc.hostname.clone(),
                sam_account_name: dc.sam_account_name.clone(),
                distinguished_name: dc.distinguished_name.clone(),
                object_sid: dc.object_sid.clone(),
                is_rodc: dc.is_rodc,
                smb_not_required: smb_bad,
                ldap_not_required: ldap_bad,
                spooler_running_or_enabled: false,
                has_shared_printers: None,
            });
        } else if smb_unknown || ldap_unknown {
            let mut evidence = Map::new();
            ev_str(&mut evidence, "hostname", &dc.hostname);
            ev_bool(&mut evidence, "is_rodc", dc.is_rodc);
            if let Some(err) = &dc.smb_signing.error {
                ev_str(&mut evidence, "smb_error", err);
            }
            if let Some(err) = &dc.ldap_signing.error {
                ev_str(&mut evidence, "ldap_error", err);
            }
            unknown_objects.push(AffectedObject {
                id: dc.object_sid.clone(),
                display_name: dc.hostname.clone(),
                distinguished_name: Some(dc.distinguished_name.clone()),
                object_type: "domain_controller".to_string(),
                risk_tag: Some("signing_probe_unknown".to_string()),
                evidence,
            });
        }
    }

    if failed_objects.is_empty() {
        let cov_smb = snapshot.metadata.check_coverage.dc_smb_signing;
        let cov_ldap = snapshot.metadata.check_coverage.dc_ldap_signing;
        if snapshot.domain_controllers.is_empty()
            || matches!(cov_smb, CoverageStatus::Failed | CoverageStatus::Skipped)
            || matches!(cov_ldap, CoverageStatus::Failed | CoverageStatus::Skipped)
            || !unknown_objects.is_empty()
        {
            let finding = make_finding(
                RuleId::Ad003,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                unknown_objects,
                tr(
                    language,
                    "No se pudo confirmar si todos los Domain Controllers exigen firma SMB y LDAP porque uno o más DCs devolvieron estado `unknown` o las sondas fallaron.",
                    "Could not confirm whether all Domain Controllers require SMB and LDAP signing because one or more DCs returned `unknown` or probes failed.",
                )
                .to_string(),
                tr(
                    language,
                    "Las sondas de red TCP/445 (`SMB2 NEGOTIATE`) y LDAP/389 o la lectura de GPO en SYSVOL no lograron confirmación completa. Verifique conectividad y ejecute nuevamente.",
                    "Network probes (TCP/445 `SMB2 NEGOTIATE`, LDAP/389) or SYSVOL GPO reads did not confirm all DCs. Verify connectivity and re-run.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad003,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "Todos los Domain Controllers exigen firma SMB y firma LDAP.",
                "All Domain Controllers require SMB signing and LDAP signing.",
            )
            .to_string(),
            tr(
                language,
                "Las sondas `SMB2 NEGOTIATE` (bit `SecurityMode & 0x02`) y `LDAP` confirmaron exigencia de firma en el 100% de los DCs evaluados.",
                "Probes `SMB2 NEGOTIATE` (`SecurityMode & 0x02`) and `LDAP` confirmed required signing on 100% of evaluated DCs.",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let severity = if any_rwdc_fail {
        Severity::Critical
    } else {
        Severity::High
    };
    let count = failed_objects.len();

    let executive_summary = match language {
        Language::Es => format!(
            "{count} Domain Controller(s) no exigen firma SMB y/o firma LDAP, lo que habilita ataques de NTLM Relay hacia los controladores de dominio y compromiso completo del dominio."
        ),
        Language::En => format!(
            "{count} Domain Controller(s) do not require SMB and/or LDAP signing, enabling NTLM relay attacks against domain controllers and full domain compromise."
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-003: {count} DC(s) reportan `smb_signing == not_required` o `ldap_signing == not_required` (RWDC afectados: {}). Se recomienda desplegar primero `-Phase AuditEvents` (Event ID 2889 en Directory Service) para detectar clientes LDAP sin firma antes de aplicar `-Phase Enforce` y consolidar la configuración en la GPO `Default Domain Controllers Policy`.",
            if any_rwdc_fail { "Sí" } else { "Solo RODC" }
        ),
        Language::En => format!(
            "Finding AD-003: {count} DC(s) report `smb_signing == not_required` or `ldap_signing == not_required` (RWDCs affected: {}). Deploy `-Phase AuditEvents` first (Directory Service Event ID 2889) to identify unsigned LDAP clients before enforcing `-Phase Enforce` and persisting settings in `Default Domain Controllers Policy`.",
            if any_rwdc_fail { "Yes" } else { "RODC only" }
        ),
    };

    let finding = make_finding(
        RuleId::Ad003,
        title,
        FindingStatus::Fail,
        severity,
        category,
        mitre,
        failed_objects,
        executive_summary,
        technical_details,
    );

    let seed = RemediationSeed {
        rule_id: RuleId::Ad003,
        tier: RemediationTier::SensitiveChange,
        breaking_change_risk: BreakingChangeRisk::Medium,
        breaking_change_explanation: tr(
            language,
            "Aplicaciones antiguas, impresoras multifunción o scripts LDAP que realizan Simple Bind sin TLS ni firma pueden fallar al exigir firma LDAP/SMB. Ejecute primero `-Phase AuditEvents` y revise Event ID 2889 durante 7-14 días.",
            "Legacy appliances, MFPs, or scripts performing unsigned LDAP Simple Binds may fail once signing is enforced. Run `-Phase AuditEvents` first and monitor Event ID 2889 for 7-14 days.",
        )
        .to_string(),
        prerequisites: vec![
            tr(
                language,
                "Privilegios de Administrador de Dominio / local en los Domain Controllers objetivo.",
                "Domain Admin / local Administrator privileges on target Domain Controllers.",
            )
            .to_string(),
            tr(
                language,
                "Ventana de observación previa con Event ID 2889 para identificar clientes LDAP heredados.",
                "Prior observation window using Event ID 2889 to identify legacy unsigned LDAP clients.",
            )
            .to_string(),
        ],
        manual_steps: vec![
            tr(
                language,
                "Paso 1 (Auditoría): ejecutar `.\\remediate_AD-003.ps1 -Phase AuditEvents` para habilitar eventos 2889 sin interrumpir tráfico.",
                "Step 1 (Audit): run `.\\remediate_AD-003.ps1 -Phase AuditEvents` to enable Event ID 2889 logging without breaking traffic.",
            )
            .to_string(),
            tr(
                language,
                "Paso 2 (Enforce + GPO): tras validar Event ID 2889, ejecutar `.\\remediate_AD-003.ps1 -Phase Enforce` y configurar en `Default Domain Controllers Policy`: 'Microsoft network server: Digitally sign communications (always) = Enabled' y 'Domain controller: LDAP server signing requirements = Require signing'.",
                "Step 2 (Enforce + GPO): after checking Event ID 2889, run `.\\remediate_AD-003.ps1 -Phase Enforce` and configure `Default Domain Controllers Policy`: 'Microsoft network server: Digitally sign communications (always) = Enabled' and 'Domain controller: LDAP server signing requirements = Require signing'.",
            )
            .to_string(),
        ],
        preview_command: ".\\remediate_AD-003.ps1 -Phase AuditEvents -WhatIf".to_string(),
        verification_steps: vec![
            tr(
                language,
                "Comprobar `RequireSecuritySignature = 1` (LanmanServer\\Parameters) y `LDAPServerIntegrity = 2` (NTDS\\Parameters) en todos los DCs.",
                "Verify `RequireSecuritySignature = 1` (LanmanServer\\Parameters) and `LDAPServerIntegrity = 2` (NTDS\\Parameters) on all DCs.",
            )
            .to_string(),
            tr(
                language,
                "Confirmar que las directivas están consolidadas en `Default Domain Controllers Policy` para evitar reversión tras `gpupdate`.",
                "Confirm settings are persisted in `Default Domain Controllers Policy` so `gpupdate` does not revert them.",
            )
            .to_string(),
        ],
        context: RemediationContext::Ad003 { dcs: dc_targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}
