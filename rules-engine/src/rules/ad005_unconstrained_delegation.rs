//! Regla AD-005: Unconstrained Delegation en equipos o cuentas no-DC.

use serde_json::Map;

use crate::model::{
    AccountType, AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language,
    RemediationTier, RuleId, Severity, Snapshot,
};

use super::{
    ev_bool, ev_str, ev_u64, make_finding, non_empty_display, tr, DelegationTarget,
    RemediationContext, RemediationSeed, RuleEvaluation,
};

const UAC_TRUSTED_FOR_DELEGATION: u32 = 0x80000;
const UAC_SERVER_TRUST_ACCOUNT: u32 = 0x2000;
const PRIMARY_GROUP_DC: u32 = 516;
const PRIMARY_GROUP_RODC: u32 = 521;

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Delegación Kerberos sin restricciones (Unconstrained Delegation) en cuentas no-DC",
        "Unconstrained Kerberos Delegation on non-DC accounts or computers",
    )
    .to_string();
    let category = tr(
        language,
        "Credenciales y Delegación Kerberos",
        "Kerberos Credentials & Delegation",
    )
    .to_string();
    let mitre = vec!["T1558".to_string(), "T1134".to_string()];

    let mut affected_objects = Vec::new();
    let mut targets = Vec::new();

    for computer in &snapshot.computers {
        if !computer.enabled {
            continue;
        }
        // Exclusiones anti-falso positivo: Domain Controllers.
        if computer.is_domain_controller
            || (computer.user_account_control & UAC_SERVER_TRUST_ACCOUNT) != 0
            || matches!(
                computer.primary_group_id,
                Some(PRIMARY_GROUP_DC) | Some(PRIMARY_GROUP_RODC)
            )
        {
            continue;
        }

        let has_unconstrained = computer.trusted_for_delegation
            || (computer.user_account_control & UAC_TRUSTED_FOR_DELEGATION) != 0;
        if !has_unconstrained {
            continue;
        }

        let mut evidence = Map::new();
        ev_str(&mut evidence, "sam_account_name", &computer.sam_account_name);
        ev_u64(
            &mut evidence,
            "user_account_control",
            u64::from(computer.user_account_control),
        );
        ev_bool(&mut evidence, "trusted_for_delegation", true);
        ev_bool(&mut evidence, "is_domain_controller", false);

        affected_objects.push(AffectedObject {
            id: computer.object_sid.clone(),
            display_name: non_empty_display(
                computer.dns_host_name.as_deref(),
                &computer.sam_account_name,
            ),
            distinguished_name: Some(computer.distinguished_name.clone()),
            object_type: "computer".to_string(),
            risk_tag: Some("non_dc_computer_unconstrained_delegation".to_string()),
            evidence,
        });

        targets.push(DelegationTarget {
            sam_account_name: computer.sam_account_name.clone(),
            distinguished_name: computer.distinguished_name.clone(),
            object_sid: computer.object_sid.clone(),
            object_type: "computer".to_string(),
            user_account_control: computer.user_account_control,
        });
    }

    for user in &snapshot.users {
        if !user.enabled {
            continue;
        }
        if matches!(user.account_type, AccountType::Trust | AccountType::Krbtgt)
            || (user.user_account_control & UAC_SERVER_TRUST_ACCOUNT) != 0
        {
            continue;
        }

        let has_unconstrained = user.trusted_for_delegation
            || (user.user_account_control & UAC_TRUSTED_FOR_DELEGATION) != 0;
        if !has_unconstrained {
            continue;
        }

        let mut evidence = Map::new();
        ev_str(&mut evidence, "sam_account_name", &user.sam_account_name);
        ev_u64(
            &mut evidence,
            "user_account_control",
            u64::from(user.user_account_control),
        );
        ev_bool(&mut evidence, "trusted_for_delegation", true);

        affected_objects.push(AffectedObject {
            id: user.object_sid.clone(),
            display_name: non_empty_display(user.display_name.as_deref(), &user.sam_account_name),
            distinguished_name: Some(user.distinguished_name.clone()),
            object_type: "user".to_string(),
            risk_tag: Some("user_unconstrained_delegation".to_string()),
            evidence,
        });

        targets.push(DelegationTarget {
            sam_account_name: user.sam_account_name.clone(),
            distinguished_name: user.distinguished_name.clone(),
            object_sid: user.object_sid.clone(),
            object_type: "user".to_string(),
            user_account_control: user.user_account_control,
        });
    }

    if affected_objects.is_empty() {
        let cov_c = snapshot.metadata.check_coverage.ldap_computers;
        let cov_u = snapshot.metadata.check_coverage.ldap_users;
        if matches!(cov_c, CoverageStatus::Failed | CoverageStatus::Skipped)
            || matches!(cov_u, CoverageStatus::Failed | CoverageStatus::Skipped)
        {
            let finding = make_finding(
                RuleId::Ad005,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                Vec::new(),
                tr(
                    language,
                    "No se pudo confirmar ausencia de delegación sin restricciones debido a cobertura incompleta de equipos o usuarios LDAP.",
                    "Could not confirm absence of unconstrained delegation due to incomplete LDAP computer or user coverage.",
                )
                .to_string(),
                tr(
                    language,
                    "Al menos una consulta (`ldap_computers` o `ldap_users`) falló o fue omitida.",
                    "At least one LDAP query (`ldap_computers` or `ldap_users`) failed or was skipped.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad005,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "No se detectaron equipos ni cuentas no-DC con delegación Kerberos sin restricciones.",
                "No non-DC computers or accounts with unconstrained Kerberos delegation were detected.",
            )
            .to_string(),
            tr(
                language,
                "Solo los Domain Controllers legítimos conservan el bit `TRUSTED_FOR_DELEGATION` (`0x80000`).",
                "Only legitimate Domain Controllers retain the `TRUSTED_FOR_DELEGATION` (`0x80000`) flag.",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let count = affected_objects.len();
    let executive_summary = match language {
        Language::Es => format!(
            "Se detectaron {count} objeto(s) no-DC con Unconstrained Delegation (`0x80000`). Si un atacante compromete cualquiera de estos equipos/cuentas o fuerza una autenticación (PrinterBug/PetitPotam), capturará TGTs en memoria de cualquier usuario o DC que se conecte."
        ),
        Language::En => format!(
            "Detected {count} non-DC object(s) with Unconstrained Delegation (`0x80000`). Compromising any of these hosts/accounts combined with authentication coercion captures TGTs in memory for any connecting user or DC."
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-005: {count} objeto(s) habilitados distintos de Domain Controllers (`!is_domain_controller`, `!(uac & 0x2000)`, `primaryGroupID` distinto de 516/521) tienen activo `TRUSTED_FOR_DELEGATION` (`0x80000`). Remediación: limpiar el bit `0x80000` vía ADSI y migrar el flujo aplicacional a Constrained Delegation (S4U2Proxy) o Resource-Based Constrained Delegation (RBCD)."
        ),
        Language::En => format!(
            "Finding AD-005: {count} enabled non-DC object(s) (`!is_domain_controller`, `!(uac & 0x2000)`, `primaryGroupID` != 516/521) have `TRUSTED_FOR_DELEGATION` (`0x80000`). Remediation: clear bit `0x80000` via ADSI and migrate applications to Constrained Delegation or RBCD."
        ),
    };

    let finding = make_finding(
        RuleId::Ad005,
        title,
        FindingStatus::Fail,
        Severity::Critical,
        category,
        mitre,
        affected_objects,
        executive_summary,
        technical_details,
    );

    let seed = RemediationSeed {
        rule_id: RuleId::Ad005,
        tier: RemediationTier::SensitiveChange,
        breaking_change_risk: BreakingChangeRisk::High,
        breaking_change_explanation: tr(
            language,
            "Aplicaciones de doble salto Kerberos (ej. portales IIS/SQL antiguos) dejarán de reenviar credenciales hasta que se configure Constrained Delegation (`msDS-AllowedToDelegateTo`) o RBCD.",
            "Double-hop Kerberos applications (e.g. legacy IIS/SQL tiers) will stop delegating credentials until Constrained Delegation (`msDS-AllowedToDelegateTo`) or RBCD is configured.",
        )
        .to_string(),
        prerequisites: vec![tr(
            language,
            "Identificar los SPNs destino requeridos por cada servidor/servicio antes de reemplazar Unconstrained Delegation por Constrained Delegation o RBCD.",
            "Identify destination SPNs required by each host/service before replacing Unconstrained Delegation with Constrained Delegation or RBCD.",
        )
        .to_string()],
        manual_steps: vec![
            tr(
                language,
                "Configurar Constrained Delegation o RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`) en los servicios que realmente requieren delegación.",
                "Configure Constrained Delegation or RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`) for services that legitimately require delegation.",
            )
            .to_string(),
            tr(
                language,
                "Retirar el bit `0x80000` con `.\\remediate_AD-005.ps1 -TargetSamAccountName <objeto>`.",
                "Clear bit `0x80000` using `.\\remediate_AD-005.ps1 -TargetSamAccountName <object>`.",
            )
            .to_string(),
        ],
        preview_command: ".\\remediate_AD-005.ps1 -WhatIf".to_string(),
        verification_steps: vec![tr(
            language,
            "Confirmar que ningún equipo o usuario no-DC mantiene `(userAccountControl -band 0x80000) -ne 0`.",
            "Confirm no non-DC computer or user retains `(userAccountControl -band 0x80000) -ne 0`.",
        )
        .to_string()],
        context: RemediationContext::Ad005 { targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}
