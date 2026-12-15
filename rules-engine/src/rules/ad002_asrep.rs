//! Regla AD-002: Cuentas vulnerables a AS-REP Roasting (`DONT_REQ_PREAUTH`).

use serde_json::Map;

use crate::model::{
    AccountType, AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language,
    RemediationTier, RuleId, Severity, Snapshot,
};

use super::{
    ev_bool, ev_str, ev_u64, make_finding, non_empty_display, tr, RemediationContext,
    RemediationSeed, RuleEvaluation, UserTarget,
};

const UAC_DONT_REQ_PREAUTH: u32 = 0x400000;
const UAC_INTERDOMAIN_TRUST: u32 = 0x0800;

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Cuentas sin pre-autenticación Kerberos (AS-REP Roasting)",
        "Accounts without Kerberos pre-authentication (AS-REP Roasting)",
    )
    .to_string();
    let category = tr(
        language,
        "Credenciales y Delegación Kerberos",
        "Kerberos Credentials & Delegation",
    )
    .to_string();
    let mitre = vec!["T1558.004".to_string()];

    let mut affected_objects = Vec::new();
    let mut targets = Vec::new();
    let mut any_privileged = false;

    for user in &snapshot.users {
        if !user.enabled {
            continue;
        }
        if user.account_type == AccountType::Trust
            || (user.user_account_control & UAC_INTERDOMAIN_TRUST) != 0
        {
            continue;
        }

        let has_flag =
            user.dont_req_preauth || (user.user_account_control & UAC_DONT_REQ_PREAUTH) != 0;
        if !has_flag {
            continue;
        }

        let is_priv = user.is_privileged || user.admin_count.unwrap_or(0) >= 1;
        any_privileged |= is_priv;

        let mut evidence = Map::new();
        ev_str(&mut evidence, "sam_account_name", &user.sam_account_name);
        ev_u64(
            &mut evidence,
            "user_account_control",
            u64::from(user.user_account_control),
        );
        ev_bool(&mut evidence, "dont_req_preauth", true);
        ev_bool(&mut evidence, "is_privileged", is_priv);

        affected_objects.push(AffectedObject {
            id: user.object_sid.clone(),
            display_name: non_empty_display(user.display_name.as_deref(), &user.sam_account_name),
            distinguished_name: Some(user.distinguished_name.clone()),
            object_type: "user".to_string(),
            risk_tag: Some(
                if is_priv {
                    "privileged_asrep_roastable"
                } else {
                    "standard_asrep_roastable"
                }
                .to_string(),
            ),
            evidence,
        });

        targets.push(UserTarget {
            sam_account_name: user.sam_account_name.clone(),
            distinguished_name: user.distinguished_name.clone(),
            object_sid: user.object_sid.clone(),
            user_account_control: user.user_account_control,
            supported_encryption_types: user.supported_encryption_types,
            is_privileged: is_priv,
        });
    }

    if affected_objects.is_empty() {
        let cov = snapshot.metadata.check_coverage.ldap_users;
        if matches!(cov, CoverageStatus::Failed | CoverageStatus::Skipped) {
            let finding = make_finding(
                RuleId::Ad002,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                Vec::new(),
                tr(
                    language,
                    "No se pudo verificar la exposición a AS-REP Roasting porque la consulta de usuarios LDAP falló o fue omitida.",
                    "Could not verify AS-REP Roasting exposure because LDAP user collection failed or was skipped.",
                )
                .to_string(),
                tr(
                    language,
                    "Cobertura `ldap_users` insuficiente para confirmar que ninguna cuenta tiene el bit `DONT_REQ_PREAUTH` (0x400000).",
                    "Insufficient `ldap_users` coverage to confirm no account has `DONT_REQ_PREAUTH` (0x400000).",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad002,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "Todas las cuentas habilitadas exigen pre-autenticación Kerberos correctamente.",
                "All enabled accounts properly require Kerberos pre-authentication.",
            )
            .to_string(),
            tr(
                language,
                "Ninguna cuenta habilitada presenta el flag `DONT_REQ_PREAUTH` (bit `0x400000` en `userAccountControl`).",
                "No enabled account has `DONT_REQ_PREAUTH` (`0x400000` bit in `userAccountControl`).",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let severity = if any_privileged {
        Severity::Critical
    } else {
        Severity::High
    };
    let count = affected_objects.len();

    let executive_summary = match language {
        Language::Es => format!(
            "Se detectaron {count} cuenta(s) habilitadas sin pre-autenticación Kerberos (`DONT_REQ_PREAUTH`). Un atacante sin credenciales previas puede solicitar respuestas AS-REP cifradas y someter las contraseñas a cracking offline."
        ),
        Language::En => format!(
            "Detected {count} enabled account(s) without Kerberos pre-authentication (`DONT_REQ_PREAUTH`). An unauthenticated attacker can request encrypted AS-REP responses for offline password cracking."
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-002: {count} cuenta(s) habilitada(s) tienen activo el bit `0x400000` (`DONT_REQ_PREAUTH`) en `userAccountControl`. Incluye cuentas privilegiadas: {}. La remediación limpia únicamente el bit `0x400000` vía ADSI de forma idempotente, con impacto operativo muy bajo.",
            if any_privileged { "Sí" } else { "No" }
        ),
        Language::En => format!(
            "Finding AD-002: {count} enabled account(s) have bit `0x400000` (`DONT_REQ_PREAUTH`) set in `userAccountControl`. Privileged accounts included: {}. Remediation idempotently clears bit `0x400000` via ADSI with low operational risk.",
            if any_privileged { "Yes" } else { "No" }
        ),
    };

    let finding = make_finding(
        RuleId::Ad002,
        title,
        FindingStatus::Fail,
        severity,
        category,
        mitre,
        affected_objects,
        executive_summary,
        technical_details,
    );

    let seed = RemediationSeed {
        rule_id: RuleId::Ad002,
        tier: RemediationTier::QuickWin,
        breaking_change_risk: BreakingChangeRisk::Low,
        breaking_change_explanation: tr(
            language,
            "Riesgo bajo: los clientes Windows modernos y Kerberos estándar soportan pre-autenticación por defecto; solo aplicaciones heredadas muy antiguas podrían requerir validación previa.",
            "Low risk: modern Windows and standard Kerberos clients support pre-authentication by default; only legacy non-standard Kerberos implementations might require prior validation.",
        )
        .to_string(),
        prerequisites: vec![tr(
            language,
            "Permisos de escritura sobre `userAccountControl` en las cuentas afectadas.",
            "Write permissions on `userAccountControl` for affected accounts.",
        )
        .to_string()],
        manual_steps: vec![tr(
            language,
            "Limpiar el bit `0x400000` (`DONT_REQ_PREAUTH`) en cada cuenta afectada mediante `remediate_AD-002.ps1`.",
            "Clear bit `0x400000` (`DONT_REQ_PREAUTH`) on each affected account using `remediate_AD-002.ps1`.",
        )
        .to_string()],
        preview_command: ".\\remediate_AD-002.ps1 -WhatIf".to_string(),
        verification_steps: vec![tr(
            language,
            "Verificar que `(userAccountControl -band 0x400000) -eq 0` en todas las cuentas listadas.",
            "Verify `(userAccountControl -band 0x400000) -eq 0` across all listed accounts.",
        )
        .to_string()],
        context: RemediationContext::Ad002 { targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}
