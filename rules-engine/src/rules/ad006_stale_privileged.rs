//! Regla AD-006: Cuentas privilegiadas inactivas (>90d) o con `PasswordNeverExpires`.

use serde_json::Map;

use crate::model::{
    AccountType, AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language,
    LastLogonSource, RemediationTier, RuleId, Severity, Snapshot,
};

use super::{
    ev_bool, ev_str, ev_u64, make_finding, non_empty_display, tr, RemediationContext,
    RemediationSeed, RuleEvaluation, StaleUserTarget,
};

const UAC_DONT_EXPIRE_PASSWORD: u32 = 0x10000;

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Cuentas privilegiadas inactivas (>90 días) o con contraseña sin expiración",
        "Inactive privileged accounts (>90 days) or with non-expiring passwords",
    )
    .to_string();
    let category = tr(
        language,
        "Higiene de Cuentas Privilegiadas",
        "Privileged Account Hygiene",
    )
    .to_string();
    let mitre = vec!["T1078.002".to_string()];

    let collected_at = snapshot.metadata.collected_at_utc;
    let mut affected_objects = Vec::new();
    let mut targets = Vec::new();
    let mut any_critical_combo = false;

    for user in &snapshot.users {
        if !user.enabled || !user.is_privileged {
            continue;
        }
        if user.account_type == AccountType::Krbtgt
            || user.sam_account_name.eq_ignore_ascii_case("krbtgt")
        {
            continue;
        }

        let created_days = user
            .when_created_utc
            .map(|dt| (collected_at - dt).num_days());
        let created_gt_90 = created_days.map(|d| d > 90).unwrap_or(false);

        let inactive_days = match user.last_logon_utc {
            Some(ll) => Some((collected_at - ll).num_days()),
            None if user.last_logon_source == LastLogonSource::Never => created_days,
            None => None,
        };

        let stale_90 = created_gt_90 && inactive_days.map(|d| d > 90).unwrap_or(false);
        let stale_180 = created_gt_90 && inactive_days.map(|d| d > 180).unwrap_or(false);
        let pwd_never_expires = user.password_never_expires
            || (user.user_account_control & UAC_DONT_EXPIRE_PASSWORD) != 0;

        if !stale_90 && !pwd_never_expires {
            continue;
        }

        if stale_180 && pwd_never_expires {
            any_critical_combo = true;
        }

        let risk_tag = match (stale_180, stale_90, pwd_never_expires) {
            (true, _, true) => "stale_over_180d_and_pwd_never_expires",
            (_, true, true) => "stale_over_90d_and_pwd_never_expires",
            (_, true, false) => "stale_over_90d",
            _ => "pwd_never_expires_only",
        };

        let mut evidence = Map::new();
        ev_str(&mut evidence, "sam_account_name", &user.sam_account_name);
        ev_bool(&mut evidence, "password_never_expires", pwd_never_expires);
        ev_bool(&mut evidence, "stale_over_90_days", stale_90);
        if let Some(d) = inactive_days {
            if d >= 0 {
                ev_u64(&mut evidence, "inactive_days", d as u64);
            }
        }
        if let Some(cd) = created_days {
            if cd >= 0 {
                ev_u64(&mut evidence, "account_age_days", cd as u64);
            }
        }
        evidence.insert(
            "privileged_groups".to_string(),
            serde_json::Value::Array(
                user.privileged_groups
                    .iter()
                    .cloned()
                    .map(serde_json::Value::String)
                    .collect(),
            ),
        );

        affected_objects.push(AffectedObject {
            id: user.object_sid.clone(),
            display_name: non_empty_display(user.display_name.as_deref(), &user.sam_account_name),
            distinguished_name: Some(user.distinguished_name.clone()),
            object_type: "user".to_string(),
            risk_tag: Some(risk_tag.to_string()),
            evidence,
        });

        targets.push(StaleUserTarget {
            sam_account_name: user.sam_account_name.clone(),
            distinguished_name: user.distinguished_name.clone(),
            object_sid: user.object_sid.clone(),
            user_account_control: user.user_account_control,
            inactive_days,
            password_never_expires: pwd_never_expires,
        });
    }

    if affected_objects.is_empty() {
        let cov = snapshot.metadata.check_coverage.ldap_users;
        if matches!(cov, CoverageStatus::Failed | CoverageStatus::Skipped) {
            let finding = make_finding(
                RuleId::Ad006,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                Vec::new(),
                tr(
                    language,
                    "No se pudo evaluar la higiene de cuentas privilegiadas por fallo u omisión en la recolección `ldap_users`.",
                    "Could not evaluate privileged account hygiene because `ldap_users` collection failed or was skipped.",
                )
                .to_string(),
                tr(
                    language,
                    "La fuente `ldap_users` no está completa para verificar actividad (`lastLogon`) ni `DONT_EXPIRE_PASSWORD`.",
                    "Source `ldap_users` is incomplete to verify `lastLogon` or `DONT_EXPIRE_PASSWORD`.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad006,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "Todas las cuentas privilegiadas activas presentan actividad reciente (<=90 días) y rotación de contraseña habilitada.",
                "All active privileged accounts show recent activity (<=90 days) and password expiration enabled.",
            )
            .to_string(),
            tr(
                language,
                "Ninguna cuenta privilegiada habilitada (excluyendo `krbtgt`) supera los 90 días de inactividad ni tiene `PasswordNeverExpires`.",
                "No enabled privileged account (excluding `krbtgt`) exceeds 90 days of inactivity or has `PasswordNeverExpires`.",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let severity = if any_critical_combo {
        Severity::Critical
    } else {
        Severity::High
    };
    let count = affected_objects.len();

    let executive_summary = match language {
        Language::Es => format!(
            "Se detectaron {count} cuenta(s) privilegiadas habilitadas con inactividad superior a 90 días y/o contraseña configurada para no expirar (`DONT_EXPIRE_PASSWORD`), incrementando la superficie de compromiso silencioso."
        ),
        Language::En => format!(
            "Detected {count} enabled privileged account(s) inactive for >90 days and/or with `PasswordNeverExpires` (`DONT_EXPIRE_PASSWORD`), increasing silent takeover risk."
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-006: {count} cuenta(s) privilegiada(s) (excluyendo `krbtgt` y cuentas creadas hace <=90 días respecto a `{}`) incumplen controles de inactividad (>90d) o expiración (`uac & 0x10000`). Combinación crítica (>180d inactiva + no expira): {}. El script generado incluye guardias estrictas: jamás deshabilita la cuenta integrada RID `-500` ni el usuario ejecutor actual, y valida `pwdLastSet` frente a `maxPwdAge` antes de retirar `0x10000` salvo `-AllowImmediateExpiration`.",
            collected_at.to_rfc3339(),
            if any_critical_combo { "Sí" } else { "No" }
        ),
        Language::En => format!(
            "Finding AD-006: {count} privileged account(s) (excluding `krbtgt` and accounts created <=90 days before `{}`) violate inactivity (>90d) or expiration (`uac & 0x10000`) hygiene. Critical combination (>180d + non-expiring): {}. The generated script enforces strict guards: never disables built-in RID `-500` or the executing user, and validates `pwdLastSet` vs `maxPwdAge` before clearing `0x10000` unless `-AllowImmediateExpiration` is passed.",
            collected_at.to_rfc3339(),
            if any_critical_combo { "Yes" } else { "No" }
        ),
    };

    let finding = make_finding(
        RuleId::Ad006,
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
        rule_id: RuleId::Ad006,
        tier: RemediationTier::SensitiveChange,
        breaking_change_risk: BreakingChangeRisk::Medium,
        breaking_change_explanation: tr(
            language,
            "Deshabilitar cuentas privilegiadas usadas por procesos desatendidos o habilitar la expiración cuando `pwdLastSet` supera `maxPwdAge` puede causar bloqueo inmediato si no se valida primero. El script incluye guardias para RID -500, usuario actual y chequeo de expiración inmediata.",
            "Disabling privileged accounts used by scheduled tasks or clearing `DONT_EXPIRE_PASSWORD` when `pwdLastSet` exceeds `maxPwdAge` may cause immediate lockout unless validated. The script guards RID -500, current user, and immediate expiration.",
        )
        .to_string(),
        prerequisites: vec![
            tr(
                language,
                "Confirmar con los propietarios de TI que las cuentas inactivas >90d no corresponden a cuentas break-glass documentadas.",
                "Confirm with IT owners that inactive >90d accounts are not documented break-glass accounts.",
            )
            .to_string(),
            tr(
                language,
                "Mantener la cuenta RID -500 como respaldo de emergencia con contraseña larga almacenada en bóveda offline.",
                "Keep built-in RID -500 as an emergency break-glass account with a long password stored in an offline vault.",
            )
            .to_string(),
        ],
        manual_steps: vec![
            tr(
                language,
                "Revisar los resultados en modo simulación `-WhatIf` antes de aplicar cambios.",
                "Review targets in simulation mode `-WhatIf` before applying changes.",
            )
            .to_string(),
            tr(
                language,
                "Rotar contraseñas de cuentas con `pwdLastSet` vencido antes de retirar el bit `0x10000` (o usar `-AllowImmediateExpiration` si procede).",
                "Rotate passwords on accounts with expired `pwdLastSet` before clearing bit `0x10000` (or pass `-AllowImmediateExpiration` if appropriate).",
            )
            .to_string(),
        ],
        preview_command: ".\\remediate_AD-006.ps1 -WhatIf".to_string(),
        verification_steps: vec![tr(
            language,
            "Confirmar en AD que las cuentas obsoletas están deshabilitadas (`0x0002`) y las activas tienen habilitada la expiración de contraseña (`!(uac & 0x10000)`).",
            "Confirm obsolete accounts are disabled (`0x0002`) and active privileged accounts allow password expiration (`!(uac & 0x10000)`).",
        )
        .to_string()],
        context: RemediationContext::Ad006 { targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}
