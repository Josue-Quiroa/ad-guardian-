//! Regla AD-007: Política de contraseñas, bloqueo y `ms-DS-MachineAccountQuota` débiles.

use serde_json::{Map, Value};

use crate::model::{
    AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language, RemediationTier,
    RuleId, Severity, Snapshot,
};

use super::{
    ev_str, ev_u64, make_finding, tr, RemediationContext, RemediationSeed, RuleEvaluation,
};

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Política de dominio débil (contraseña, bloqueo o MachineAccountQuota)",
        "Weak domain policy (password length, lockout threshold, or MachineAccountQuota)",
    )
    .to_string();
    let category = tr(
        language,
        "Políticas de Dominio y Contraseñas",
        "Domain & Password Policies",
    )
    .to_string();
    let mitre = vec!["T1110".to_string(), "T1136".to_string()];

    let pp = &snapshot.domain.password_policy;
    let min_len = pp.min_pwd_length;
    let lockout = pp.lockout_threshold;
    let maq = snapshot.domain.machine_account_quota;

    let weak_len = min_len.map(|v| v < 12).unwrap_or(false);
    let severe_len = min_len.map(|v| v < 8).unwrap_or(false);
    let weak_lockout = lockout == Some(0);
    let weak_maq = maq.map(|v| v > 0).unwrap_or(false);

    if !weak_len && !weak_lockout && !weak_maq {
        let cov = snapshot.metadata.check_coverage.domain_policy;
        if matches!(cov, CoverageStatus::Failed | CoverageStatus::Skipped)
            || min_len.is_none()
            || lockout.is_none()
            || maq.is_none()
        {
            let finding = make_finding(
                RuleId::Ad007,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                Vec::new(),
                tr(
                    language,
                    "No se pudo evaluar completamente la política de contraseñas y `MachineAccountQuota` del dominio.",
                    "Could not fully evaluate domain password policy and `MachineAccountQuota`.",
                )
                .to_string(),
                tr(
                    language,
                    "Faltan valores de `domain_policy` o `machine_account_quota` debido a cobertura incompleta.",
                    "Missing `domain_policy` or `machine_account_quota` values due to incomplete coverage.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let fgpp_note = format_fgpp_context(snapshot, language);
        let finding = make_finding(
            RuleId::Ad007,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "La política predeterminada del dominio cumple longitud mínima >= 12, bloqueo activo y `MachineAccountQuota = 0`.",
                "Default domain policy meets minimum password length >= 12, lockout enabled, and `MachineAccountQuota = 0`.",
            )
            .to_string(),
            format!(
                "{} {fgpp_note}",
                tr(
                    language,
                    "Longitud mínima >= 12, umbral de bloqueo > 0 y `ms-DS-MachineAccountQuota = 0`.",
                    "Minimum password length >= 12, lockout threshold > 0, and `ms-DS-MachineAccountQuota = 0`.",
                )
            ),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let mut affected_objects = Vec::new();
    let mut policy_issues = Vec::new();

    if weak_len {
        policy_issues.push(format!("minPwdLength={}", min_len.unwrap_or(0)));
    }
    if weak_lockout {
        policy_issues.push("lockoutThreshold=0".to_string());
    }
    if weak_maq {
        policy_issues.push(format!("ms-DS-MachineAccountQuota={}", maq.unwrap_or(0)));
    }

    let mut evidence = Map::new();
    ev_str(&mut evidence, "domain_dns_root", &snapshot.domain.dns_root);
    if let Some(v) = min_len {
        ev_u64(&mut evidence, "min_pwd_length", u64::from(v));
    }
    if let Some(v) = lockout {
        ev_u64(&mut evidence, "lockout_threshold", u64::from(v));
    }
    if let Some(v) = maq {
        ev_u64(&mut evidence, "machine_account_quota", u64::from(v));
    }
    ev_u64(
        &mut evidence,
        "fine_grained_policies_count",
        pp.fine_grained_policies.len() as u64,
    );
    evidence.insert(
        "failed_controls".to_string(),
        Value::Array(policy_issues.iter().cloned().map(Value::String).collect()),
    );

    let risk_tag = if weak_lockout || severe_len {
        "weak_domain_policy_high"
    } else if !weak_len && !weak_lockout && weak_maq {
        "maq_nonzero_only"
    } else {
        "weak_domain_policy_medium"
    };

    affected_objects.push(AffectedObject {
        id: snapshot.domain.domain_sid.clone(),
        display_name: snapshot.domain.dns_root.clone(),
        distinguished_name: Some(snapshot.domain.distinguished_name.clone()),
        object_type: "domain_policy".to_string(),
        risk_tag: Some(risk_tag.to_string()),
        evidence,
    });

    let severity = if weak_lockout || severe_len {
        Severity::High
    } else {
        Severity::Medium
    };

    let (tier, breaking_risk) = if weak_maq && !weak_len && !weak_lockout {
        (RemediationTier::QuickWin, BreakingChangeRisk::Low)
    } else {
        (RemediationTier::SensitiveChange, BreakingChangeRisk::Medium)
    };

    let fgpp_note = format_fgpp_context(snapshot, language);

    let executive_summary = match language {
        Language::Es => format!(
            "La política del dominio {} presenta debilidades ({}): permite ataques de password spraying/fuerza bruta y/o creación arbitraria de cuentas de equipo por usuarios estándar.",
            snapshot.domain.dns_root,
            policy_issues.join(", ")
        ),
        Language::En => format!(
            "Domain policy for {} exhibits weaknesses ({}), enabling password spraying/brute-force attacks and/or arbitrary computer account creation by standard users.",
            snapshot.domain.dns_root,
            policy_issues.join(", ")
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-007: valores actuales -> `min_pwd_length = {:?}`, `lockout_threshold = {:?}`, `machine_account_quota = {:?}`. {fgpp_note} El script `remediate_AD-007.ps1` permite fijar `ms-DS-MachineAccountQuota = 0` vía ADSI (`-ApplyMachineAccountQuota`) con respaldo previo y ofrece guía exacta para ajustar la `Default Domain Policy` en el PDC Emulator (`{}`).",
            min_len,
            lockout,
            maq,
            snapshot.domain.pdc_emulator.as_deref().unwrap_or("PDC Emulator")
        ),
        Language::En => format!(
            "Finding AD-007: current values -> `min_pwd_length = {:?}`, `lockout_threshold = {:?}`, `machine_account_quota = {:?}`. {fgpp_note} `remediate_AD-007.ps1` sets `ms-DS-MachineAccountQuota = 0` via ADSI (`-ApplyMachineAccountQuota`) with backup and provides exact `Default Domain Policy` steps for PDC Emulator (`{}`).",
            min_len,
            lockout,
            maq,
            snapshot.domain.pdc_emulator.as_deref().unwrap_or("PDC Emulator")
        ),
    };

    let finding = make_finding(
        RuleId::Ad007,
        title,
        FindingStatus::Fail,
        severity,
        category,
        mitre,
        affected_objects,
        executive_summary,
        technical_details,
    );

    let pdc = snapshot
        .domain
        .pdc_emulator
        .as_deref()
        .unwrap_or("PDC Emulator");

    let seed = RemediationSeed {
        rule_id: RuleId::Ad007,
        tier,
        breaking_change_risk: breaking_risk,
        breaking_change_explanation: match tier {
            RemediationTier::QuickWin => tr(
                language,
                "Fijar `ms-DS-MachineAccountQuota = 0` solo impide que usuarios no privilegiados unan equipos al dominio; los administradores y cuentas delegadas mantienen esa facultad.",
                "Setting `ms-DS-MachineAccountQuota = 0` only prevents standard users from joining computers to the domain; admins and delegated accounts remain unaffected.",
            )
            .to_string(),
            RemediationTier::SensitiveChange => tr(
                language,
                "Reducir el umbral de bloqueo puede generar bloqueos ante contraseñas en caché o escaneos si el umbral es demasiado bajo (se recomienda 5–10 intentos). Incrementar la longitud mínima aplica en el próximo cambio de contraseña.",
                "Lowering lockout threshold may cause lockouts from cached credentials if set too low (5–10 attempts recommended). Increasing minimum password length takes effect on next password change.",
            )
            .to_string(),
        },
        prerequisites: vec![tr(
            language,
            "Coordinar con mesa de ayuda antes de activar umbral de bloqueo de cuentas y verificar flujos de unión al dominio (Autopilot/MDT/helpdesk).",
            "Coordinate with helpdesk before enabling account lockout threshold and verify domain-join workflows.",
        )
        .to_string()],
        manual_steps: vec![
            tr(
                language,
                "Ejecutar `.\\remediate_AD-007.ps1 -ApplyMachineAccountQuota` para fijar `ms-DS-MachineAccountQuota = 0`.",
                "Run `.\\remediate_AD-007.ps1 -ApplyMachineAccountQuota` to set `ms-DS-MachineAccountQuota = 0`.",
            )
            .to_string(),
            match language {
                Language::Es => format!(
                    "Editar `Default Domain Policy` en `{pdc}` (Configuración de equipo > Directivas > Configuración de Windows > Configuración de seguridad > Directivas de cuenta): Longitud mínima >= 12 (ideal 14) y Umbral de bloqueo de cuenta = 5 intentos (duración/observación = 15 min)."
                ),
                Language::En => format!(
                    "Edit `Default Domain Policy` on `{pdc}` (Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies): Minimum password length >= 12 (ideally 14) and Account lockout threshold = 5 attempts (duration/reset = 15 mins)."
                ),
            },
        ],
        preview_command: ".\\remediate_AD-007.ps1 -ApplyMachineAccountQuota -WhatIf".to_string(),
        verification_steps: vec![tr(
            language,
            "Verificar mediante `net accounts /domain` y lectura ADSI de `ms-DS-MachineAccountQuota` que los nuevos parámetros están aplicados.",
            "Verify via `net accounts /domain` and ADSI lookup of `ms-DS-MachineAccountQuota` that updated thresholds are enforced.",
        )
        .to_string()],
        context: RemediationContext::Ad007 {
            domain_dn: snapshot.domain.distinguished_name.clone(),
            pdc_emulator: snapshot.domain.pdc_emulator.clone(),
            min_pwd_length: min_len,
            lockout_threshold: lockout,
            machine_account_quota: maq,
        },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}

fn format_fgpp_context(snapshot: &Snapshot, language: Language) -> String {
    let fgpp = &snapshot.domain.password_policy.fine_grained_policies;
    if fgpp.is_empty() {
        return tr(
            language,
            "No se detectaron políticas granulares (FGPP / PSO) adicionales.",
            "No Fine-Grained Password Policies (FGPP / PSO) detected.",
        )
        .to_string();
    }

    let names: Vec<String> = fgpp
        .iter()
        .map(|p| {
            format!(
                "{} (min_len={}, lockout={}, applies_to={})",
                p.name,
                p.min_pwd_length,
                p.lockout_threshold,
                p.applies_to_dns.len()
            )
        })
        .collect();
    match language {
        Language::Es => format!(
            "Contexto FGPP detectado ({}): {}.",
            fgpp.len(),
            names.join("; ")
        ),
        Language::En => format!(
            "FGPP context detected ({}): {}.",
            fgpp.len(),
            names.join("; ")
        ),
    }
}
