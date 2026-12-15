//! Cálculo determinístico de `risk_score`, bandas de riesgo y confianza de cobertura.

use crate::model::{
    CheckCoverage, CoverageConfidence, CoverageStatus, Finding, FindingStatus, Language,
    RemediationTier, RiskLevel, ScoreBreakdown, Severity,
};

/// Peso base `W_i` por severidad cuando `status == "fail"`.
pub fn base_weight(status: FindingStatus, severity: Severity) -> f64 {
    if status != FindingStatus::Fail {
        return 0.0;
    }
    match severity {
        Severity::Critical => 30.0,
        Severity::High => 18.0,
        Severity::Medium => 9.0,
        Severity::Low => 3.0,
        Severity::Info => 0.0,
    }
}

/// Multiplicador logarítmico por radio de explosión:
/// `M_i = min(1.5, 1.0 + 0.15 * ln(n_i))` para `n_i >= 1`.
pub fn blast_radius_multiplier(affected_count: usize) -> f64 {
    let n = affected_count.max(1) as f64;
    (1.0 + 0.15 * n.ln()).min(1.5)
}

/// Contribución de riesgo individual (`W_i * M_i`) de un hallazgo.
pub fn compute_risk_contribution(status: FindingStatus, severity: Severity, affected_count: usize) -> f64 {
    let w = base_weight(status, severity);
    if w == 0.0 {
        0.0
    } else {
        w * blast_radius_multiplier(affected_count)
    }
}

/// Calcula el desglose completo de puntuación, `risk_score` (0..=100) y `risk_level`.
pub fn calculate_score(findings: &[Finding]) -> (u8, RiskLevel, ScoreBreakdown) {
    let mut raw_exposure = 0.0_f64;
    let mut critical_fail_count = 0_usize;
    let mut high_fail_count = 0_usize;
    let mut medium_fail_count = 0_usize;
    let mut low_fail_count = 0_usize;
    let mut info_count = 0_usize;
    let mut rules_passed = 0_usize;
    let mut rules_failed = 0_usize;
    let mut rules_indeterminate = 0_usize;

    for finding in findings {
        match finding.status {
            FindingStatus::Fail => {
                rules_failed += 1;
                raw_exposure += finding.risk_contribution;
                match finding.severity {
                    Severity::Critical => critical_fail_count += 1,
                    Severity::High => high_fail_count += 1,
                    Severity::Medium => medium_fail_count += 1,
                    Severity::Low => low_fail_count += 1,
                    Severity::Info => info_count += 1,
                }
            }
            FindingStatus::Pass => {
                rules_passed += 1;
                if finding.severity == Severity::Info {
                    info_count += 1;
                }
            }
            FindingStatus::Indeterminate => {
                rules_indeterminate += 1;
                if finding.severity == Severity::Info {
                    info_count += 1;
                }
            }
        }
    }

    let normalized_score = (100.0 * (1.0 - (-raw_exposure / 75.0).exp())).clamp(0.0, 100.0);

    let floor_applied: u8 = if critical_fail_count >= 3 {
        80
    } else if critical_fail_count >= 1 {
        55
    } else if high_fail_count >= 1 {
        30
    } else {
        0
    };

    let risk_score = normalized_score
        .max(f64::from(floor_applied))
        .round()
        .clamp(0.0, 100.0) as u8;

    let risk_level = match risk_score {
        0..=15 => RiskLevel::Low,
        16..=39 => RiskLevel::Moderate,
        40..=69 => RiskLevel::High,
        _ => RiskLevel::Critical,
    };

    let breakdown = ScoreBreakdown {
        raw_exposure,
        normalized_score,
        floor_applied,
        critical_count: critical_fail_count,
        high_count: high_fail_count,
        medium_count: medium_fail_count,
        low_count: low_fail_count,
        info_count,
        rules_passed,
        rules_failed,
        rules_indeterminate,
    };

    (risk_score, risk_level, breakdown)
}

/// Determina `coverage_confidence` a partir de `CheckCoverage` y los hallazgos evaluados.
///
/// - `complete`: todas las fuentes están `complete` y no hay reglas `indeterminate`.
/// - `degraded`: alguna fuente está `failed` o alguna regla resultó `indeterminate`.
/// - `partial`: alguna fuente está `partial` o `skipped` sin fallos críticos ni `indeterminate`.
pub fn calculate_coverage_confidence(
    coverage: &CheckCoverage,
    findings: &[Finding],
) -> CoverageConfidence {
    let statuses = [
        coverage.ldap_users,
        coverage.ldap_computers,
        coverage.ldap_groups,
        coverage.domain_policy,
        coverage.dc_smb_signing,
        coverage.dc_ldap_signing,
        coverage.dc_print_spooler,
        coverage.acls_critical_objects,
        coverage.gpo_sysvol,
    ];

    let has_indeterminate = findings
        .iter()
        .any(|f| f.status == FindingStatus::Indeterminate);

    if has_indeterminate || statuses.contains(&CoverageStatus::Failed) {
        return CoverageConfidence::Degraded;
    }

    if statuses.contains(&CoverageStatus::Partial) || statuses.contains(&CoverageStatus::Skipped) {
        return CoverageConfidence::Partial;
    }

    CoverageConfidence::Complete
}

/// Cuenta los planes de remediación por tier (`quick_win` vs `sensitive_change`).
pub fn count_remediation_tiers(findings: &[Finding]) -> (usize, usize) {
    let mut quick_wins = 0_usize;
    let mut sensitive_changes = 0_usize;

    for finding in findings {
        if let Some(plan) = &finding.remediation {
            match plan.tier {
                RemediationTier::QuickWin => quick_wins += 1,
                RemediationTier::SensitiveChange => sensitive_changes += 1,
            }
        }
    }

    (quick_wins, sensitive_changes)
}

/// Genera puntos destacados ejecutivos (`executive_highlights`) en el idioma solicitado.
pub fn build_executive_highlights(
    risk_score: u8,
    risk_level: RiskLevel,
    coverage_confidence: CoverageConfidence,
    breakdown: &ScoreBreakdown,
    findings: &[Finding],
    language: Language,
) -> Vec<String> {
    let mut highlights = Vec::new();

    match language {
        Language::Es => {
            let level_label = match risk_level {
                RiskLevel::Low => "bajo",
                RiskLevel::Moderate => "moderado",
                RiskLevel::High => "alto",
                RiskLevel::Critical => "crítico",
            };
            highlights.push(format!(
                "Puntaje global de riesgo: {risk_score}/100 (nivel {level_label}). Reglas evaluadas: {} fallidas, {} aprobadas, {} indeterminadas.",
                breakdown.rules_failed, breakdown.rules_passed, breakdown.rules_indeterminate
            ));

            if breakdown.critical_count > 0 || breakdown.high_count > 0 {
                highlights.push(format!(
                    "Hallazgos prioritarios: {} críticos y {} altos que requieren atención inmediata.",
                    breakdown.critical_count, breakdown.high_count
                ));
            } else if breakdown.rules_failed == 0 && breakdown.rules_indeterminate == 0 {
                highlights.push(
                    "No se detectaron exposiciones en las 8 reglas críticas evaluadas del dominio."
                        .to_string(),
                );
            }

            let (quick_wins, sensitive_changes) = count_remediation_tiers(findings);
            if quick_wins > 0 || sensitive_changes > 0 {
                highlights.push(format!(
                    "Plan de acción: {quick_wins} victorias rápidas (quick wins) de bajo riesgo operativo y {sensitive_changes} cambios sensibles que requieren ventana de mantenimiento."
                ));
            }

            match coverage_confidence {
                CoverageConfidence::Complete => highlights.push(
                    "Cobertura de recolección completa: todas las fuentes LDAP, SYSVOL y sondas de DC respondieron correctamente."
                        .to_string(),
                ),
                CoverageConfidence::Partial => highlights.push(
                    "Cobertura parcial: alguna fuente auxiliar estuvo omitida o parcial; revise las advertencias del recolector."
                        .to_string(),
                ),
                CoverageConfidence::Degraded => highlights.push(
                    "Cobertura degradada: al menos una sonda o consulta crítica falló o dejó reglas en estado indeterminado; valide manualmente los DC inaccesibles."
                        .to_string(),
                ),
            }
        }
        Language::En => {
            let level_label = match risk_level {
                RiskLevel::Low => "low",
                RiskLevel::Moderate => "moderate",
                RiskLevel::High => "high",
                RiskLevel::Critical => "critical",
            };
            highlights.push(format!(
                "Overall risk score: {risk_score}/100 ({level_label}). Rules evaluated: {} failed, {} passed, {} indeterminate.",
                breakdown.rules_failed, breakdown.rules_passed, breakdown.rules_indeterminate
            ));

            if breakdown.critical_count > 0 || breakdown.high_count > 0 {
                highlights.push(format!(
                    "Priority findings: {} critical and {} high findings require immediate attention.",
                    breakdown.critical_count, breakdown.high_count
                ));
            } else if breakdown.rules_failed == 0 && breakdown.rules_indeterminate == 0 {
                highlights.push(
                    "No exposures detected across the 8 evaluated Active Directory rules."
                        .to_string(),
                );
            }

            let (quick_wins, sensitive_changes) = count_remediation_tiers(findings);
            if quick_wins > 0 || sensitive_changes > 0 {
                highlights.push(format!(
                    "Action plan: {quick_wins} low-risk quick wins and {sensitive_changes} sensitive changes requiring a maintenance window."
                ));
            }

            match coverage_confidence {
                CoverageConfidence::Complete => highlights.push(
                    "Complete collection coverage: all LDAP, SYSVOL, and DC probes succeeded."
                        .to_string(),
                ),
                CoverageConfidence::Partial => highlights.push(
                    "Partial collection coverage: at least one source was partial or skipped; review collector warnings."
                        .to_string(),
                ),
                CoverageConfidence::Degraded => highlights.push(
                    "Degraded collection coverage: at least one critical source failed or left rules indeterminate; verify unreachable DCs manually."
                        .to_string(),
                ),
            }
        }
    }

    highlights
}
