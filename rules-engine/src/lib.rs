//! `rules-engine` — Motor determinístico de evaluación de reglas AD-001..AD-008
//! y generador seguro de scripts de remediación/rollback para `ad-guardian`.

pub mod model;
pub mod remediation;
pub mod rules;
pub mod scoring;

use std::fs;
use std::path::Path;

use chrono::Utc;
use thiserror::Error;
use uuid::Uuid;

use crate::model::{AuditMetadata, AuditResult, AuditSummary, Language, Snapshot};
use crate::remediation::{generate_remediation_artifacts, validate_guid, validate_sid};
use crate::rules::{evaluate_all_rules, RemediationSeed};
use crate::scoring::{
    build_executive_highlights, calculate_coverage_confidence, calculate_score,
    count_remediation_tiers,
};

/// Versión del contrato de datos JSON Schema (`contracts/schema.json`).
pub const CONTRACT_SCHEMA_VERSION: &str = "1.0.0";

/// Errores del motor de reglas y generador de remediación.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("Error de E/S: {0}")]
    Io(#[from] std::io::Error),

    #[error("Error de serialización/deserialización JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Contrato de snapshot inválido: {0}")]
    InvalidContract(String),

    #[error("Validación de seguridad Zero-Trust fallida: {0}")]
    SecurityValidation(String),
}

/// Lee y valida un `Snapshot` desde disco (tolerando BOM UTF-8 si existiera).
pub fn load_snapshot(path: &Path) -> Result<Snapshot, EngineError> {
    let raw = fs::read_to_string(path)?;
    let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let snapshot: Snapshot = serde_json::from_str(trimmed)?;
    validate_snapshot_contract(&snapshot)?;
    Ok(snapshot)
}

/// Valida invariantes mínimos del contrato `#/$defs/Snapshot`.
pub fn validate_snapshot_contract(snapshot: &Snapshot) -> Result<(), EngineError> {
    if snapshot.schema_type != "snapshot" {
        return Err(EngineError::InvalidContract(format!(
            "Se esperaba schema_type='snapshot', recibido '{}'",
            snapshot.schema_type
        )));
    }
    if snapshot.schema_version != CONTRACT_SCHEMA_VERSION {
        return Err(EngineError::InvalidContract(format!(
            "Se esperaba schema_version='{CONTRACT_SCHEMA_VERSION}', recibido '{}'",
            snapshot.schema_version
        )));
    }
    validate_guid(&snapshot.metadata.snapshot_id)?;
    validate_sid(&snapshot.domain.domain_sid)?;
    Ok(())
}

/// Ejecuta la auditoría completa (8 reglas, scoring, remediación `.ps1` y `manifest.sha256`).
pub fn run_audit(
    snapshot: &Snapshot,
    remediation_dir: &Path,
    language: Language,
) -> Result<AuditResult, EngineError> {
    validate_snapshot_contract(snapshot)?;

    let evaluations = evaluate_all_rules(snapshot, language);
    let mut findings = Vec::with_capacity(evaluations.len());
    let mut seeds: Vec<(usize, RemediationSeed)> = Vec::new();

    for (idx, eval) in evaluations.into_iter().enumerate() {
        findings.push(eval.finding);
        if let Some(seed) = eval.remediation_seed {
            seeds.push((idx, seed));
        }
    }

    let (plans, manifest) = generate_remediation_artifacts(&seeds, remediation_dir, language)?;
    for (idx, plan) in plans {
        findings[idx].remediation = Some(plan);
    }

    let (risk_score, risk_level, score_breakdown) = calculate_score(&findings);
    let coverage_confidence =
        calculate_coverage_confidence(&snapshot.metadata.check_coverage, &findings);
    let (quick_wins_count, sensitive_changes_count) = count_remediation_tiers(&findings);
    let executive_highlights = build_executive_highlights(
        risk_score,
        risk_level,
        coverage_confidence,
        &score_breakdown,
        &findings,
        language,
    );

    Ok(AuditResult {
        schema_type: "audit_result".to_string(),
        schema_version: CONTRACT_SCHEMA_VERSION.to_string(),
        metadata: AuditMetadata {
            audit_id: Uuid::new_v4().to_string(),
            engine_version: env!("CARGO_PKG_VERSION").to_string(),
            analyzed_at_utc: Utc::now(),
            snapshot_id: snapshot.metadata.snapshot_id.clone(),
            snapshot_collected_at_utc: snapshot.metadata.collected_at_utc,
            domain_dns_root: snapshot.domain.dns_root.clone(),
            domain_netbios_name: snapshot.domain.netbios_name.clone(),
            domain_sid: snapshot.domain.domain_sid.clone(),
            functional_level_name: snapshot.domain.functional_level_name.clone(),
            language,
        },
        summary: AuditSummary {
            risk_score,
            risk_level,
            coverage_confidence,
            score_breakdown,
            quick_wins_count,
            sensitive_changes_count,
            collector_warnings: snapshot.metadata.warnings.clone(),
            executive_highlights,
        },
        findings,
        remediation_manifest: manifest,
    })
}

/// Serializa el `AuditResult` en UTF-8 sin BOM hacia `output_path`.
pub fn write_audit_result(result: &AuditResult, output_path: &Path) -> Result<(), EngineError> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let json = serde_json::to_string_pretty(result)?;
    fs::write(output_path, json.as_bytes())?;
    Ok(())
}
