//! Estructuras serializables para `#/$defs/AuditResult` en `contracts/schema.json`.

use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::snapshot::CollectorWarning;

/// Idioma de salida soportado para reportes, hallazgos y scripts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, ValueEnum, Default)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    Es,
    En,
}

/// Identificador canónico de regla MVP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
pub enum RuleId {
    #[serde(rename = "AD-001")]
    Ad001,
    #[serde(rename = "AD-002")]
    Ad002,
    #[serde(rename = "AD-003")]
    Ad003,
    #[serde(rename = "AD-004")]
    Ad004,
    #[serde(rename = "AD-005")]
    Ad005,
    #[serde(rename = "AD-006")]
    Ad006,
    #[serde(rename = "AD-007")]
    Ad007,
    #[serde(rename = "AD-008")]
    Ad008,
}

impl RuleId {
    /// Devuelve el código textual exacto (`"AD-001"`..`"AD-008"`).
    pub fn as_str(self) -> &'static str {
        match self {
            RuleId::Ad001 => "AD-001",
            RuleId::Ad002 => "AD-002",
            RuleId::Ad003 => "AD-003",
            RuleId::Ad004 => "AD-004",
            RuleId::Ad005 => "AD-005",
            RuleId::Ad006 => "AD-006",
            RuleId::Ad007 => "AD-007",
            RuleId::Ad008 => "AD-008",
        }
    }
}

/// Severidad de un hallazgo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

/// Estado de evaluación de una regla.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Fail,
    Pass,
    Indeterminate,
}

/// Banda de riesgo global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

/// Nivel de confianza de cobertura del snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageConfidence {
    Complete,
    Partial,
    Degraded,
}

/// Nivel de priorización de remediación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationTier {
    QuickWin,
    SensitiveChange,
}

/// Riesgo operativo de ruptura al aplicar remediación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakingChangeRisk {
    None,
    Low,
    Medium,
    High,
}

/// Tipo de script generado en el manifiesto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptKind {
    Remediate,
    Rollback,
}

/// Resultado completo emitido por `ad-guardian-engine`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditResult {
    pub schema_type: String,
    pub schema_version: String,
    pub metadata: AuditMetadata,
    pub summary: AuditSummary,
    pub findings: Vec<Finding>,
    pub remediation_manifest: RemediationManifest,
}

/// Metadatos de la ejecución de auditoría.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditMetadata {
    pub audit_id: String,
    pub engine_version: String,
    pub analyzed_at_utc: DateTime<Utc>,
    pub snapshot_id: String,
    pub snapshot_collected_at_utc: DateTime<Utc>,
    pub domain_dns_root: String,
    pub domain_netbios_name: String,
    pub domain_sid: String,
    pub functional_level_name: String,
    pub language: Language,
}

/// Desglose determinístico de puntuación de riesgo.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreBreakdown {
    pub raw_exposure: f64,
    pub normalized_score: f64,
    pub floor_applied: u8,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub rules_passed: usize,
    pub rules_failed: usize,
    pub rules_indeterminate: usize,
}

/// Resumen ejecutivo de auditoría.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSummary {
    pub risk_score: u8,
    pub risk_level: RiskLevel,
    pub coverage_confidence: CoverageConfidence,
    pub score_breakdown: ScoreBreakdown,
    pub quick_wins_count: usize,
    pub sensitive_changes_count: usize,
    pub collector_warnings: Vec<CollectorWarning>,
    pub executive_highlights: Vec<String>,
}

/// Objeto individual afectado por un hallazgo.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedObject {
    pub id: String,
    pub display_name: String,
    pub distinguished_name: Option<String>,
    pub object_type: String,
    pub risk_tag: Option<String>,
    pub evidence: Map<String, Value>,
}

/// Plan de remediación y respaldo asociado a un hallazgo fallido.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationPlan {
    pub tier: RemediationTier,
    pub breaking_change_risk: BreakingChangeRisk,
    pub breaking_change_explanation: String,
    pub prerequisites: Vec<String>,
    pub manual_steps: Vec<String>,
    pub script_file: Option<String>,
    pub rollback_file: Option<String>,
    pub script_sha256: Option<String>,
    pub rollback_sha256: Option<String>,
    pub preview_command: Option<String>,
    pub verification_steps: Vec<String>,
}

/// Hallazgo individual de una regla (`AD-001`..`AD-008`).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule_id: RuleId,
    pub title: String,
    pub status: FindingStatus,
    pub severity: Severity,
    pub category: String,
    pub mitre_attack: Vec<String>,
    pub affected_count: usize,
    pub risk_contribution: f64,
    pub executive_summary: String,
    pub technical_details: String,
    pub affected_objects: Vec<AffectedObject>,
    pub remediation: Option<RemediationPlan>,
}

/// Entrada de script registrado en `manifest.sha256`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedScriptEntry {
    pub rule_id: RuleId,
    pub filename: String,
    pub kind: ScriptKind,
    pub sha256: String,
}

/// Manifiesto de integridad de scripts generados.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationManifest {
    pub manifest_file: Option<String>,
    pub manifest_sha256: Option<String>,
    pub generated_scripts: Vec<GeneratedScriptEntry>,
}
