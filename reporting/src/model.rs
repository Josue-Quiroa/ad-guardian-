//! Modelos de datos del contrato `contracts/schema.json` (`#/$defs/AuditResult`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use chrono::DateTime;
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errores al cargar o validar un `AuditResult`.
#[derive(Debug, Error)]
pub enum ModelError {
    #[error("No se pudo leer el archivo de auditoría '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("Error al deserializar JSON de AuditResult: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Validación de contrato fallida: {0}")]
    ContractViolation(String),
}

/// Idioma soportado por el reporte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Es,
    En,
}

/// Nivel de riesgo global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

impl RiskLevel {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::Low => "Bajo",
            Self::Moderate => "Moderado",
            Self::High => "Alto",
            Self::Critical => "Crítico",
        }
    }

    /// Clase CSS asociada al nivel de riesgo.
    pub fn css_class(self) -> &'static str {
        match self {
            Self::Low => "risk-low",
            Self::Moderate => "risk-moderate",
            Self::High => "risk-high",
            Self::Critical => "risk-critical",
        }
    }
}

/// Confianza de cobertura de la recolección.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageConfidence {
    Complete,
    Partial,
    Degraded,
}

impl CoverageConfidence {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::Complete => "Completa",
            Self::Partial => "Parcial",
            Self::Degraded => "Degradada",
        }
    }

    /// Clase CSS asociada a la cobertura.
    pub fn css_class(self) -> &'static str {
        match self {
            Self::Complete => "cov-complete",
            Self::Partial => "cov-partial",
            Self::Degraded => "cov-degraded",
        }
    }
}

/// Identificadores canónicos de las 8 reglas MVP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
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
    /// Representación canónica (`AD-001`..`AD-008`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ad001 => "AD-001",
            Self::Ad002 => "AD-002",
            Self::Ad003 => "AD-003",
            Self::Ad004 => "AD-004",
            Self::Ad005 => "AD-005",
            Self::Ad006 => "AD-006",
            Self::Ad007 => "AD-007",
            Self::Ad008 => "AD-008",
        }
    }
}

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado de evaluación de una regla.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Fail,
    Pass,
    Indeterminate,
}

impl FindingStatus {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::Fail => "Fallido",
            Self::Pass => "Aprobado",
            Self::Indeterminate => "Indeterminado",
        }
    }

    /// Clase CSS asociada al estado.
    pub fn css_class(self) -> &'static str {
        match self {
            Self::Fail => "status-fail",
            Self::Pass => "status-pass",
            Self::Indeterminate => "status-indeterminate",
        }
    }
}

/// Severidad de un hallazgo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::Critical => "Crítica",
            Self::High => "Alta",
            Self::Medium => "Media",
            Self::Low => "Baja",
            Self::Info => "Informativa",
        }
    }

    /// Clase CSS asociada a la severidad.
    pub fn css_class(self) -> &'static str {
        match self {
            Self::Critical => "sev-critical",
            Self::High => "sev-high",
            Self::Medium => "sev-medium",
            Self::Low => "sev-low",
            Self::Info => "sev-info",
        }
    }
}

/// Nivel operativo de remediación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationTier {
    QuickWin,
    SensitiveChange,
}

impl RemediationTier {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::QuickWin => "Quick Win",
            Self::SensitiveChange => "Cambio Sensible",
        }
    }

    /// Clase CSS asociada al tier.
    pub fn css_class(self) -> &'static str {
        match self {
            Self::QuickWin => "tier-quick-win",
            Self::SensitiveChange => "tier-sensitive-change",
        }
    }
}

/// Riesgo de cambio disruptivo al aplicar una remediación.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakingChangeRisk {
    None,
    Low,
    Medium,
    High,
}

impl BreakingChangeRisk {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::None => "Ninguno",
            Self::Low => "Bajo",
            Self::Medium => "Medio",
            Self::High => "Alto",
        }
    }

    /// Clase CSS asociada al riesgo de ruptura.
    pub fn css_class(self) -> &'static str {
        match self {
            Self::None => "bcr-none",
            Self::Low => "bcr-low",
            Self::Medium => "bcr-medium",
            Self::High => "bcr-high",
        }
    }
}

/// Tipo de script generado en el manifiesto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptKind {
    Remediate,
    Rollback,
}

impl ScriptKind {
    /// Etiqueta legible en español.
    pub fn label_es(self) -> &'static str {
        match self {
            Self::Remediate => "Remediación",
            Self::Rollback => "Rollback",
        }
    }
}

/// Advertencia emitida por el recolector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorWarning {
    pub code: String,
    pub scope: String,
    pub target: Option<String>,
    pub message: String,
}

/// Metadatos de auditoría.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditMetadata {
    pub audit_id: String,
    pub engine_version: String,
    pub analyzed_at_utc: String,
    pub snapshot_id: String,
    pub snapshot_collected_at_utc: String,
    pub domain_dns_root: String,
    pub domain_netbios_name: String,
    pub domain_sid: String,
    pub functional_level_name: String,
    pub language: Language,
}

/// Desglose cuantitativo del puntaje de riesgo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreBreakdown {
    pub raw_exposure: f64,
    pub normalized_score: f64,
    pub floor_applied: u32,
    pub critical_count: u32,
    pub high_count: u32,
    pub medium_count: u32,
    pub low_count: u32,
    pub info_count: u32,
    pub rules_passed: u32,
    pub rules_failed: u32,
    pub rules_indeterminate: u32,
}

/// Resumen ejecutivo de la auditoría.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditSummary {
    pub risk_score: u8,
    pub risk_level: RiskLevel,
    pub coverage_confidence: CoverageConfidence,
    pub score_breakdown: ScoreBreakdown,
    pub quick_wins_count: u32,
    pub sensitive_changes_count: u32,
    pub collector_warnings: Vec<CollectorWarning>,
    pub executive_highlights: Vec<String>,
}

/// Objeto de Active Directory afectado por un hallazgo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedObject {
    pub id: String,
    pub display_name: String,
    pub distinguished_name: Option<String>,
    pub object_type: String,
    pub risk_tag: Option<String>,
    pub evidence: BTreeMap<String, serde_json::Value>,
}

/// Plan de remediación asociado a un hallazgo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub rule_id: RuleId,
    pub title: String,
    pub status: FindingStatus,
    pub severity: Severity,
    pub category: String,
    pub mitre_attack: Vec<String>,
    pub affected_count: u32,
    pub risk_contribution: f64,
    pub executive_summary: String,
    pub technical_details: String,
    pub affected_objects: Vec<AffectedObject>,
    pub remediation: Option<RemediationPlan>,
}

/// Entrada individual del manifiesto de scripts generados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedScriptEntry {
    pub rule_id: RuleId,
    pub filename: String,
    pub kind: ScriptKind,
    pub sha256: String,
}

/// Manifiesto de integridad de scripts de remediación y rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediationManifest {
    pub manifest_file: Option<String>,
    pub manifest_sha256: Option<String>,
    pub generated_scripts: Vec<GeneratedScriptEntry>,
}

/// Resultado completo de auditoría conforme a `contracts/schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditResult {
    pub schema_type: String,
    pub schema_version: String,
    pub metadata: AuditMetadata,
    pub summary: AuditSummary,
    pub findings: Vec<Finding>,
    pub remediation_manifest: RemediationManifest,
}

fn uuid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .expect("regex UUID válido")
    })
}

fn sid_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^S-1-\d+(-\d+)+$").expect("regex SID válido"))
}

fn sha256_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-f]{64}$").expect("regex SHA-256 válido"))
}

impl AuditResult {
    /// Carga y valida un `AuditResult` desde disco.
    pub fn from_file(path: &Path) -> Result<Self, ModelError> {
        let raw = fs::read_to_string(path).map_err(|source| ModelError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_json_str(&raw)
    }

    /// Deserializa y valida un `AuditResult` desde una cadena JSON.
    pub fn from_json_str(raw: &str) -> Result<Self, ModelError> {
        let parsed: Self = serde_json::from_str(raw)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Valida invariantes críticos del contrato `contracts/schema.json`.
    pub fn validate(&self) -> Result<(), ModelError> {
        if self.schema_type != "audit_result" {
            return Err(ModelError::ContractViolation(format!(
                "schema_type inválido: '{}' (esperado 'audit_result')",
                self.schema_type
            )));
        }
        if self.schema_version != "1.0.0" {
            return Err(ModelError::ContractViolation(format!(
                "schema_version inválido: '{}' (esperado '1.0.0')",
                self.schema_version
            )));
        }
        if self.findings.len() != 8 {
            return Err(ModelError::ContractViolation(format!(
                "findings debe contener exactamente 8 reglas (recibidas: {})",
                self.findings.len()
            )));
        }
        if self.summary.risk_score > 100 {
            return Err(ModelError::ContractViolation(format!(
                "risk_score fuera de rango 0..=100: {}",
                self.summary.risk_score
            )));
        }
        if !uuid_regex().is_match(&self.metadata.audit_id) {
            return Err(ModelError::ContractViolation(format!(
                "metadata.audit_id no es un UUID válido: '{}'",
                self.metadata.audit_id
            )));
        }
        if !uuid_regex().is_match(&self.metadata.snapshot_id) {
            return Err(ModelError::ContractViolation(format!(
                "metadata.snapshot_id no es un UUID válido: '{}'",
                self.metadata.snapshot_id
            )));
        }
        if !sid_regex().is_match(&self.metadata.domain_sid) {
            return Err(ModelError::ContractViolation(format!(
                "metadata.domain_sid no es un SID válido: '{}'",
                self.metadata.domain_sid
            )));
        }
        DateTime::parse_from_rfc3339(&self.metadata.analyzed_at_utc).map_err(|e| {
            ModelError::ContractViolation(format!(
                "metadata.analyzed_at_utc inválido '{}': {e}",
                self.metadata.analyzed_at_utc
            ))
        })?;
        DateTime::parse_from_rfc3339(&self.metadata.snapshot_collected_at_utc).map_err(|e| {
            ModelError::ContractViolation(format!(
                "metadata.snapshot_collected_at_utc inválido '{}': {e}",
                self.metadata.snapshot_collected_at_utc
            ))
        })?;
        if let Some(ref hash) = self.remediation_manifest.manifest_sha256 {
            if !sha256_regex().is_match(hash) {
                return Err(ModelError::ContractViolation(format!(
                    "remediation_manifest.manifest_sha256 inválido: '{hash}'"
                )));
            }
        }
        for entry in &self.remediation_manifest.generated_scripts {
            if !sha256_regex().is_match(&entry.sha256) {
                return Err(ModelError::ContractViolation(format!(
                    "SHA-256 inválido en generated_scripts para '{}': '{}'",
                    entry.filename, entry.sha256
                )));
            }
        }
        Ok(())
    }
}

/// Formatea un timestamp RFC 3339 como fecha/hora UTC legible (`YYYY-MM-DD HH:MM:SS UTC`).
pub fn format_utc_timestamp(raw: &str) -> String {
    match DateTime::parse_from_rfc3339(raw) {
        Ok(dt) => dt.naive_utc().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        Err(_) => raw.to_string(),
    }
}
