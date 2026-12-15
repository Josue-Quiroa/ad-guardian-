//! Evaluación de las 8 reglas determinísticas (`AD-001`..`AD-008`).

pub mod ad001_kerberoast;
pub mod ad002_asrep;
pub mod ad003_dc_signing;
pub mod ad004_print_spooler;
pub mod ad005_unconstrained_delegation;
pub mod ad006_stale_privileged;
pub mod ad007_domain_policy;
pub mod ad008_dangerous_acls;

use serde_json::{Map, Value};

use crate::model::{
    AffectedObject, BreakingChangeRisk, Finding, FindingStatus, Language, RemediationTier, RuleId,
    Severity, Snapshot,
};
use crate::scoring::compute_risk_contribution;

/// Datos de semilla de remediación producidos por cada regla fallida para generar `.ps1` y `RemediationPlan`.
#[derive(Debug, Clone)]
pub struct RemediationSeed {
    pub rule_id: RuleId,
    pub tier: RemediationTier,
    pub breaking_change_risk: BreakingChangeRisk,
    pub breaking_change_explanation: String,
    pub prerequisites: Vec<String>,
    pub manual_steps: Vec<String>,
    pub preview_command: String,
    pub verification_steps: Vec<String>,
    pub context: RemediationContext,
}

/// Contexto tipado por regla para generar scripts PowerShell Zero-Trust.
#[derive(Debug, Clone)]
pub enum RemediationContext {
    Ad001 {
        targets: Vec<UserTarget>,
    },
    Ad002 {
        targets: Vec<UserTarget>,
    },
    Ad003 {
        dcs: Vec<DcTarget>,
    },
    Ad004 {
        dcs: Vec<DcTarget>,
    },
    Ad005 {
        targets: Vec<DelegationTarget>,
    },
    Ad006 {
        targets: Vec<StaleUserTarget>,
    },
    Ad007 {
        domain_dn: String,
        pdc_emulator: Option<String>,
        min_pwd_length: Option<u32>,
        lockout_threshold: Option<u32>,
        machine_account_quota: Option<u32>,
    },
    Ad008 {
        aces: Vec<AclTarget>,
    },
}

/// Objetivo usuario para AD-001 y AD-002.
#[derive(Debug, Clone)]
pub struct UserTarget {
    pub sam_account_name: String,
    pub distinguished_name: String,
    pub object_sid: String,
    pub user_account_control: u32,
    pub supported_encryption_types: Option<u32>,
    pub is_privileged: bool,
}

/// Objetivo Domain Controller para AD-003 y AD-004.
#[derive(Debug, Clone)]
pub struct DcTarget {
    pub hostname: String,
    pub sam_account_name: String,
    pub distinguished_name: String,
    pub object_sid: String,
    pub is_rodc: bool,
    pub smb_not_required: bool,
    pub ldap_not_required: bool,
    pub spooler_running_or_enabled: bool,
    pub has_shared_printers: Option<bool>,
}

/// Objetivo equipo o usuario con delegación sin restricciones para AD-005.
#[derive(Debug, Clone)]
pub struct DelegationTarget {
    pub sam_account_name: String,
    pub distinguished_name: String,
    pub object_sid: String,
    pub object_type: String,
    pub user_account_control: u32,
}

/// Objetivo usuario privilegiado inactivo o sin expiración para AD-006.
#[derive(Debug, Clone)]
pub struct StaleUserTarget {
    pub sam_account_name: String,
    pub distinguished_name: String,
    pub object_sid: String,
    pub user_account_control: u32,
    pub inactive_days: Option<i64>,
    pub password_never_expires: bool,
}

/// Objetivo ACE peligroso para AD-008.
#[derive(Debug, Clone)]
pub struct AclTarget {
    pub target_dn: String,
    pub target_name: String,
    pub trustee_sid: String,
    pub trustee_name: Option<String>,
    pub rights: Vec<String>,
    pub rights_mask: u64,
    pub object_type_guid: Option<String>,
    pub inheritance_type: String,
}

/// Resultado de evaluación de una sola regla antes de emitir scripts.
#[derive(Debug, Clone)]
pub struct RuleEvaluation {
    pub finding: Finding,
    pub remediation_seed: Option<RemediationSeed>,
}

/// Evalúa las 8 reglas `AD-001`..`AD-008` en orden determinístico.
pub fn evaluate_all_rules(snapshot: &Snapshot, language: Language) -> Vec<RuleEvaluation> {
    vec![
        ad001_kerberoast::evaluate(snapshot, language),
        ad002_asrep::evaluate(snapshot, language),
        ad003_dc_signing::evaluate(snapshot, language),
        ad004_print_spooler::evaluate(snapshot, language),
        ad005_unconstrained_delegation::evaluate(snapshot, language),
        ad006_stale_privileged::evaluate(snapshot, language),
        ad007_domain_policy::evaluate(snapshot, language),
        ad008_dangerous_acls::evaluate(snapshot, language),
    ]
}

/// Selecciona texto localizado según `Language`.
pub(crate) fn tr<'a>(language: Language, es: &'a str, en: &'a str) -> &'a str {
    match language {
        Language::Es => es,
        Language::En => en,
    }
}

/// Construye un `Finding` garantizando `risk_contribution` coherente.
#[allow(clippy::too_many_arguments)]
pub(crate) fn make_finding(
    rule_id: RuleId,
    title: String,
    status: FindingStatus,
    severity: Severity,
    category: String,
    mitre_attack: Vec<String>,
    affected_objects: Vec<AffectedObject>,
    executive_summary: String,
    technical_details: String,
) -> Finding {
    let affected_count = affected_objects.len();
    let risk_contribution = compute_risk_contribution(status, severity, affected_count);
    Finding {
        rule_id,
        title,
        status,
        severity,
        category,
        mitre_attack,
        affected_count,
        risk_contribution,
        executive_summary,
        technical_details,
        affected_objects,
        remediation: None,
    }
}

/// Helper para insertar pares clave-valor en un mapa JSON de evidencia.
pub(crate) fn ev_str(map: &mut Map<String, Value>, k: &str, v: impl Into<String>) {
    map.insert(k.to_string(), Value::String(v.into()));
}

pub(crate) fn ev_bool(map: &mut Map<String, Value>, k: &str, v: bool) {
    map.insert(k.to_string(), Value::Bool(v));
}

pub(crate) fn ev_u64(map: &mut Map<String, Value>, k: &str, v: u64) {
    map.insert(k.to_string(), Value::from(v));
}

pub(crate) fn non_empty_display(primary: Option<&str>, fallback: &str) -> String {
    match primary {
        Some(s) if !s.trim().is_empty() => s.to_string(),
        _ => fallback.to_string(),
    }
}
