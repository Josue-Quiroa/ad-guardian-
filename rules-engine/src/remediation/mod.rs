//! Generación segura (Zero-Trust) de scripts PowerShell 5.1, respaldo y manifiesto SHA-256.

pub mod templates;

use std::fs;
use std::path::Path;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::model::{
    GeneratedScriptEntry, Language, RemediationManifest, RemediationPlan, RuleId, ScriptKind,
};
use crate::rules::RemediationSeed;
use crate::EngineError;

/// Valida estrictamente un SID de Windows (`^S-1-\d+(-\d+)+$`).
pub fn validate_sid(sid: &str) -> Result<(), EngineError> {
    let re = Regex::new(r"^S-1-\d+(-\d+)+$").expect("valid SID regex");
    if !re.is_match(sid) {
        return Err(EngineError::SecurityValidation(format!(
            "SID inválido detectado: '{sid}'"
        )));
    }
    Ok(())
}

/// Valida estrictamente un UUID/GUID estándar (`8-4-4-4-12` hexadecimal).
pub fn validate_guid(guid: &str) -> Result<(), EngineError> {
    let re = Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .expect("valid GUID regex");
    if !re.is_match(guid) {
        return Err(EngineError::SecurityValidation(format!(
            "GUID inválido detectado: '{guid}'"
        )));
    }
    Ok(())
}

/// Escapa un valor no confiable como literal de cadena PowerShell entre comillas simples `'...'`.
///
/// Reglas Zero-Trust:
/// - Rechaza `\r`, `\n`, `\0` (y caracteres de control ASCII `< 0x20` o `0x7F`, así como separadores Unicode U+2028/U+2029/U+0085).
/// - Normaliza comillas simples tipográficas (`\u{2018}`, `\u{2019}`, `\u{201A}`, `\u{201B}`) porque PowerShell 5.1 las interpreta como delimitadores de cadena.
/// - Escapa `'` -> `''`.
pub fn ps_single_quoted_literal(raw: &str) -> Result<String, EngineError> {
    if raw.chars().any(|c| {
        c == '\r'
            || c == '\n'
            || c == '\0'
            || c.is_control()
            || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')
    }) {
        return Err(EngineError::SecurityValidation(
            "Valor contiene caracteres de control prohibidos (\\r, \\n, \\0) para literal PowerShell"
                .to_string(),
        ));
    }

    let mut escaped = String::with_capacity(raw.len() + 4);
    escaped.push('\'');
    for ch in raw.chars() {
        match ch {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => escaped.push_str("''"),
            other => escaped.push(other),
        }
    }
    escaped.push('\'');
    Ok(escaped)
}

/// Calcula el digest SHA-256 hexadecimal en minúsculas de un arreglo de bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Genera `remediate_<RULE_ID>.ps1`, `rollback_<RULE_ID>.ps1` y `manifest.sha256` en `remediation_dir`,
/// devolviendo los `RemediationPlan` actualizados y el `RemediationManifest`.
pub fn generate_remediation_artifacts(
    seeds: &[(usize, RemediationSeed)],
    remediation_dir: &Path,
    language: Language,
) -> Result<(Vec<(usize, RemediationPlan)>, RemediationManifest), EngineError> {
    fs::create_dir_all(remediation_dir)?;

    let mut plans = Vec::with_capacity(seeds.len());
    let mut manifest_entries = Vec::new();
    let mut manifest_lines = Vec::new();

    for (finding_idx, seed) in seeds {
        let rule_str = seed.rule_id.as_str();
        let remediate_filename = format!("remediate_{rule_str}.ps1");
        let rollback_filename = format!("rollback_{rule_str}.ps1");

        let (remediate_content, rollback_content) = templates::render_rule_scripts(seed, language)?;

        let remediate_path = remediation_dir.join(&remediate_filename);
        let rollback_path = remediation_dir.join(&rollback_filename);

        fs::write(&remediate_path, remediate_content.as_bytes())?;
        fs::write(&rollback_path, rollback_content.as_bytes())?;

        let remediate_hash = sha256_hex(remediate_content.as_bytes());
        let rollback_hash = sha256_hex(rollback_content.as_bytes());

        manifest_entries.push(GeneratedScriptEntry {
            rule_id: seed.rule_id,
            filename: remediate_filename.clone(),
            kind: ScriptKind::Remediate,
            sha256: remediate_hash.clone(),
        });
        manifest_entries.push(GeneratedScriptEntry {
            rule_id: seed.rule_id,
            filename: rollback_filename.clone(),
            kind: ScriptKind::Rollback,
            sha256: rollback_hash.clone(),
        });

        manifest_lines.push(format!("{remediate_hash}  {remediate_filename}"));
        manifest_lines.push(format!("{rollback_hash}  {rollback_filename}"));

        let plan = RemediationPlan {
            tier: seed.tier,
            breaking_change_risk: seed.breaking_change_risk,
            breaking_change_explanation: seed.breaking_change_explanation.clone(),
            prerequisites: seed.prerequisites.clone(),
            manual_steps: seed.manual_steps.clone(),
            script_file: Some(remediate_filename),
            rollback_file: Some(rollback_filename),
            script_sha256: Some(remediate_hash),
            rollback_sha256: Some(rollback_hash),
            preview_command: Some(seed.preview_command.clone()),
            verification_steps: seed.verification_steps.clone(),
        };
        plans.push((*finding_idx, plan));
    }

    let manifest_filename = "manifest.sha256".to_string();
    let manifest_body = if manifest_lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", manifest_lines.join("\n"))
    };
    let manifest_path = remediation_dir.join(&manifest_filename);
    fs::write(&manifest_path, manifest_body.as_bytes())?;
    let manifest_sha256 = sha256_hex(manifest_body.as_bytes());

    let manifest = RemediationManifest {
        manifest_file: Some(manifest_filename),
        manifest_sha256: Some(manifest_sha256),
        generated_scripts: manifest_entries,
    };

    Ok((plans, manifest))
}

/// Construye un resumen seguro para mensajes en reglas que requieran citar un `RuleId`.
pub fn script_filenames_for_rule(rule_id: RuleId) -> (String, String) {
    let r = rule_id.as_str();
    (format!("remediate_{r}.ps1"), format!("rollback_{r}.ps1"))
}
