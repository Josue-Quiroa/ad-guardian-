//! CLI `ad-guardian-engine`: evalúa un `snapshot.json` y genera `audit_result.json` + scripts PowerShell.

use std::path::PathBuf;
use std::process;

use clap::Parser;

use rules_engine::model::Language;
use rules_engine::{load_snapshot, run_audit, write_audit_result};

#[derive(Debug, Parser)]
#[command(
    name = "ad-guardian-engine",
    version,
    about = "Motor determinístico de evaluación Active Directory (AD-001..AD-008) y generador de remediación segura"
)]
struct Cli {
    /// Ruta del archivo snapshot.json generado por core-collector.
    #[arg(long, value_name = "SNAPSHOT_JSON")]
    input: PathBuf,

    /// Ruta de salida para audit_result.json.
    #[arg(long, value_name = "AUDIT_RESULT_JSON")]
    output: PathBuf,

    /// Directorio donde se generarán los scripts .ps1 y manifest.sha256.
    #[arg(long, value_name = "DIR")]
    remediation_dir: PathBuf,

    /// Idioma de salida para descripciones, resúmenes y mensajes de scripts (por defecto: es).
    #[arg(long, value_enum, default_value_t = Language::Es)]
    language: Language,
}

fn main() {
    let cli = Cli::parse();

    let snapshot = match load_snapshot(&cli.input) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("[ERROR] No se pudo cargar el snapshot '{}': {err}", cli.input.display());
            process::exit(1);
        }
    };

    let result = match run_audit(&snapshot, &cli.remediation_dir, cli.language) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("[ERROR] Falló la evaluación del motor de reglas: {err}");
            process::exit(2);
        }
    };

    if let Err(err) = write_audit_result(&result, &cli.output) {
        eprintln!("[ERROR] No se pudo escribir '{}': {err}", cli.output.display());
        process::exit(3);
    }

    println!(
        "[OK] Auditoría completada: risk_score={}/100 ({:?}), reglas_fallidas={}, scripts={}",
        result.summary.risk_score,
        result.summary.risk_level,
        result.summary.score_breakdown.rules_failed,
        result.remediation_manifest.generated_scripts.len()
    );
}
