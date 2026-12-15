//! `reporting` — Generador de reportes HTML/PDF 100% offline y white-label
//! con CSP estricto y escape HTML obligatorio para `ad-guardian`.

pub mod charts;
pub mod escape;
pub mod logo;
pub mod model;
pub mod renderer;
pub mod styles;

use std::fs;
use std::path::Path;

use thiserror::Error;

use crate::logo::{load_and_validate_logo, LogoError};
use crate::model::{AuditResult, ModelError};
use crate::renderer::{render_html_report, ReportOptions};

/// Versión del contrato de datos JSON Schema (`contracts/schema.json`).
pub const CONTRACT_SCHEMA_VERSION: &str = "1.0.0";

/// Errores de alto nivel del generador de reportes.
#[derive(Debug, Error)]
pub enum ReportError {
    #[error(transparent)]
    Model(#[from] ModelError),
    #[error(transparent)]
    Logo(#[from] LogoError),
    #[error("No se pudo escribir el reporte HTML en '{path}': {source}")]
    OutputIo {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Argumentos de configuración para generar un reporte desde disco.
#[derive(Debug, Clone)]
pub struct GenerateReportConfig<'a> {
    pub input_path: &'a Path,
    pub output_path: &'a Path,
    pub client_name: Option<&'a str>,
    pub msp_name: Option<&'a str>,
    pub logo_path: Option<&'a Path>,
}

/// Lee `audit_result.json`, valida opcionalmente el logotipo y escribe el reporte HTML offline.
pub fn generate_report(config: &GenerateReportConfig<'_>) -> Result<(), ReportError> {
    let audit = AuditResult::from_file(config.input_path)?;
    let validated_logo = match config.logo_path {
        Some(path) => Some(load_and_validate_logo(path)?),
        None => None,
    };

    let options = ReportOptions {
        client_name: config.client_name,
        msp_name: config.msp_name,
        logo: validated_logo.as_ref(),
    };

    let html = render_html_report(&audit, &options);

    if let Some(parent) = config.output_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| ReportError::OutputIo {
                path: config.output_path.display().to_string(),
                source,
            })?;
        }
    }

    fs::write(config.output_path, html.as_bytes()).map_err(|source| ReportError::OutputIo {
        path: config.output_path.display().to_string(),
        source,
    })?;

    Ok(())
}
