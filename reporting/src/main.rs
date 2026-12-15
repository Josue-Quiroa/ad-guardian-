//! CLI `ad-guardian-report` para generar reportes ejecutivos/técnicos HTML offline.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use reporting::{generate_report, GenerateReportConfig};

#[derive(Debug, Parser)]
#[command(
    name = "ad-guardian-report",
    version,
    about = "Generador de reportes HTML/PDF 100% offline para auditorías de Active Directory"
)]
struct Cli {
    /// Ruta al archivo audit_result.json generado por ad-guardian-engine.
    #[arg(long, value_name = "ARCHIVO")]
    input: PathBuf,

    /// Ruta de salida para el reporte HTML autocontenido.
    #[arg(long, value_name = "ARCHIVO")]
    output: PathBuf,

    /// Nombre de la organización o cliente (white-label).
    #[arg(long, value_name = "NOMBRE")]
    client_name: Option<String>,

    /// Nombre del MSP o consultora emisora del informe.
    #[arg(long, value_name = "MSP")]
    msp_name: Option<String>,

    /// Ruta a un logotipo PNG o JPEG (<= 1 MB). SVG y otros formatos son rechazados.
    #[arg(long, value_name = "RUTA")]
    logo_path: Option<PathBuf>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    let cfg = GenerateReportConfig {
        input_path: &cli.input,
        output_path: &cli.output,
        client_name: cli.client_name.as_deref(),
        msp_name: cli.msp_name.as_deref(),
        logo_path: cli.logo_path.as_deref(),
    };

    match generate_report(&cfg) {
        Ok(()) => {
            println!(
                "Reporte HTML offline generado correctamente en '{}'",
                cli.output.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error al generar el reporte: {err}");
            ExitCode::FAILURE
        }
    }
}
