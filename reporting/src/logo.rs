//! Validación estricta de `--logo-path` e incrustación segura en Base64.
//!
//! Solo se aceptan imágenes PNG o JPEG verificadas por magic bytes y tamaño `<= 1 MB`.
//! SVG y cualquier otro formato son rechazados explícitamente para prevenir XSS vía logo.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::Regex;
use thiserror::Error;

/// Tamaño máximo permitido para el logotipo (1 MiB = 1_048_576 bytes).
pub const MAX_LOGO_BYTES: usize = 1_048_576;

/// Magic bytes oficiales de PNG (`89 50 4E 47 0D 0A 1A 0A`).
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// Magic bytes iniciales de JPEG (`FF D8 FF`).
const JPEG_MAGIC: &[u8; 3] = b"\xFF\xD8\xFF";

/// Errores posibles al cargar y validar el logotipo white-label.
#[derive(Debug, Error)]
pub enum LogoError {
    #[error("No se pudo acceder al archivo de logotipo '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("El logotipo '{path}' está vacío")]
    EmptyFile { path: String },
    #[error(
        "El logotipo '{path}' excede el límite máximo de 1 MB ({size} bytes > {max} bytes)"
    )]
    TooLarge {
        path: String,
        size: u64,
        max: usize,
    },
    #[error(
        "Formato de logotipo no permitido en '{path}': solo se aceptan PNG o JPEG válidos por magic bytes (SVG y otros formatos están prohibidos)"
    )]
    UnsupportedFormat { path: String },
}

/// Formato de imagen validado por magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoFormat {
    Png,
    Jpeg,
}

impl LogoFormat {
    /// Tipo MIME seguro correspondiente al formato.
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }
}

/// Logotipo validado listo para incrustarse como `data:image/...;base64,...`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLogo {
    pub format: LogoFormat,
    pub byte_len: usize,
    data_uri: String,
}

impl ValidatedLogo {
    /// URI `data:image/(png|jpeg);base64,...` segura para atributo `src` bajo CSP `img-src data:;`.
    pub fn data_uri(&self) -> &str {
        &self.data_uri
    }
}

fn safe_data_uri_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^data:image/(png|jpeg);base64,[A-Za-z0-9+/=]+$")
            .expect("regex data URI válido")
    })
}

/// Carga un archivo de logotipo desde disco y valida tamaño y magic bytes PNG/JPEG.
pub fn load_and_validate_logo(path: &Path) -> Result<ValidatedLogo, LogoError> {
    let path_str = path.display().to_string();
    let meta = fs::metadata(path).map_err(|source| LogoError::Io {
        path: path_str.clone(),
        source,
    })?;
    if meta.len() > MAX_LOGO_BYTES as u64 {
        return Err(LogoError::TooLarge {
            path: path_str,
            size: meta.len(),
            max: MAX_LOGO_BYTES,
        });
    }

    let bytes = fs::read(path).map_err(|source| LogoError::Io {
        path: path_str.clone(),
        source,
    })?;
    validate_logo_bytes(&bytes, &path_str)
}

/// Valida un buffer de imagen en memoria (útil para carga segura y pruebas unitarias).
pub fn validate_logo_bytes(bytes: &[u8], source_label: &str) -> Result<ValidatedLogo, LogoError> {
    if bytes.is_empty() {
        return Err(LogoError::EmptyFile {
            path: source_label.to_string(),
        });
    }
    if bytes.len() > MAX_LOGO_BYTES {
        return Err(LogoError::TooLarge {
            path: source_label.to_string(),
            size: bytes.len() as u64,
            max: MAX_LOGO_BYTES,
        });
    }

    let format = detect_magic_bytes(bytes).ok_or_else(|| LogoError::UnsupportedFormat {
        path: source_label.to_string(),
    })?;

    let encoded = STANDARD.encode(bytes);
    let data_uri = format!("data:{};base64,{}", format.mime_type(), encoded);
    debug_assert!(safe_data_uri_regex().is_match(&data_uri));

    Ok(ValidatedLogo {
        format,
        byte_len: bytes.len(),
        data_uri,
    })
}

fn detect_magic_bytes(bytes: &[u8]) -> Option<LogoFormat> {
    if bytes.len() >= PNG_MAGIC.len() && &bytes[..PNG_MAGIC.len()] == PNG_MAGIC {
        Some(LogoFormat::Png)
    } else if bytes.len() >= JPEG_MAGIC.len() && &bytes[..JPEG_MAGIC.len()] == JPEG_MAGIC {
        Some(LogoFormat::Jpeg)
    } else {
        None
    }
}
