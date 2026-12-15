//! Tipo contenedor obligatorio `HtmlSafe` para prevención de XSS.
//!
//! Todo dato dinámico proveniente de `AuditResult` (atributos de Active Directory,
//! hallazgos, evidencias, advertencias) o de banderas CLI DEBE pasar por `HtmlSafe::new`
//! antes de ser interpolado en el documento HTML.

use std::fmt;

/// Cadena escapada de forma segura para inserción en contenido y atributos HTML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlSafe(String);

impl HtmlSafe {
    /// Escapa `&`, `<`, `>`, `"`, `'` de cualquier entrada no confiable.
    pub fn new(raw: impl AsRef<str>) -> Self {
        let input = raw.as_ref();
        let mut out = String::with_capacity(input.len());
        for ch in input.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#x27;"),
                _ => out.push(ch),
            }
        }
        Self(out)
    }

    /// Devuelve el slice ya escapado para HTML.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HtmlSafe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
