# Generador de Reportes Offline y White-Label (`/reporting`)

Binario Rust portátil (`ad-guardian-report.exe`, compilado con `+crt-static`) enfocado exclusivamente en generar informes HTML/PDF **100% offline** y seguros a partir de `audit_result.json`.

## Uso CLI

```powershell
.\target\release\ad-guardian-report.exe `
    --input .\audit_result.json `
    --output .\report.html `
    --client-name "Acme PyME S.A." `
    --msp-name "CyberMSP" `
    --logo-path .\logo.png
```

| Flag | Requerido | Descripción |
|---|---|---|
| `--input <ARCHIVO>` | Sí | Ruta al `audit_result.json` generado por `ad-guardian-engine`. |
| `--output <ARCHIVO>` | Sí | Ruta del archivo HTML autocontenido de salida. |
| `--client-name <NOMBRE>` | No | Nombre del cliente u organización (white-label). |
| `--msp-name <MSP>` | No | Nombre del MSP o consultora emisora (white-label). |
| `--logo-path <RUTA>` | No | Logotipo PNG o JPEG (`<= 1_048_576` bytes). SVG y otros formatos son rechazados. |

## Controles de Seguridad y Estructura

- **CSP estricto en `<head>`:**
  ```html
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
  ```
- **Cero JavaScript y cero red externa:** Sin etiquetas `<script>`, sin atributos `on*=`, sin CDNs y sin fuentes externas.
- **Escape `HtmlSafe` (`src/escape.rs`):** Todos los valores dinámicos del reporte y flags CLI escapan `&`, `<`, `>`, `"` y `'`.
- **Validación de logotipo (`src/logo.rs`):** Comprueba *magic bytes* de **PNG** (`89 50 4E 47 0D 0A 1A 0A`) o **JPEG** (`FF D8 FF`) y tamaño `<= 1 MB` antes de incrustar en Base64 (`data:image/...`). Rechaza explícitamente SVG.
- **Visualización y PDF (`src/charts.rs`, `src/styles.rs`, `src/renderer.rs`):** Gráficos SVG inline puros (gauge `risk_score` y barras por severidad), separación explícita de **Quick Wins** vs. **Cambios Sensibles** y reglas `@media print` para exportación a PDF A4/Letter.

## Pruebas

```powershell
cargo test -p reporting --offline
cargo clippy -p reporting --offline --all-targets -- -D warnings
```
