//! Hojas de estilo CSS 100% offline y optimizadas para impresión/PDF (`@media print`).
//!
//! Prohibido usar `@import`, fuentes remotas o cualquier referencia `http://` / `https://`.

/// CSS completo embebido en `<style>` del reporte HTML.
pub const REPORT_CSS: &str = r#"
:root {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-alt: #f1f5f9;
  --border: #cbd5e1;
  --border-light: #e2e8f0;
  --text: #0f172a;
  --text-muted: #475569;
  --primary: #1e3a8a;
  --primary-soft: #eff6ff;
  --critical: #dc2626;
  --critical-bg: #fef2f2;
  --high: #ea580c;
  --high-bg: #fff7ed;
  --medium: #ca8a04;
  --medium-bg: #fefce8;
  --low: #2563eb;
  --low-bg: #eff6ff;
  --pass: #16a34a;
  --pass-bg: #f0fdf4;
  --muted-bg: #f1f5f9;
}

* {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.container {
  max-width: 1120px;
  margin: 0 auto;
  padding: 24px 20px 48px;
}

/* Cabecera White-Label */
.report-header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-top: 5px solid var(--primary);
  border-radius: 8px;
  padding: 20px 24px;
  margin-bottom: 20px;
}

.header-top {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
}

.header-titles h1 {
  margin: 0 0 6px 0;
  font-size: 22px;
  color: var(--primary);
  line-height: 1.25;
}

.header-subtitle {
  margin: 0;
  color: var(--text-muted);
  font-size: 13px;
}

.brand-logo {
  max-height: 64px;
  max-width: 220px;
  object-fit: contain;
  display: block;
}

.meta-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 10px;
  margin-top: 16px;
  padding-top: 14px;
  border-top: 1px solid var(--border-light);
}

.meta-item {
  background: var(--surface-alt);
  padding: 8px 10px;
  border-radius: 6px;
}

.meta-label {
  display: block;
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  font-weight: 600;
}

.meta-value {
  display: block;
  font-weight: 600;
  color: var(--text);
  overflow-wrap: anywhere;
}

/* Secciones y Tarjetas */
.section {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 20px 24px;
  margin-bottom: 20px;
}

.section-title {
  margin: 0 0 14px 0;
  font-size: 18px;
  color: var(--primary);
  border-bottom: 2px solid var(--border-light);
  padding-bottom: 8px;
}

.subsection-title {
  margin: 18px 0 10px 0;
  font-size: 15px;
  color: var(--text);
}

.exec-grid {
  display: grid;
  grid-template-columns: 280px 1fr;
  gap: 20px;
  align-items: center;
}

@media (max-width: 780px) {
  .exec-grid {
    grid-template-columns: 1fr;
  }
}

.chart-card {
  background: var(--surface-alt);
  border: 1px solid var(--border-light);
  border-radius: 8px;
  padding: 14px;
  text-align: center;
}

.chart-caption {
  margin: 6px 0 0;
  font-size: 12px;
  color: var(--text-muted);
  font-weight: 600;
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}

.kpi-card {
  background: var(--surface-alt);
  border: 1px solid var(--border-light);
  border-radius: 6px;
  padding: 10px 12px;
}

.kpi-value {
  font-size: 20px;
  font-weight: 700;
  color: var(--text);
  line-height: 1.2;
}

.kpi-label {
  font-size: 11px;
  color: var(--text-muted);
  text-transform: uppercase;
  font-weight: 600;
}

/* Badges */
.badge {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.03em;
  border: 1px solid transparent;
  vertical-align: middle;
}

.sev-critical, .risk-critical, .bcr-high, .status-fail {
  color: #991b1b;
  background: var(--critical-bg);
  border-color: #fecaca;
}

.sev-high, .risk-high {
  color: #9a3412;
  background: var(--high-bg);
  border-color: #fed7aa;
}

.sev-medium, .risk-moderate, .bcr-medium, .cov-partial, .status-indeterminate {
  color: #854d0e;
  background: var(--medium-bg);
  border-color: #fef08a;
}

.sev-low, .bcr-low, .tier-quick-win {
  color: #1e40af;
  background: var(--low-bg);
  border-color: #bfdbfe;
}

.sev-info, .bcr-none {
  color: #334155;
  background: var(--muted-bg);
  border-color: var(--border);
}

.risk-low, .cov-complete, .status-pass {
  color: #166534;
  background: var(--pass-bg);
  border-color: #bbf7d0;
}

.cov-degraded {
  color: #991b1b;
  background: var(--critical-bg);
  border-color: #fecaca;
}

.tier-sensitive-change {
  color: #7c2d12;
  background: #ffedd5;
  border-color: #fdba74;
}

/* Listas, Callouts y Código */
.callout {
  border-left: 4px solid var(--primary);
  background: var(--primary-soft);
  padding: 12px 14px;
  border-radius: 0 6px 6px 0;
  margin: 12px 0;
}

.callout-warn {
  border-left-color: var(--medium);
  background: var(--medium-bg);
}

.callout-clean {
  border-left-color: var(--pass);
  background: var(--pass-bg);
}

.highlights-list {
  margin: 8px 0 0;
  padding-left: 20px;
}

.highlights-list li {
  margin-bottom: 6px;
}

code, pre {
  font-family: "Cascadia Code", "Fira Code", Consolas, "Courier New", monospace;
}

code {
  background: var(--surface-alt);
  padding: 1px 5px;
  border-radius: 4px;
  font-size: 12px;
  border: 1px solid var(--border-light);
  overflow-wrap: anywhere;
}

pre {
  background: #0f172a;
  color: #f8fafc;
  padding: 10px 12px;
  border-radius: 6px;
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-word;
  font-size: 12px;
  margin: 8px 0;
}

/* Tablas */
table {
  width: 100%;
  border-collapse: collapse;
  margin: 10px 0 14px;
  font-size: 12.5px;
}

th, td {
  text-align: left;
  padding: 8px 10px;
  border: 1px solid var(--border-light);
  vertical-align: top;
  overflow-wrap: anywhere;
}

th {
  background: var(--surface-alt);
  font-weight: 700;
  color: var(--text);
}

/* Tarjetas de Remediación y Hallazgos */
.rem-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 12px;
}

.rem-card {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 14px;
  background: #ffffff;
}

.rem-card-quick {
  border-left: 4px solid var(--low);
}

.rem-card-sensitive {
  border-left: 4px solid var(--high);
}

.finding-card {
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px 18px;
  margin-bottom: 16px;
  background: var(--surface);
}

.finding-header {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 12px;
  flex-wrap: wrap;
  border-bottom: 1px solid var(--border-light);
  padding-bottom: 10px;
  margin-bottom: 12px;
}

.finding-title {
  margin: 0;
  font-size: 16px;
  color: var(--text);
}

.badge-group {
  display: flex;
  gap: 6px;
  flex-wrap: wrap;
  align-items: center;
}

.finding-meta {
  display: flex;
  gap: 14px;
  flex-wrap: wrap;
  font-size: 12px;
  color: var(--text-muted);
  margin-bottom: 10px;
}

.mitre-tag {
  display: inline-block;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 1px 6px;
  font-size: 11px;
  font-weight: 600;
  margin-right: 4px;
}

.anchor-link {
  color: var(--primary);
  text-decoration: none;
  font-weight: 600;
  font-size: 12px;
}

.anchor-link:hover {
  text-decoration: underline;
}

.report-footer {
  text-align: center;
  font-size: 11.5px;
  color: var(--text-muted);
  margin-top: 24px;
  padding-top: 12px;
  border-top: 1px solid var(--border-light);
}

/* Impresión / Exportación PDF (A4 y Letter) */
@page {
  size: A4;
  margin: 14mm 12mm;
}

@media print {
  html, body {
    background: #ffffff;
    color: #000000;
    font-size: 10pt;
    -webkit-print-color-adjust: exact;
    print-color-adjust: exact;
  }

  .container {
    max-width: none;
    padding: 0;
  }

  .report-header,
  .section,
  .finding-card,
  .rem-card,
  .chart-card,
  .kpi-card,
  .callout {
    box-shadow: none;
    break-inside: avoid-page;
    page-break-inside: avoid;
  }

  h1, h2, h3, .section-title, .subsection-title {
    break-after: avoid-page;
    page-break-after: avoid;
  }

  table, thead, tr {
    break-inside: avoid;
    page-break-inside: avoid;
  }

  pre {
    background: #f1f5f9;
    color: #0f172a;
    border: 1px solid #cbd5e1;
    white-space: pre-wrap;
  }

  .anchor-link {
    text-decoration: none;
    color: #0f172a;
  }
}
"#;
