//! Renderizador HTML5 100% offline y en español para `AuditResult`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::charts::{render_risk_gauge, render_severity_chart};
use crate::escape::HtmlSafe;
use crate::logo::ValidatedLogo;
use crate::model::{
    format_utc_timestamp, AffectedObject, AuditResult, Finding, Language, RemediationPlan,
    RemediationTier,
};
use crate::styles::REPORT_CSS;

/// Etiqueta `<meta>` de Content-Security-Policy estricta obligatoria en `<head>`.
pub const STRICT_CSP_META: &str = r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">"#;

/// Opciones white-label para la generación del reporte.
#[derive(Debug, Clone, Default)]
pub struct ReportOptions<'a> {
    pub client_name: Option<&'a str>,
    pub msp_name: Option<&'a str>,
    pub logo: Option<&'a ValidatedLogo>,
}

/// Renderiza un `AuditResult` completo como documento HTML5 autocontenido y offline.
pub fn render_html_report(audit: &AuditResult, options: &ReportOptions<'_>) -> String {
    let mut html = String::with_capacity(32 * 1024);

    let client_display = options
        .client_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&audit.metadata.domain_dns_root);
    let safe_client = HtmlSafe::new(client_display);
    let safe_domain = HtmlSafe::new(&audit.metadata.domain_dns_root);

    html.push_str("<!DOCTYPE html>\n<html lang=\"es\">\n<head>\n");
    html.push_str("<meta charset=\"UTF-8\">\n");
    html.push_str(STRICT_CSP_META);
    html.push('\n');
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n");
    let _ = writeln!(
        html,
        "<title>Informe de Auditoría AD — {safe_client} ({safe_domain})</title>"
    );
    html.push_str("<style>\n");
    html.push_str(REPORT_CSS);
    html.push_str("\n</style>\n</head>\n<body>\n<main class=\"container\">\n");

    render_header(&mut html, audit, options, &safe_client, &safe_domain);
    render_executive_summary(&mut html, audit);
    render_remediation_roadmap(&mut html, audit);
    render_detailed_findings(&mut html, audit);
    render_technical_appendix(&mut html, audit);

    let safe_engine_ver = HtmlSafe::new(&audit.metadata.engine_version);
    let _ = writeln!(
        html,
        "<footer class=\"report-footer\">Generado offline por <strong>ad-guardian-report</strong> · Motor v{safe_engine_ver} · Contrato v{}</footer>",
        HtmlSafe::new(&audit.schema_version)
    );
    html.push_str("</main>\n</body>\n</html>\n");
    html
}

fn render_header(
    html: &mut String,
    audit: &AuditResult,
    options: &ReportOptions<'_>,
    safe_client: &HtmlSafe,
    safe_domain: &HtmlSafe,
) {
    let safe_netbios = HtmlSafe::new(&audit.metadata.domain_netbios_name);
    let safe_level = HtmlSafe::new(&audit.metadata.functional_level_name);
    let safe_analyzed = HtmlSafe::new(format_utc_timestamp(&audit.metadata.analyzed_at_utc));

    html.push_str("<header class=\"report-header\">\n<div class=\"header-top\">\n<div class=\"header-titles\">\n");
    html.push_str("<h1>Informe de Auditoría de Seguridad de Active Directory</h1>\n");
    let _ = write!(
        html,
        "<p class=\"header-subtitle\">Organización / Cliente: <strong>{safe_client}</strong>"
    );
    if let Some(msp) = options.msp_name.filter(|s| !s.trim().is_empty()) {
        let safe_msp = HtmlSafe::new(msp);
        let _ = write!(html, " &nbsp;|&nbsp; Elaborado por: <strong>{safe_msp}</strong>");
    }
    html.push_str("</p>\n</div>\n");

    if let Some(logo) = options.logo {
        let safe_uri = HtmlSafe::new(logo.data_uri());
        let _ = writeln!(
            html,
            "<img class=\"brand-logo\" src=\"{safe_uri}\" alt=\"Logotipo corporativo\">"
        );
    }

    html.push_str("</div>\n<div class=\"meta-strip\">\n");
    append_meta_item(html, "Dominio DNS", safe_domain);
    append_meta_item(html, "Nombre NetBIOS", &safe_netbios);
    append_meta_item(html, "Nivel Funcional", &safe_level);
    append_meta_item(html, "Fecha de Análisis", &safe_analyzed);
    html.push_str("</div>\n</header>\n");
}

fn append_meta_item(html: &mut String, label: &str, value: &HtmlSafe) {
    let safe_label = HtmlSafe::new(label);
    let _ = writeln!(
        html,
        "<div class=\"meta-item\"><span class=\"meta-label\">{safe_label}</span><span class=\"meta-value\">{value}</span></div>"
    );
}

fn render_executive_summary(html: &mut String, audit: &AuditResult) {
    let summary = &audit.summary;
    let bd = &summary.score_breakdown;

    let gauge_svg = render_risk_gauge(summary.risk_score, summary.risk_level);
    let severity_svg = render_severity_chart(bd);

    let risk_badge_cls = summary.risk_level.css_class();
    let risk_label = summary.risk_level.label_es();
    let cov_badge_cls = summary.coverage_confidence.css_class();
    let cov_label = summary.coverage_confidence.label_es();

    html.push_str("<section class=\"section\" id=\"resumen-ejecutivo\">\n");
    html.push_str("<h2 class=\"section-title\">1. Resumen Ejecutivo</h2>\n");
    html.push_str("<div class=\"exec-grid\">\n");
    let _ = writeln!(
        html,
        "<div class=\"chart-card\">{gauge_svg}<p class=\"chart-caption\">Nivel de riesgo global: <span class=\"badge {risk_badge_cls}\">{risk_label}</span></p></div>"
    );
    html.push_str("<div>\n<div class=\"kpi-grid\">\n");
    append_kpi(html, "Reglas Fallidas", &bd.rules_failed.to_string());
    append_kpi(html, "Reglas Aprobadas", &bd.rules_passed.to_string());
    append_kpi(html, "Indeterminadas", &bd.rules_indeterminate.to_string());
    append_kpi(html, "Quick Wins", &summary.quick_wins_count.to_string());
    append_kpi(
        html,
        "Cambios Sensibles",
        &summary.sensitive_changes_count.to_string(),
    );
    let _ = writeln!(
        html,
        "<div class=\"kpi-card\"><div class=\"kpi-label\">Cobertura</div><div class=\"kpi-value\"><span class=\"badge {cov_badge_cls}\">{cov_label}</span></div></div>"
    );
    html.push_str("</div>\n");
    let _ = writeln!(
        html,
        "<div class=\"chart-card\">{severity_svg}<p class=\"chart-caption\">Distribución de hallazgos activos por severidad</p></div>"
    );
    html.push_str("</div>\n</div>\n");

    if summary.coverage_confidence != crate::model::CoverageConfidence::Complete {
        html.push_str("<div class=\"callout callout-warn\"><strong>Aviso de Cobertura:</strong> La recolección no alcanzó cobertura completa. Revise las advertencias del recolector y los hallazgos marcados como <em>Indeterminado</em> antes de asumir cumplimiento.</div>\n");
    }

    html.push_str("<h3 class=\"subsection-title\">Puntos Clave Ejecutivos</h3>\n");
    if summary.executive_highlights.is_empty() {
        html.push_str("<p>No se registraron observaciones ejecutivas adicionales.</p>\n");
    } else {
        html.push_str("<ul class=\"highlights-list\">\n");
        for item in &summary.executive_highlights {
            let safe_item = HtmlSafe::new(item);
            let _ = writeln!(html, "<li>{safe_item}</li>");
        }
        html.push_str("</ul>\n");
    }

    html.push_str("<h3 class=\"subsection-title\">Advertencias del Recolector</h3>\n");
    if summary.collector_warnings.is_empty() {
        html.push_str("<div class=\"callout callout-clean\">No se reportaron advertencias ni errores durante la recolección de Active Directory.</div>\n");
    } else {
        html.push_str("<table>\n<thead><tr><th>Código</th><th>Alcance</th><th>Objetivo</th><th>Detalle</th></tr></thead>\n<tbody>\n");
        for w in &summary.collector_warnings {
            let safe_code = HtmlSafe::new(&w.code);
            let safe_scope = HtmlSafe::new(&w.scope);
            let safe_target = HtmlSafe::new(w.target.as_deref().unwrap_or("—"));
            let safe_msg = HtmlSafe::new(&w.message);
            let _ = writeln!(
                html,
                "<tr><td><code>{safe_code}</code></td><td>{safe_scope}</td><td>{safe_target}</td><td>{safe_msg}</td></tr>"
            );
        }
        html.push_str("</tbody>\n</table>\n");
    }

    html.push_str("</section>\n");
}

fn append_kpi(html: &mut String, label: &str, value: &str) {
    let safe_label = HtmlSafe::new(label);
    let safe_value = HtmlSafe::new(value);
    let _ = writeln!(
        html,
        "<div class=\"kpi-card\"><div class=\"kpi-label\">{safe_label}</div><div class=\"kpi-value\">{safe_value}</div></div>"
    );
}

fn render_remediation_roadmap(html: &mut String, audit: &AuditResult) {
    let quick_wins: Vec<(&Finding, &RemediationPlan)> = audit
        .findings
        .iter()
        .filter_map(|f| {
            f.remediation
                .as_ref()
                .filter(|r| r.tier == RemediationTier::QuickWin)
                .map(|r| (f, r))
        })
        .collect();

    let sensitive_changes: Vec<(&Finding, &RemediationPlan)> = audit
        .findings
        .iter()
        .filter_map(|f| {
            f.remediation
                .as_ref()
                .filter(|r| r.tier == RemediationTier::SensitiveChange)
                .map(|r| (f, r))
        })
        .collect();

    html.push_str("<section class=\"section\" id=\"plan-remediacion\">\n");
    html.push_str("<h2 class=\"section-title\">2. Plan de Remediación Priorizado: Quick Wins vs. Cambios Sensibles</h2>\n");
    html.push_str("<p>Las acciones se separan según su riesgo operativo para facilitar una ejecución segura: aplique primero los <strong>Quick Wins</strong> tras validar con <code>-WhatIf</code> y coordine ventanas de mantenimiento para los <strong>Cambios Sensibles</strong>.</p>\n");

    html.push_str("<h3 class=\"subsection-title\">2.1 Quick Wins (Bajo Impacto Operativo)</h3>\n");
    if quick_wins.is_empty() {
        html.push_str("<div class=\"callout callout-clean\">No se identificaron Quick Wins pendientes en esta auditoría.</div>\n");
    } else {
        html.push_str("<div class=\"rem-grid\">\n");
        for (finding, plan) in quick_wins {
            render_remediation_summary_card(html, finding, plan, true);
        }
        html.push_str("</div>\n");
    }

    html.push_str("<h3 class=\"subsection-title\">2.2 Cambios Sensibles (Requieren Ventana de Mantenimiento y Pruebas)</h3>\n");
    if sensitive_changes.is_empty() {
        html.push_str("<div class=\"callout callout-clean\">No se identificaron Cambios Sensibles pendientes en esta auditoría.</div>\n");
    } else {
        html.push_str("<div class=\"rem-grid\">\n");
        for (finding, plan) in sensitive_changes {
            render_remediation_summary_card(html, finding, plan, false);
        }
        html.push_str("</div>\n");
    }

    html.push_str("</section>\n");
}

fn render_remediation_summary_card(
    html: &mut String,
    finding: &Finding,
    plan: &RemediationPlan,
    is_quick: bool,
) {
    let card_cls = if is_quick {
        "rem-card rem-card-quick"
    } else {
        "rem-card rem-card-sensitive"
    };
    let rule_id = finding.rule_id.as_str();
    let safe_title = HtmlSafe::new(&finding.title);
    let safe_bcr_expl = HtmlSafe::new(&plan.breaking_change_explanation);

    let _ = writeln!(html, "<div class=\"{card_cls}\">");
    html.push_str("<div class=\"finding-header\">\n");
    let _ = writeln!(
        html,
        "<strong>{rule_id} — {safe_title}</strong>"
    );
    html.push_str("<div class=\"badge-group\">");
    let _ = write!(
        html,
        "<span class=\"badge {}\">{}</span>",
        finding.severity.css_class(),
        finding.severity.label_es()
    );
    let _ = write!(
        html,
        "<span class=\"badge {}\">{}</span>",
        plan.tier.css_class(),
        plan.tier.label_es()
    );
    let _ = write!(
        html,
        "<span class=\"badge {}\">Riesgo de ruptura: {}</span>",
        plan.breaking_change_risk.css_class(),
        plan.breaking_change_risk.label_es()
    );
    html.push_str("</div>\n</div>\n");

    let _ = writeln!(html, "<p>{safe_bcr_expl}</p>");

    if let Some(ref preview) = plan.preview_command {
        let safe_preview = HtmlSafe::new(preview);
        let _ = writeln!(
            html,
            "<div><strong>Comando de vista previa segura:</strong><pre><code>{safe_preview}</code></pre></div>"
        );
    }

    html.push_str("<div class=\"finding-meta\">");
    if let Some(ref script) = plan.script_file {
        let safe_script = HtmlSafe::new(script);
        let _ = write!(html, "<span>Script: <code>{safe_script}</code></span>");
    }
    if let Some(ref rollback) = plan.rollback_file {
        let safe_rollback = HtmlSafe::new(rollback);
        let _ = write!(html, "<span>Rollback: <code>{safe_rollback}</code></span>");
    }
    let _ = write!(
        html,
        "<a class=\"anchor-link\" href=\"#finding-{rule_id}\">Ver detalle completo de {rule_id}</a>"
    );
    html.push_str("</div>\n</div>\n");
}

fn render_detailed_findings(html: &mut String, audit: &AuditResult) {
    html.push_str("<section class=\"section\" id=\"hallazgos-detallados\">\n");
    html.push_str("<h2 class=\"section-title\">3. Hallazgos Detallados (AD-001 a AD-008)</h2>\n");

    for finding in &audit.findings {
        render_single_finding(html, finding);
    }

    html.push_str("</section>\n");
}

fn render_single_finding(html: &mut String, finding: &Finding) {
    let rule_id = finding.rule_id.as_str();
    let safe_title = HtmlSafe::new(&finding.title);
    let safe_category = HtmlSafe::new(&finding.category);
    let safe_exec = HtmlSafe::new(&finding.executive_summary);
    let safe_tech = HtmlSafe::new(&finding.technical_details);

    let _ = writeln!(html, "<article class=\"finding-card\" id=\"finding-{rule_id}\">");
    html.push_str("<div class=\"finding-header\">\n");
    let _ = writeln!(
        html,
        "<h3 class=\"finding-title\">{rule_id}: {safe_title}</h3>"
    );
    html.push_str("<div class=\"badge-group\">");
    let _ = write!(
        html,
        "<span class=\"badge {}\">{}</span>",
        finding.status.css_class(),
        finding.status.label_es()
    );
    let _ = write!(
        html,
        "<span class=\"badge {}\">Severidad: {}</span>",
        finding.severity.css_class(),
        finding.severity.label_es()
    );
    if let Some(ref rem) = finding.remediation {
        let _ = write!(
            html,
            "<span class=\"badge {}\">{}</span>",
            rem.tier.css_class(),
            rem.tier.label_es()
        );
    }
    html.push_str("</div>\n</div>\n");

    html.push_str("<div class=\"finding-meta\">");
    let _ = write!(html, "<span><strong>Categoría:</strong> {safe_category}</span>");
    let _ = write!(
        html,
        "<span><strong>Objetos afectados:</strong> {}</span>",
        finding.affected_count
    );
    let _ = write!(
        html,
        "<span><strong>Contribución al riesgo:</strong> {:.2}</span>",
        finding.risk_contribution
    );
    if !finding.mitre_attack.is_empty() {
        html.push_str("<span><strong>MITRE ATT&amp;CK:</strong> ");
        for tag in &finding.mitre_attack {
            let safe_tag = HtmlSafe::new(tag);
            let _ = write!(html, "<span class=\"mitre-tag\">{safe_tag}</span>");
        }
        html.push_str("</span>");
    }
    html.push_str("</div>\n");

    let _ = writeln!(
        html,
        "<p><strong>Resumen ejecutivo:</strong> {safe_exec}</p>"
    );
    let _ = writeln!(
        html,
        "<p><strong>Detalle técnico:</strong> {safe_tech}</p>"
    );

    if !finding.affected_objects.is_empty() {
        html.push_str("<h4>Objetos Afectados</h4>\n");
        html.push_str("<table>\n<thead><tr><th>Nombre</th><th>Tipo</th><th>Identificador / DN</th><th>Etiqueta de Riesgo</th><th>Evidencia</th></tr></thead>\n<tbody>\n");
        for obj in &finding.affected_objects {
            render_affected_object_row(html, obj);
        }
        html.push_str("</tbody>\n</table>\n");
    }

    if let Some(ref rem) = finding.remediation {
        render_finding_remediation_details(html, rem);
    }

    html.push_str("</article>\n");
}

fn render_affected_object_row(html: &mut String, obj: &AffectedObject) {
    let safe_name = HtmlSafe::new(&obj.display_name);
    let safe_type = HtmlSafe::new(&obj.object_type);
    let safe_id = HtmlSafe::new(&obj.id);
    let safe_dn = HtmlSafe::new(obj.distinguished_name.as_deref().unwrap_or("—"));
    let safe_tag = HtmlSafe::new(obj.risk_tag.as_deref().unwrap_or("—"));
    let safe_evidence = format_evidence_html(&obj.evidence);

    let _ = writeln!(
        html,
        "<tr><td><strong>{safe_name}</strong><br><small>ID: <code>{safe_id}</code></small></td><td>{safe_type}</td><td><code>{safe_dn}</code></td><td>{safe_tag}</td><td>{safe_evidence}</td></tr>"
    );
}

fn format_evidence_html(evidence: &BTreeMap<String, serde_json::Value>) -> String {
    if evidence.is_empty() {
        return "—".to_string();
    }
    let mut parts = Vec::with_capacity(evidence.len());
    for (k, v) in evidence {
        let safe_k = HtmlSafe::new(k);
        let val_str = match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        let safe_v = HtmlSafe::new(val_str);
        parts.push(format!("<strong>{safe_k}:</strong> <code>{safe_v}</code>"));
    }
    parts.join("<br>")
}

fn render_finding_remediation_details(html: &mut String, rem: &RemediationPlan) {
    let safe_expl = HtmlSafe::new(&rem.breaking_change_explanation);
    html.push_str("<div class=\"callout\">\n");
    let _ = writeln!(
        html,
        "<strong>Remediación ({}) — Riesgo de ruptura: {}:</strong> {safe_expl}",
        rem.tier.label_es(),
        rem.breaking_change_risk.label_es()
    );
    html.push_str("</div>\n");

    if !rem.prerequisites.is_empty() {
        html.push_str("<p><strong>Prerrequisitos:</strong></p><ul>");
        for item in &rem.prerequisites {
            let safe = HtmlSafe::new(item);
            let _ = write!(html, "<li>{safe}</li>");
        }
        html.push_str("</ul>\n");
    }

    if !rem.manual_steps.is_empty() {
        html.push_str("<p><strong>Pasos de remediación:</strong></p><ol>");
        for step in &rem.manual_steps {
            let safe = HtmlSafe::new(step);
            let _ = write!(html, "<li>{safe}</li>");
        }
        html.push_str("</ol>\n");
    }

    if let Some(ref preview) = rem.preview_command {
        let safe_preview = HtmlSafe::new(preview);
        let _ = writeln!(
            html,
            "<p><strong>Comando de vista previa:</strong></p><pre><code>{safe_preview}</code></pre>"
        );
    }

    if !rem.verification_steps.is_empty() {
        html.push_str("<p><strong>Pasos de verificación:</strong></p><ol>");
        for step in &rem.verification_steps {
            let safe = HtmlSafe::new(step);
            let _ = write!(html, "<li>{safe}</li>");
        }
        html.push_str("</ol>\n");
    }

    if rem.script_file.is_some() || rem.rollback_file.is_some() {
        html.push_str("<table><thead><tr><th>Tipo</th><th>Archivo</th><th>SHA-256</th></tr></thead><tbody>");
        if let Some(ref s_file) = rem.script_file {
            let safe_file = HtmlSafe::new(s_file);
            let safe_sha = HtmlSafe::new(rem.script_sha256.as_deref().unwrap_or("—"));
            let _ = writeln!(
                html,
                "<tr><td>Remediación</td><td><code>{safe_file}</code></td><td><code>{safe_sha}</code></td></tr>"
            );
        }
        if let Some(ref r_file) = rem.rollback_file {
            let safe_file = HtmlSafe::new(r_file);
            let safe_sha = HtmlSafe::new(rem.rollback_sha256.as_deref().unwrap_or("—"));
            let _ = writeln!(
                html,
                "<tr><td>Rollback</td><td><code>{safe_file}</code></td><td><code>{safe_sha}</code></td></tr>"
            );
        }
        html.push_str("</tbody></table>\n");
    }
}

fn render_technical_appendix(html: &mut String, audit: &AuditResult) {
    let meta = &audit.metadata;
    let bd = &audit.summary.score_breakdown;
    let manifest = &audit.remediation_manifest;

    let lang_label = match meta.language {
        Language::Es => "Español (es)",
        Language::En => "Inglés (en)",
    };

    html.push_str("<section class=\"section\" id=\"apendice-tecnico\">\n");
    html.push_str("<h2 class=\"section-title\">4. Apéndice Técnico</h2>\n");

    html.push_str("<h3 class=\"subsection-title\">4.1 Metadatos de Auditoría y Snapshot</h3>\n");
    html.push_str("<table><tbody>\n");
    append_kv_row(html, "ID de Auditoría", &HtmlSafe::new(&meta.audit_id));
    append_kv_row(html, "ID de Snapshot", &HtmlSafe::new(&meta.snapshot_id));
    append_kv_row(
        html,
        "Recolección de Snapshot (UTC)",
        &HtmlSafe::new(format_utc_timestamp(&meta.snapshot_collected_at_utc)),
    );
    append_kv_row(
        html,
        "Análisis del Motor (UTC)",
        &HtmlSafe::new(format_utc_timestamp(&meta.analyzed_at_utc)),
    );
    append_kv_row(html, "Versión del Motor", &HtmlSafe::new(&meta.engine_version));
    append_kv_row(html, "Dominio DNS", &HtmlSafe::new(&meta.domain_dns_root));
    append_kv_row(
        html,
        "Dominio NetBIOS",
        &HtmlSafe::new(&meta.domain_netbios_name),
    );
    append_kv_row(html, "SID del Dominio", &HtmlSafe::new(&meta.domain_sid));
    append_kv_row(
        html,
        "Nivel Funcional",
        &HtmlSafe::new(&meta.functional_level_name),
    );
    append_kv_row(html, "Idioma del Análisis", &HtmlSafe::new(lang_label));
    html.push_str("</tbody></table>\n");

    html.push_str("<h3 class=\"subsection-title\">4.2 Desglose de Puntaje de Riesgo</h3>\n");
    html.push_str("<table><tbody>\n");
    append_kv_row(
        html,
        "Exposición Bruta (raw_exposure)",
        &HtmlSafe::new(format!("{:.2}", bd.raw_exposure)),
    );
    append_kv_row(
        html,
        "Puntaje Normalizado (normalized_score)",
        &HtmlSafe::new(format!("{:.2}", bd.normalized_score)),
    );
    append_kv_row(
        html,
        "Piso de Severidad Aplicado (floor_applied)",
        &HtmlSafe::new(bd.floor_applied.to_string()),
    );
    append_kv_row(
        html,
        "Puntaje Final (risk_score)",
        &HtmlSafe::new(format!("{}/100 ({})", audit.summary.risk_score, audit.summary.risk_level.label_es())),
    );
    html.push_str("</tbody></table>\n");

    html.push_str("<h3 class=\"subsection-title\">4.3 Manifiesto de Scripts y Verificación SHA-256</h3>\n");
    let safe_manifest_file = HtmlSafe::new(manifest.manifest_file.as_deref().unwrap_or("—"));
    let safe_manifest_sha = HtmlSafe::new(manifest.manifest_sha256.as_deref().unwrap_or("—"));
    let _ = writeln!(
        html,
        "<p><strong>Archivo de manifiesto:</strong> <code>{safe_manifest_file}</code> &nbsp;|&nbsp; <strong>SHA-256:</strong> <code>{safe_manifest_sha}</code></p>"
    );

    if manifest.generated_scripts.is_empty() {
        html.push_str("<p>No se generaron scripts de remediación en el manifiesto.</p>\n");
    } else {
        html.push_str("<table><thead><tr><th>Regla</th><th>Tipo</th><th>Archivo</th><th>SHA-256</th></tr></thead><tbody>\n");
        for entry in &manifest.generated_scripts {
            let safe_rule = HtmlSafe::new(entry.rule_id.as_str());
            let safe_kind = HtmlSafe::new(entry.kind.label_es());
            let safe_file = HtmlSafe::new(&entry.filename);
            let safe_sha = HtmlSafe::new(&entry.sha256);
            let _ = writeln!(
                html,
                "<tr><td>{safe_rule}</td><td>{safe_kind}</td><td><code>{safe_file}</code></td><td><code>{safe_sha}</code></td></tr>"
            );
        }
        html.push_str("</tbody></table>\n");
    }

    html.push_str("</section>\n");
}

fn append_kv_row(html: &mut String, key: &str, val: &HtmlSafe) {
    let safe_key = HtmlSafe::new(key);
    let _ = writeln!(
        html,
        "<tr><th>{safe_key}</th><td><code>{val}</code></td></tr>"
    );
}
