use std::collections::BTreeMap;
use std::fs;

use regex::Regex;
use reporting::escape::HtmlSafe;
use reporting::logo::{load_and_validate_logo, validate_logo_bytes, LogoError, LogoFormat, MAX_LOGO_BYTES};
use reporting::model::{
    AffectedObject, AuditMetadata, AuditResult, AuditSummary, BreakingChangeRisk, CollectorWarning,
    CoverageConfidence, Finding, FindingStatus, GeneratedScriptEntry, Language, RemediationManifest,
    RemediationPlan, RemediationTier, RiskLevel, RuleId, ScoreBreakdown, ScriptKind, Severity,
};
use reporting::renderer::{render_html_report, ReportOptions, STRICT_CSP_META};
use reporting::{generate_report, GenerateReportConfig};
use tempfile::TempDir;

fn sample_sha256(fill: char) -> String {
    std::iter::repeat(fill).take(64).collect()
}

fn make_finding(
    rule_id: RuleId,
    status: FindingStatus,
    severity: Severity,
    tier: Option<RemediationTier>,
    bcr: BreakingChangeRisk,
) -> Finding {
    let remediation = tier.map(|t| RemediationPlan {
        tier: t,
        breaking_change_risk: bcr,
        breaking_change_explanation: format!("Impacto controlado para {}", rule_id.as_str()),
        prerequisites: vec!["Respaldo previo en AD".to_string()],
        manual_steps: vec![format!("Ejecutar remediación manual de {}", rule_id.as_str())],
        script_file: Some(format!("remediate_{}.ps1", rule_id.as_str())),
        rollback_file: Some(format!("rollback_{}.ps1", rule_id.as_str())),
        script_sha256: Some(sample_sha256('a')),
        rollback_sha256: Some(sample_sha256('b')),
        preview_command: Some(format!(
            ".\\remediate_{}.ps1 -WhatIf",
            rule_id.as_str()
        )),
        verification_steps: vec!["Re-ejecutar el recolector".to_string()],
    });

    let mut evidence = BTreeMap::new();
    evidence.insert("atributo".to_string(), serde_json::json!("valor_seguro"));

    let affected_objects = if status == FindingStatus::Fail {
        vec![AffectedObject {
            id: format!("S-1-5-21-1000-2000-3000-{}", rule_id.as_str()),
            display_name: format!("Objeto_{}", rule_id.as_str()),
            distinguished_name: Some("CN=Objeto,DC=corp,DC=local".to_string()),
            object_type: "user".to_string(),
            risk_tag: Some("privileged".to_string()),
            evidence,
        }]
    } else {
        vec![]
    };

    Finding {
        rule_id,
        title: format!("Regla {}", rule_id.as_str()),
        status,
        severity,
        category: "Seguridad AD".to_string(),
        mitre_attack: vec!["T1558.003".to_string()],
        affected_count: affected_objects.len() as u32,
        risk_contribution: if status == FindingStatus::Fail { 18.0 } else { 0.0 },
        executive_summary: format!("Resumen ejecutivo de {}", rule_id.as_str()),
        technical_details: format!("Detalle técnico de {}", rule_id.as_str()),
        affected_objects,
        remediation,
    }
}

fn sample_audit_result() -> AuditResult {
    let findings = vec![
        make_finding(
            RuleId::Ad001,
            FindingStatus::Fail,
            Severity::Critical,
            Some(RemediationTier::SensitiveChange),
            BreakingChangeRisk::High,
        ),
        make_finding(
            RuleId::Ad002,
            FindingStatus::Fail,
            Severity::High,
            Some(RemediationTier::QuickWin),
            BreakingChangeRisk::Low,
        ),
        make_finding(
            RuleId::Ad003,
            FindingStatus::Indeterminate,
            Severity::High,
            Some(RemediationTier::SensitiveChange),
            BreakingChangeRisk::Medium,
        ),
        make_finding(
            RuleId::Ad004,
            FindingStatus::Fail,
            Severity::High,
            Some(RemediationTier::QuickWin),
            BreakingChangeRisk::Low,
        ),
        make_finding(
            RuleId::Ad005,
            FindingStatus::Pass,
            Severity::Info,
            None,
            BreakingChangeRisk::None,
        ),
        make_finding(
            RuleId::Ad006,
            FindingStatus::Fail,
            Severity::Medium,
            Some(RemediationTier::SensitiveChange),
            BreakingChangeRisk::Medium,
        ),
        make_finding(
            RuleId::Ad007,
            FindingStatus::Pass,
            Severity::Info,
            None,
            BreakingChangeRisk::None,
        ),
        make_finding(
            RuleId::Ad008,
            FindingStatus::Pass,
            Severity::Info,
            None,
            BreakingChangeRisk::None,
        ),
    ];

    AuditResult {
        schema_type: "audit_result".to_string(),
        schema_version: "1.0.0".to_string(),
        metadata: AuditMetadata {
            audit_id: "11111111-2222-3333-4444-555555555555".to_string(),
            engine_version: "0.1.0".to_string(),
            analyzed_at_utc: "2026-12-15T12:00:00Z".to_string(),
            snapshot_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_string(),
            snapshot_collected_at_utc: "2026-12-15T11:55:00Z".to_string(),
            domain_dns_root: "corp.ejemplo.local".to_string(),
            domain_netbios_name: "CORP".to_string(),
            domain_sid: "S-1-5-21-1000-2000-3000".to_string(),
            functional_level_name: "Windows Server 2019".to_string(),
            language: Language::Es,
        },
        summary: AuditSummary {
            risk_score: 68,
            risk_level: RiskLevel::High,
            coverage_confidence: CoverageConfidence::Partial,
            score_breakdown: ScoreBreakdown {
                raw_exposure: 75.5,
                normalized_score: 63.4,
                floor_applied: 55,
                critical_count: 1,
                high_count: 3,
                medium_count: 1,
                low_count: 0,
                info_count: 3,
                rules_passed: 3,
                rules_failed: 4,
                rules_indeterminate: 1,
            },
            quick_wins_count: 2,
            sensitive_changes_count: 3,
            collector_warnings: vec![CollectorWarning {
                code: "DC_TIMEOUT".to_string(),
                scope: "dc_ldap_signing".to_string(),
                target: Some("dc02.corp.ejemplo.local".to_string()),
                message: "Tiempo de espera agotado en puerto 389".to_string(),
            }],
            executive_highlights: vec![
                "Se detectaron 2 Quick Wins de bajo impacto.".to_string(),
                "AD-001 requiere endurecimiento AES o migración a gMSA.".to_string(),
            ],
        },
        findings,
        remediation_manifest: RemediationManifest {
            manifest_file: Some("manifest.sha256".to_string()),
            manifest_sha256: Some(sample_sha256('c')),
            generated_scripts: vec![
                GeneratedScriptEntry {
                    rule_id: RuleId::Ad002,
                    filename: "remediate_AD-002.ps1".to_string(),
                    kind: ScriptKind::Remediate,
                    sha256: sample_sha256('a'),
                },
                GeneratedScriptEntry {
                    rule_id: RuleId::Ad002,
                    filename: "rollback_AD-002.ps1".to_string(),
                    kind: ScriptKind::Rollback,
                    sha256: sample_sha256('b'),
                },
            ],
        },
    }
}

#[test]
fn html_safe_escapes_all_five_dangerous_characters() {
    let raw = r#"<script>alert('xss' & "evil")</script>"#;
    let escaped = HtmlSafe::new(raw);
    assert_eq!(
        escaped.as_str(),
        "&lt;script&gt;alert(&#x27;xss&#x27; &amp; &quot;evil&quot;)&lt;/script&gt;"
    );
    assert!(!escaped.as_str().contains('<'));
    assert!(!escaped.as_str().contains('>'));
    assert!(!escaped.as_str().contains('"'));
    assert!(!escaped.as_str().contains('\''));
}

#[test]
fn rendered_html_escapes_xss_in_ad_attributes_and_cli_flags() {
    let mut audit = sample_audit_result();
    let payload_script = "<script>alert(1)</script>";
    let payload_img = "<img src=x onerror=alert(1)>";
    let payload_attr = r#"" onmouseover="alert('pwn')""#;

    audit.summary.executive_highlights.push(payload_script.to_string());
    audit.summary.collector_warnings[0].message = payload_img.to_string();
    audit.findings[0].executive_summary = format!("Resumen con {payload_script}");
    audit.findings[0].technical_details = format!("Técnico con {payload_img}");
    audit.findings[0].affected_objects[0].display_name = payload_script.to_string();
    audit.findings[0].affected_objects[0].distinguished_name =
        Some(format!("CN={payload_attr},DC=corp,DC=local"));
    audit.findings[0].affected_objects[0]
        .evidence
        .insert("spn".to_string(), serde_json::json!(payload_img));

    let html = render_html_report(
        &audit,
        &ReportOptions {
            client_name: Some("<script>alert('client')</script>"),
            msp_name: Some("<img src=x onerror=alert('msp')>"),
            logo: None,
        },
    );

    let lower = html.to_lowercase();
    assert!(!lower.contains("<script"), "No debe existir ninguna etiqueta <script>");
    assert!(!lower.contains("<img src=x"), "No debe existir etiqueta <img> inyectada sin escapar");
    assert!(!lower.contains("javascript:"), "No debe existir javascript:");
    let tag_event_re = Regex::new(r"(?i)<[^>]*\son[a-z]+\s*=").unwrap();
    assert!(
        !tag_event_re.is_match(&html),
        "No debe existir ningún atributo de evento on*= en etiquetas HTML"
    );
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(html.contains("&quot; onmouseover=&quot;alert(&#x27;pwn&#x27;)&quot;"));
}

#[test]
fn rendered_html_has_exact_csp_inline_svg_media_print_and_zero_external_urls() {
    let audit = sample_audit_result();
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
    let logo = validate_logo_bytes(png_bytes, "logo.png").expect("PNG válido");

    let html = render_html_report(
        &audit,
        &ReportOptions {
            client_name: Some("Acme Corp"),
            msp_name: Some("SecOps MSP"),
            logo: Some(&logo),
        },
    );

    assert!(
        html.contains(STRICT_CSP_META),
        "Debe contener la etiqueta CSP exacta en <head>"
    );
    assert!(
        html.contains(r#"<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">"#)
    );
    assert!(html.contains("@media print"));
    assert!(html.contains("@page"));
    assert!(html.contains("<svg "));
    assert!(html.contains("data:image/png;base64,"));

    // Cero URLs externas http:// o https:// en el reporte
    let lower = html.to_lowercase();
    assert!(!lower.contains("http://"));
    assert!(!lower.contains("https://"));
    assert!(!lower.contains("<script"));

    // Ningún handler inline on*=
    let on_handler_re = Regex::new(r"(?i)\son[a-z]+\s*=").unwrap();
    assert!(
        !on_handler_re.is_match(&html),
        "No deben existir manejadores inline on*="
    );
}

#[test]
fn rendered_html_separates_quick_wins_from_sensitive_changes() {
    let audit = sample_audit_result();
    let html = render_html_report(&audit, &ReportOptions::default());

    let qw_idx = html.find("2.1 Quick Wins").expect("Sección Quick Wins");
    let sc_idx = html
        .find("2.2 Cambios Sensibles")
        .expect("Sección Cambios Sensibles");
    let details_idx = html
        .find("3. Hallazgos Detallados")
        .expect("Sección Hallazgos Detallados");

    let qw_section = &html[qw_idx..sc_idx];
    let sc_section = &html[sc_idx..details_idx];

    assert!(qw_section.contains("AD-002"));
    assert!(qw_section.contains("AD-004"));
    assert!(!qw_section.contains("AD-001"));
    assert!(!qw_section.contains("AD-003"));

    assert!(sc_section.contains("AD-001"));
    assert!(sc_section.contains("AD-003"));
    assert!(sc_section.contains("AD-006"));
    assert!(!sc_section.contains("AD-002"));
    assert!(!sc_section.contains("AD-004"));

    // Badges de riesgo de cambio disruptivo y comando preview
    assert!(qw_section.contains("Riesgo de ruptura: Bajo"));
    assert!(qw_section.contains("remediate_AD-002.ps1 -WhatIf"));
    assert!(sc_section.contains("Riesgo de ruptura: Alto"));

    // Apéndice Técnico con manifiesto
    assert!(html.contains("4. Apéndice Técnico"));
    assert!(html.contains("manifest.sha256"));
    assert!(html.contains(&sample_sha256('c')));
}

#[test]
fn logo_validation_accepts_png_and_jpeg_magic_bytes_and_rejects_svg_and_oversized() {
    // PNG válido
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00";
    let res_png = validate_logo_bytes(png, "corp.png").unwrap();
    assert_eq!(res_png.format, LogoFormat::Png);
    assert!(res_png.data_uri().starts_with("data:image/png;base64,"));

    // JPEG válido
    let jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF";
    let res_jpeg = validate_logo_bytes(jpeg, "corp.jpg").unwrap();
    assert_eq!(res_jpeg.format, LogoFormat::Jpeg);
    assert!(res_jpeg.data_uri().starts_with("data:image/jpeg;base64,"));

    // Límite exacto de 1 MB (1_048_576 bytes) aceptado
    let mut exact_limit = vec![0u8; MAX_LOGO_BYTES];
    exact_limit[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    assert!(validate_logo_bytes(&exact_limit, "exact_1mb.png").is_ok());

    // 1 MB + 1 byte rechazado
    let mut over_limit = vec![0u8; MAX_LOGO_BYTES + 1];
    over_limit[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    assert!(matches!(
        validate_logo_bytes(&over_limit, "too_big.png"),
        Err(LogoError::TooLarge { .. })
    ));

    // SVG directo o renombrado como .png rechazado
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>"#;
    assert!(matches!(
        validate_logo_bytes(svg, "evil.svg"),
        Err(LogoError::UnsupportedFormat { .. })
    ));
    assert!(matches!(
        validate_logo_bytes(svg, "disguised.png"),
        Err(LogoError::UnsupportedFormat { .. })
    ));

    // XML+SVG y GIF rechazados
    let xml_svg = br#"<?xml version="1.0"?><svg></svg>"#;
    assert!(matches!(
        validate_logo_bytes(xml_svg, "evil.jpg"),
        Err(LogoError::UnsupportedFormat { .. })
    ));
    let gif = b"GIF89a\x01\x00\x01\x00";
    assert!(matches!(
        validate_logo_bytes(gif, "anim.gif"),
        Err(LogoError::UnsupportedFormat { .. })
    ));

    // Archivo vacío rechazado
    assert!(matches!(
        validate_logo_bytes(&[], "empty.png"),
        Err(LogoError::EmptyFile { .. })
    ));
}

#[test]
fn logo_file_loader_rejects_svg_on_disk_and_generates_html_report_via_pipeline() {
    let dir = TempDir::new().unwrap();
    let audit_path = dir.path().join("audit_result.json");
    let png_path = dir.path().join("logo.png");
    let svg_disguised_path = dir.path().join("fake.png");
    let out_path = dir.path().join("sub/report.html");

    let audit = sample_audit_result();
    fs::write(&audit_path, serde_json::to_string_pretty(&audit).unwrap()).unwrap();
    fs::write(&png_path, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();
    fs::write(&svg_disguised_path, b"<svg><script>alert(1)</script></svg>").unwrap();

    // Rechaza SVG disfrazado en disco
    assert!(matches!(
        load_and_validate_logo(&svg_disguised_path),
        Err(LogoError::UnsupportedFormat { .. })
    ));

    // Genera reporte completo desde disco
    generate_report(&GenerateReportConfig {
        input_path: &audit_path,
        output_path: &out_path,
        client_name: Some("Cliente Demo S.A."),
        msp_name: Some("MSP Guardian"),
        logo_path: Some(&png_path),
    })
    .unwrap();

    let generated = fs::read_to_string(&out_path).unwrap();
    assert!(generated.contains(STRICT_CSP_META));
    assert!(generated.contains("Cliente Demo S.A."));
    assert!(generated.contains("MSP Guardian"));
    assert!(generated.contains("data:image/png;base64,"));
}

#[test]
fn model_validation_rejects_contract_violations() {
    let mut audit = sample_audit_result();
    audit.findings.pop();
    let json = serde_json::to_string(&audit).unwrap();
    assert!(
        AuditResult::from_json_str(&json).is_err(),
        "Debe rechazar menos de 8 hallazgos"
    );

    let mut bad_score = sample_audit_result();
    bad_score.summary.risk_score = 101;
    let json_score = serde_json::to_string(&bad_score).unwrap();
    assert!(
        AuditResult::from_json_str(&json_score).is_err(),
        "Debe rechazar risk_score > 100"
    );
}
