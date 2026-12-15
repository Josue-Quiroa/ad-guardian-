//! Gráficos SVG inline puros (sin JavaScript ni recursos externos).

use std::f64::consts::PI;
use std::fmt::Write as _;

use crate::model::{RiskLevel, ScoreBreakdown};

/// Devuelve el color hexadecimal asociado al nivel de riesgo.
fn risk_color(level: RiskLevel) -> &'static str {
    match level {
        RiskLevel::Low => "#16a34a",
        RiskLevel::Moderate => "#ca8a04",
        RiskLevel::High => "#ea580c",
        RiskLevel::Critical => "#dc2626",
    }
}

/// Calcula punto `(x, y)` sobre un arco semicircular con centro `(cx, cy)`, radio `r`
/// y progreso `t` en `0.0..=1.0` (de izquierda `180°` a derecha `0°`).
fn arc_point(cx: f64, cy: f64, r: f64, t: f64) -> (f64, f64) {
    let clamped = t.clamp(0.0, 1.0);
    let angle = PI * (1.0 - clamped);
    let x = cx + r * angle.cos();
    let y = cy - r * angle.sin();
    (x, y)
}

/// Genera un medidor semicircular SVG inline para `risk_score` (`0..=100`).
pub fn render_risk_gauge(risk_score: u8, risk_level: RiskLevel) -> String {
    let score = risk_score.min(100);
    let color = risk_color(risk_level);
    let label = risk_level.label_es();

    let cx = 130.0_f64;
    let cy = 118.0_f64;
    let r = 88.0_f64;

    let (start_x, start_y) = arc_point(cx, cy, r, 0.0);
    let (end_bg_x, end_bg_y) = arc_point(cx, cy, r, 1.0);

    let progress = f64::from(score) / 100.0;
    let (val_x, val_y) = arc_point(cx, cy, r, progress);

    let mut svg = String::with_capacity(1024);
    let _ = write!(
        svg,
        r##"<svg viewBox="0 0 260 155" width="260" height="155" role="img" aria-label="Puntaje de riesgo {score} de 100 ({label})">"##
    );
    let _ = write!(
        svg,
        r##"<title>Puntaje de riesgo: {score}/100 - Nivel {label}</title>"##
    );
    // Arco de fondo (0..100)
    let _ = write!(
        svg,
        r##"<path d="M {start_x:.2} {start_y:.2} A {r:.2} {r:.2} 0 0 1 {end_bg_x:.2} {end_bg_y:.2}" fill="none" stroke="#e2e8f0" stroke-width="18" stroke-linecap="round" />"##
    );
    // Arco de valor (si score > 0)
    if score > 0 {
        let _ = write!(
            svg,
            r##"<path d="M {start_x:.2} {start_y:.2} A {r:.2} {r:.2} 0 0 1 {val_x:.2} {val_y:.2}" fill="none" stroke="{color}" stroke-width="18" stroke-linecap="round" />"##
        );
    }
    // Etiquetas de escala 0 y 100
    let _ = write!(
        svg,
        r##"<text x="32" y="138" font-size="11" fill="#64748b" text-anchor="middle">0</text>"##
    );
    let _ = write!(
        svg,
        r##"<text x="228" y="138" font-size="11" fill="#64748b" text-anchor="middle">100</text>"##
    );
    // Valor central y banda
    let _ = write!(
        svg,
        r##"<text x="130" y="96" font-size="36" font-weight="700" fill="#0f172a" text-anchor="middle">{score}</text>"##
    );
    let _ = write!(
        svg,
        r##"<text x="130" y="116" font-size="12" font-weight="600" fill="#475569" text-anchor="middle">de 100 puntos</text>"##
    );
    let _ = write!(
        svg,
        r##"<text x="130" y="142" font-size="14" font-weight="700" fill="{color}" text-anchor="middle">Riesgo {label}</text>"##
    );
    svg.push_str("</svg>");
    svg
}

/// Genera un gráfico de barras horizontales SVG inline con la distribución de severidad.
pub fn render_severity_chart(breakdown: &ScoreBreakdown) -> String {
    let rows: [(&str, u32, &str); 5] = [
        ("Crítica", breakdown.critical_count, "#dc2626"),
        ("Alta", breakdown.high_count, "#ea580c"),
        ("Media", breakdown.medium_count, "#ca8a04"),
        ("Baja", breakdown.low_count, "#2563eb"),
        ("Informativa", breakdown.info_count, "#64748b"),
    ];

    let max_val = rows.iter().map(|(_, c, _)| *c).max().unwrap_or(1).max(1);
    let bar_x = 108.0_f64;
    let max_bar_w = 240.0_f64;

    let mut svg = String::with_capacity(1400);
    let _ = write!(
        svg,
        r##"<svg viewBox="0 0 410 175" width="410" height="175" role="img" aria-label="Distribución de hallazgos por severidad">"##
    );
    svg.push_str("<title>Distribución de hallazgos por severidad</title>");

    for (idx, (label, count, color)) in rows.iter().enumerate() {
        let y = 16 + (idx as u32) * 31;
        let text_y = y + 15;
        let width = (f64::from(*count) / f64::from(max_val)) * max_bar_w;
        let bar_w = if *count > 0 { width.max(6.0) } else { 2.0 };

        let _ = write!(
            svg,
            r##"<text x="98" y="{text_y}" font-size="12" font-weight="600" fill="#334155" text-anchor="end">{label}</text>"##
        );
        let _ = write!(
            svg,
            r##"<rect x="{bar_x:.0}" y="{y}" width="{max_bar_w:.0}" height="20" rx="4" fill="#f1f5f9" />"##
        );
        let _ = write!(
            svg,
            r##"<rect x="{bar_x:.0}" y="{y}" width="{bar_w:.1}" height="20" rx="4" fill="{color}" />"##
        );
        let _ = write!(
            svg,
            r##"<text x="360" y="{text_y}" font-size="12" font-weight="700" fill="#0f172a" text-anchor="start">{count}</text>"##
        );
    }

    svg.push_str("</svg>");
    svg
}
