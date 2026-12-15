//! Regla AD-004: Print Spooler habilitado/activo en Domain Controllers.

use serde_json::Map;

use crate::model::{
    AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language, RemediationTier,
    RuleId, Severity, Snapshot, SpoolerStartMode, SpoolerStatus,
};

use super::{
    ev_bool, ev_str, make_finding, tr, DcTarget, RemediationContext, RemediationSeed,
    RuleEvaluation,
};

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Servicio Print Spooler activo o habilitado en Domain Controllers",
        "Print Spooler service running or enabled on Domain Controllers",
    )
    .to_string();
    let category = tr(
        language,
        "Endurecimiento de Controladores de Dominio",
        "Domain Controller Hardening",
    )
    .to_string();
    let mitre = vec!["T1187".to_string(), "T1021".to_string()];

    let mut failed_objects = Vec::new();
    let mut unknown_objects = Vec::new();
    let mut dc_targets = Vec::new();
    let mut any_shared_printers = false;

    for dc in &snapshot.domain_controllers {
        let is_running = dc.print_spooler.status == SpoolerStatus::Running;
        let is_enabled_start = matches!(
            dc.print_spooler.start_mode,
            SpoolerStartMode::Auto | SpoolerStartMode::Manual
        );

        if is_running || is_enabled_start {
            let shared = dc.print_spooler.has_shared_printers == Some(true);
            any_shared_printers |= shared;

            let mut evidence = Map::new();
            ev_str(&mut evidence, "hostname", &dc.hostname);
            ev_str(
                &mut evidence,
                "spooler_status",
                match dc.print_spooler.status {
                    SpoolerStatus::Running => "running",
                    SpoolerStatus::Stopped => "stopped",
                    SpoolerStatus::Disabled => "disabled",
                    SpoolerStatus::Unknown => "unknown",
                },
            );
            ev_str(
                &mut evidence,
                "start_mode",
                match dc.print_spooler.start_mode {
                    SpoolerStartMode::Auto => "auto",
                    SpoolerStartMode::Manual => "manual",
                    SpoolerStartMode::Disabled => "disabled",
                    SpoolerStartMode::Unknown => "unknown",
                },
            );
            if let Some(has_shared) = dc.print_spooler.has_shared_printers {
                ev_bool(&mut evidence, "has_shared_printers", has_shared);
            }

            let tag = if shared {
                "spooler_active_with_shared_printers"
            } else if is_running {
                "spooler_running"
            } else {
                "spooler_not_disabled"
            };

            failed_objects.push(AffectedObject {
                id: dc.object_sid.clone(),
                display_name: dc.hostname.clone(),
                distinguished_name: Some(dc.distinguished_name.clone()),
                object_type: "domain_controller".to_string(),
                risk_tag: Some(tag.to_string()),
                evidence,
            });

            dc_targets.push(DcTarget {
                hostname: dc.hostname.clone(),
                sam_account_name: dc.sam_account_name.clone(),
                distinguished_name: dc.distinguished_name.clone(),
                object_sid: dc.object_sid.clone(),
                is_rodc: dc.is_rodc,
                smb_not_required: false,
                ldap_not_required: false,
                spooler_running_or_enabled: true,
                has_shared_printers: dc.print_spooler.has_shared_printers,
            });
        } else if dc.print_spooler.status == SpoolerStatus::Unknown
            || dc.print_spooler.start_mode == SpoolerStartMode::Unknown
        {
            let mut evidence = Map::new();
            ev_str(&mut evidence, "hostname", &dc.hostname);
            if let Some(err) = &dc.print_spooler.error {
                ev_str(&mut evidence, "error", err);
            }
            unknown_objects.push(AffectedObject {
                id: dc.object_sid.clone(),
                display_name: dc.hostname.clone(),
                distinguished_name: Some(dc.distinguished_name.clone()),
                object_type: "domain_controller".to_string(),
                risk_tag: Some("spooler_probe_unknown".to_string()),
                evidence,
            });
        }
    }

    if failed_objects.is_empty() {
        let cov = snapshot.metadata.check_coverage.dc_print_spooler;
        if snapshot.domain_controllers.is_empty()
            || matches!(cov, CoverageStatus::Failed | CoverageStatus::Skipped)
            || !unknown_objects.is_empty()
        {
            let finding = make_finding(
                RuleId::Ad004,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                unknown_objects,
                tr(
                    language,
                    "No se pudo confirmar si el servicio Print Spooler está detenido y deshabilitado en todos los Domain Controllers.",
                    "Could not confirm whether Print Spooler is stopped and disabled on all Domain Controllers.",
                )
                .to_string(),
                tr(
                    language,
                    "Uno o más DCs devolvieron estado `unknown` o la sonda `dc_print_spooler` falló/fue omitida.",
                    "One or more DCs returned `unknown` or the `dc_print_spooler` check failed/was skipped.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad004,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "El servicio Print Spooler está detenido y deshabilitado en todos los Domain Controllers.",
                "Print Spooler is stopped and disabled on all Domain Controllers.",
            )
            .to_string(),
            tr(
                language,
                "Ningún Domain Controller expone el named pipe `\\pipe\\spoolss` ni tiene `Spooler` en modo automático o manual.",
                "No Domain Controller exposes `\\pipe\\spoolss` or keeps `Spooler` in Auto/Manual start mode.",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let count = failed_objects.len();
    let executive_summary = match language {
        Language::Es => format!(
            "{count} Domain Controller(s) mantienen el servicio Print Spooler activo o habilitado, exponiendo el dominio a coerción de autenticación (SpoolSample / PrinterBug) y ejecución remota (PrintNightmare).{}",
            if any_shared_printers {
                " ATENCIÓN: se detectaron impresoras compartidas en al menos un DC; el script incluye guardia de seguridad para no interrumpir colas activas sin `-Force`."
            } else {
                ""
            }
        ),
        Language::En => format!(
            "{count} Domain Controller(s) have Print Spooler running or enabled, exposing the domain to authentication coercion (SpoolSample / PrinterBug) and RCE (PrintNightmare).{}",
            if any_shared_printers {
                " WARNING: shared printers were detected on at least one DC; the script aborts unless `-Force` is passed."
            } else {
                ""
            }
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-004: {count} DC(s) presentan `print_spooler.status == running` o `start_mode != disabled`. El script `remediate_AD-004.ps1` consulta `Win32_Printer` (`Shared = True`) como guardia pre-vuelo antes de detener y deshabilitar el servicio `Spooler`, y provee guía de GPO en `Default Domain Controllers Policy`."
        ),
        Language::En => format!(
            "Finding AD-004: {count} DC(s) report `print_spooler.status == running` or `start_mode != disabled`. `remediate_AD-004.ps1` performs a `Win32_Printer` (`Shared = True`) pre-flight check before stopping/disabling `Spooler`, plus `Default Domain Controllers Policy` GPO guidance."
        ),
    };

    let finding = make_finding(
        RuleId::Ad004,
        title,
        FindingStatus::Fail,
        Severity::High,
        category,
        mitre,
        failed_objects,
        executive_summary,
        technical_details,
    );

    let seed = RemediationSeed {
        rule_id: RuleId::Ad004,
        tier: RemediationTier::QuickWin,
        breaking_change_risk: BreakingChangeRisk::Low,
        breaking_change_explanation: tr(
            language,
            "Los Domain Controllers no deben operar como servidores de impresión; si existiera alguna impresora compartida en el DC, la guardia pre-vuelo (`Win32_Printer` `Shared=True`) abortará el cambio hasta migrarla o usar `-Force`.",
            "Domain Controllers should not act as print servers; if shared printers exist on a DC, the pre-flight guard (`Win32_Printer` `Shared=True`) aborts unless `-Force` is supplied.",
        )
        .to_string(),
        prerequisites: vec![tr(
            language,
            "Confirmar mediante `Win32_Printer` que no hay impresoras compartidas alojadas en los DCs.",
            "Confirm via `Win32_Printer` that no shared printers are hosted on DCs.",
        )
        .to_string()],
        manual_steps: vec![
            tr(
                language,
                "Ejecutar `.\\remediate_AD-004.ps1 -WhatIf` para verificar la guardia de impresoras compartidas.",
                "Run `.\\remediate_AD-004.ps1 -WhatIf` to verify the shared-printers guard.",
            )
            .to_string(),
            tr(
                language,
                "Deshabilitar el servicio `Spooler` y fijar la política 'Allow Print Spooler to accept client connections = Disabled' en `Default Domain Controllers Policy`.",
                "Disable the `Spooler` service and set 'Allow Print Spooler to accept client connections = Disabled' in `Default Domain Controllers Policy`.",
            )
            .to_string(),
        ],
        preview_command: ".\\remediate_AD-004.ps1 -WhatIf".to_string(),
        verification_steps: vec![tr(
            language,
            "Confirmar en todos los DCs que `(Get-Service Spooler).Status -eq 'Stopped'` y `StartType -eq 'Disabled'`.",
            "Confirm on all DCs that `(Get-Service Spooler).Status -eq 'Stopped'` and `StartType -eq 'Disabled'`.",
        )
        .to_string()],
        context: RemediationContext::Ad004 { dcs: dc_targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}
