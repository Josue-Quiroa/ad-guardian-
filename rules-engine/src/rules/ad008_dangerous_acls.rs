//! Regla AD-008: ACLs peligrosas otorgadas a principales no privilegiados.

use serde_json::{Map, Value};

use crate::model::{
    AccessControlType, AclEntry, AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus,
    Language, RemediationTier, RuleId, Severity, Snapshot, TargetCategory,
};

use super::{
    ev_bool, ev_str, ev_u64, make_finding, tr, AclTarget, RemediationContext, RemediationSeed,
    RuleEvaluation,
};

const GUID_DS_REPLICATION_GET_CHANGES: &str = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2";
const GUID_DS_REPLICATION_GET_CHANGES_ALL: &str = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2";
const GUID_DS_REPLICATION_FILTERED: &str = "89e95b76-444d-4c62-991a-0facbeda640c";
const GUID_USER_FORCE_CHANGE_PWD: &str = "00299570-246d-11d0-a768-00aa006e0529";
const GUID_MEMBER_PROPERTY: &str = "bf9679c0-0de6-11d0-a285-00aa003049e2";
const GUID_GP_LINK_PROPERTY: &str = "f30e3bbe-9ff0-11d1-b603-0000f80367c1";

const MASK_GENERIC_ALL: u64 = 0x1000_0000;
const MASK_GENERIC_WRITE: u64 = 0x4000_0000;
const MASK_WRITE_DACL: u64 = 0x0004_0000;
const MASK_WRITE_OWNER: u64 = 0x0008_0000;
const MASK_WRITE_PROPERTY: u64 = 0x0000_0020;
const MASK_SELF: u64 = 0x0000_0008;
const MASK_EXTENDED_RIGHT: u64 = 0x0000_0100;
const MASK_FULL_CONTROL: u64 = 0x000F_01FF;

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "ACLs peligrosas sobre objetos críticos otorgadas a cuentas no privilegiadas",
        "Dangerous ACLs on critical objects granted to non-privileged principals",
    )
    .to_string();
    let category = tr(
        language,
        "Delegación y Permisos (ACLs) en Active Directory",
        "Active Directory Delegation & ACLs",
    )
    .to_string();
    let mitre = vec!["T1003.006".to_string(), "T1222.001".to_string()];

    let domain_sid = &snapshot.domain.domain_sid;
    let mut affected_objects = Vec::new();
    let mut acl_targets = Vec::new();
    let mut any_critical = false;

    for ace in &snapshot.acl_entries {
        // Solo ACEs Allow explícitos (nunca Deny ni heredados).
        if ace.access_control_type != AccessControlType::Allow || ace.is_inherited {
            continue;
        }

        let Some(classification) = classify_dangerous_ace(ace) else {
            continue;
        };

        if is_allowlisted_sid(&ace.trustee_sid, domain_sid, ace, &classification) {
            continue;
        }

        if classification.is_tier0_critical {
            any_critical = true;
        }

        let trustee_context_tag = detect_special_principal_tag(ace.trustee_name.as_deref());
        let risk_tag = match trustee_context_tag {
            Some(special) => format!("{}_{}", classification.tag, special),
            None => classification.tag.clone(),
        };

        let mut evidence = Map::new();
        ev_str(&mut evidence, "target_dn", &ace.target_dn);
        ev_str(&mut evidence, "target_name", &ace.target_name);
        ev_str(
            &mut evidence,
            "target_category",
            target_category_str(ace.target_category),
        );
        ev_str(&mut evidence, "trustee_sid", &ace.trustee_sid);
        if let Some(tn) = &ace.trustee_name {
            ev_str(&mut evidence, "trustee_name", tn);
        }
        ev_u64(&mut evidence, "rights_mask", ace.rights_mask);
        if let Some(guid) = &ace.object_type_guid {
            ev_str(&mut evidence, "object_type_guid", guid);
        }
        ev_bool(&mut evidence, "is_inherited", ace.is_inherited);
        evidence.insert(
            "active_directory_rights".to_string(),
            Value::Array(
                ace.active_directory_rights
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );

        let display_trustee = ace
            .trustee_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&ace.trustee_sid);

        affected_objects.push(AffectedObject {
            id: format!("{}::{}", ace.trustee_sid, ace.target_dn),
            display_name: format!("{display_trustee} -> {}", ace.target_name),
            distinguished_name: Some(ace.target_dn.clone()),
            object_type: "acl_entry".to_string(),
            risk_tag: Some(risk_tag),
            evidence,
        });

        acl_targets.push(AclTarget {
            target_dn: ace.target_dn.clone(),
            target_name: ace.target_name.clone(),
            trustee_sid: ace.trustee_sid.clone(),
            trustee_name: ace.trustee_name.clone(),
            rights: ace.active_directory_rights.clone(),
            rights_mask: ace.rights_mask,
            object_type_guid: ace.object_type_guid.clone(),
            inheritance_type: ace.inheritance_type.clone(),
        });
    }

    if affected_objects.is_empty() {
        let cov = snapshot.metadata.check_coverage.acls_critical_objects;
        if matches!(cov, CoverageStatus::Failed | CoverageStatus::Skipped) {
            let finding = make_finding(
                RuleId::Ad008,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                Vec::new(),
                tr(
                    language,
                    "No se pudo evaluar la exposición de ACLs sobre objetos críticos debido a cobertura incompleta o fallida.",
                    "Could not evaluate dangerous ACLs on critical objects due to failed or skipped coverage.",
                )
                .to_string(),
                tr(
                    language,
                    "La recolección `acls_critical_objects` falló o fue omitida; no se asume cumplimiento.",
                    "`acls_critical_objects` collection failed or was skipped; compliance cannot be assumed.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad008,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "No se detectaron ACEs explícitos peligrosos otorgados a principales no privilegiados sobre objetos críticos.",
                "No dangerous explicit ACEs granted to non-privileged principals on critical objects were detected.",
            )
            .to_string(),
            tr(
                language,
                "Todos los ACEs `Allow` explícitos en `domain_root`, `admin_sd_holder`, grupos/usuarios privilegiados, OU de DCs y GPOs pertenecen únicamente a SIDs/RIDs Tier-0 permitidos.",
                "All explicit `Allow` ACEs on `domain_root`, `admin_sd_holder`, privileged groups/users, DC OU, and GPOs belong exclusively to allowlisted Tier-0 SIDs/RIDs.",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let severity = if any_critical {
        Severity::Critical
    } else {
        Severity::High
    };
    let count = affected_objects.len();

    let has_msol = acl_targets.iter().any(|t| {
        t.trustee_name
            .as_deref()
            .map(|n| n.to_ascii_uppercase().contains("MSOL_"))
            .unwrap_or(false)
    });
    let has_exchange = acl_targets.iter().any(|t| {
        t.trustee_name
            .as_deref()
            .map(|n| n.to_ascii_lowercase().contains("exchange"))
            .unwrap_or(false)
    });

    let special_note = match (language, has_msol, has_exchange) {
        (Language::Es, true, true) => " Incluye cuentas etiquetadas `MSOL_` (Azure AD Connect) y grupos/permisos de `Exchange`: valide si son delegaciones operativas intencionales antes de revocar.",
        (Language::Es, true, false) => " Incluye cuenta etiquetada `MSOL_` (Azure AD Connect): verifique si el permiso DCSync sigue siendo requerido por sincronización antes de revocar.",
        (Language::Es, false, true) => " Incluye permisos asociados a `Exchange`: valide impacto en buzón/directorio antes de revocar.",
        (Language::En, true, true) => " Includes `MSOL_` (Azure AD Connect) and `Exchange` principals: validate operational need before revoking.",
        (Language::En, true, false) => " Includes `MSOL_` (Azure AD Connect) principal: verify DCSync requirement before revoking.",
        (Language::En, false, true) => " Includes `Exchange` principals: validate Exchange directory permissions before revoking.",
        _ => "",
    };

    let executive_summary = match language {
        Language::Es => format!(
            "Se detectaron {count} permiso(s) explícito(s) peligroso(s) en ACLs sobre objetos críticos de Active Directory otorgados a cuentas/grupos fuera de la allowlist Tier-0 (pudiendo habilitar DCSync, modificación de grupos privilegiados o toma de GPOs).{special_note}"
        ),
        Language::En => format!(
            "Detected {count} dangerous explicit ACL permission(s) on critical Active Directory objects granted to non-allowlisted principals (potentially enabling DCSync, privileged group takeover, or GPO tampering).{special_note}"
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-008: se evaluaron únicamente ACEs `Allow` explícitos (`is_inherited == false`) mediante allowlist estricta por SID/RID canónico (independiente del idioma del SO). Se identificaron {count} ACE(s) críticos ({} Tier-0 / DCSync / AdminSDHolder).{special_note} El script `remediate_AD-008.ps1` realiza remoción quirúrgica vía `RemoveAccessRuleSpecific` respaldando previamente el SDDL completo y la definición del ACE.",
            if any_critical { "incluye" } else { "alcance acotado, sin" }
        ),
        Language::En => format!(
            "Finding AD-008: evaluated explicit `Allow` ACEs (`is_inherited == false`) using an OS-language-independent canonical SID/RID allowlist. Identified {count} dangerous ACE(s) ({} Tier-0 / DCSync / AdminSDHolder).{special_note} `remediate_AD-008.ps1` performs surgical removal via `RemoveAccessRuleSpecific` after backing up full SDDL and ACE details.",
            if any_critical { "includes" } else { "scoped, without" }
        ),
    };

    let finding = make_finding(
        RuleId::Ad008,
        title,
        FindingStatus::Fail,
        severity,
        category,
        mitre,
        affected_objects,
        executive_summary,
        technical_details,
    );

    let seed = RemediationSeed {
        rule_id: RuleId::Ad008,
        tier: RemediationTier::SensitiveChange,
        breaking_change_risk: BreakingChangeRisk::High,
        breaking_change_explanation: tr(
            language,
            "Revocar permisos en ACLs de objetos críticos puede interrumpir servicios legítimos como Azure AD Connect (`MSOL_`), Exchange o flujos de mesa de ayuda delegados si no se valida primero. Utilice filtros `-TargetDn` y `-TrusteeSid` con `-WhatIf`.",
            "Revoking ACL permissions on critical objects may break legitimate services such as Azure AD Connect (`MSOL_`), Exchange, or delegated helpdesk workflows if not validated first. Use `-TargetDn` and `-TrusteeSid` with `-WhatIf`.",
        )
        .to_string(),
        prerequisites: vec![
            tr(
                language,
                "Confirmar si las entradas etiquetadas `MSOL_` o `Exchange` corresponden a integraciones activas.",
                "Confirm whether `MSOL_` or `Exchange` entries belong to active integrations.",
            )
            .to_string(),
            tr(
                language,
                "Respaldar el SDDL previo (realizado automáticamente por `remediate_AD-008.ps1` antes de modificar la DACL).",
                "Back up prior SDDL (performed automatically by `remediate_AD-008.ps1` before modifying the DACL).",
            )
            .to_string(),
        ],
        manual_steps: vec![
            tr(
                language,
                "Simular primero por objeto/principal específico: `.\\remediate_AD-008.ps1 -TargetDn '<DN>' -TrusteeSid '<SID>' -WhatIf`.",
                "Preview per target/trustee first: `.\\remediate_AD-008.ps1 -TargetDn '<DN>' -TrusteeSid '<SID>' -WhatIf`.",
            )
            .to_string(),
            tr(
                language,
                "Aplicar la remoción quirúrgica de cada ACE no autorizado; ante cualquier incidencia, restaurar exactamente con `rollback_AD-008.ps1`.",
                "Apply surgical removal for each unauthorized ACE; restore immediately with `rollback_AD-008.ps1` if needed.",
            )
            .to_string(),
        ],
        preview_command: ".\\remediate_AD-008.ps1 -WhatIf".to_string(),
        verification_steps: vec![tr(
            language,
            "Re-auditar las ACLs de los objetos afectados (y verificar la propagación de `AdminSDHolder` / SDProp si aplica).",
            "Re-audit ACLs on affected objects (and verify `AdminSDHolder` / SDProp propagation if applicable).",
        )
        .to_string()],
        context: RemediationContext::Ad008 { aces: acl_targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}

struct AceDanger {
    tag: String,
    is_tier0_critical: bool,
    is_rodc_read_replication_only: bool,
}

fn classify_dangerous_ace(ace: &AclEntry) -> Option<AceDanger> {
    let rights_lower: Vec<String> = ace
        .active_directory_rights
        .iter()
        .map(|r| r.to_ascii_lowercase())
        .collect();
    let has_right_name = |needle: &str| rights_lower.iter().any(|r| r == needle);

    let guid = ace
        .object_type_guid
        .as_deref()
        .map(|g| g.to_ascii_lowercase());
    let guid_str = guid.as_deref();

    let is_generic_all = has_right_name("genericall")
        || (ace.rights_mask & MASK_GENERIC_ALL) != 0
        || (ace.rights_mask & MASK_FULL_CONTROL) == MASK_FULL_CONTROL;
    let is_write_dacl =
        has_right_name("writedacl") || (ace.rights_mask & MASK_WRITE_DACL) != 0;
    let is_write_owner =
        has_right_name("writeowner") || (ace.rights_mask & MASK_WRITE_OWNER) != 0;
    let is_generic_write =
        has_right_name("genericwrite") || (ace.rights_mask & MASK_GENERIC_WRITE) != 0;
    let is_write_prop =
        has_right_name("writeproperty") || (ace.rights_mask & MASK_WRITE_PROPERTY) != 0;
    let is_self = has_right_name("self")
        || has_right_name("writeself")
        || (ace.rights_mask & MASK_SELF) != 0;
    let is_ext_right = has_right_name("extendedright")
        || has_right_name("controlaccess")
        || has_right_name("allextendedrights")
        || has_right_name("forcechangepassword")
        || has_right_name("dcsync")
        || (ace.rights_mask & MASK_EXTENDED_RIGHT) != 0;

    let is_dcsync_guid = matches!(
        guid_str,
        Some(GUID_DS_REPLICATION_GET_CHANGES)
            | Some(GUID_DS_REPLICATION_GET_CHANGES_ALL)
            | Some(GUID_DS_REPLICATION_FILTERED)
    );
    let is_rodc_repl_read_only = guid_str == Some(GUID_DS_REPLICATION_GET_CHANGES)
        && !is_generic_all
        && !is_write_dacl
        && !is_write_owner
        && !is_generic_write;

    // DCSync en domain_root
    if ace.target_category == TargetCategory::DomainRoot
        && (has_right_name("dcsync")
            || (is_ext_right && (is_dcsync_guid || guid_str.is_none()))
            || is_generic_all)
    {
        return Some(AceDanger {
            tag: "dcsync_or_domain_root_takeover".to_string(),
            is_tier0_critical: true,
            is_rodc_read_replication_only: is_rodc_repl_read_only,
        });
    }

    if is_generic_all || is_write_dacl || is_write_owner {
        let tier0 = !matches!(ace.target_category, TargetCategory::Gpo);
        return Some(AceDanger {
            tag: if is_generic_all {
                "generic_all"
            } else if is_write_dacl {
                "write_dacl"
            } else {
                "write_owner"
            }
            .to_string(),
            is_tier0_critical: tier0,
            is_rodc_read_replication_only: false,
        });
    }

    if is_generic_write {
        let tier0 = matches!(
            ace.target_category,
            TargetCategory::DomainRoot | TargetCategory::AdminSdHolder | TargetCategory::DcOu
        );
        return Some(AceDanger {
            tag: "generic_write".to_string(),
            is_tier0_critical: tier0,
            is_rodc_read_replication_only: false,
        });
    }

    if is_write_prop
        && (guid_str.is_none()
            || guid_str == Some(GUID_MEMBER_PROPERTY)
            || guid_str == Some(GUID_GP_LINK_PROPERTY))
    {
        let tier0 = matches!(
            ace.target_category,
            TargetCategory::DomainRoot | TargetCategory::AdminSdHolder | TargetCategory::DcOu
        );
        return Some(AceDanger {
            tag: "write_property_critical".to_string(),
            is_tier0_critical: tier0,
            is_rodc_read_replication_only: false,
        });
    }

    if is_self
        && ace.target_category == TargetCategory::PrivilegedGroup
        && (guid_str.is_none() || guid_str == Some(GUID_MEMBER_PROPERTY))
    {
        return Some(AceDanger {
            tag: "self_add_member_privileged_group".to_string(),
            is_tier0_critical: true,
            is_rodc_read_replication_only: false,
        });
    }

    if is_ext_right
        && (has_right_name("forcechangepassword")
            || has_right_name("allextendedrights")
            || guid_str == Some(GUID_USER_FORCE_CHANGE_PWD)
            || (guid_str.is_none()
                && matches!(
                    ace.target_category,
                    TargetCategory::PrivilegedUser
                        | TargetCategory::AdminSdHolder
                        | TargetCategory::DomainRoot
                )))
    {
        let tier0 = matches!(
            ace.target_category,
            TargetCategory::DomainRoot | TargetCategory::AdminSdHolder
        );
        return Some(AceDanger {
            tag: "extended_right_critical".to_string(),
            is_tier0_critical: tier0,
            is_rodc_read_replication_only: false,
        });
    }

    None
}

/// Allowlist estrictamente por SID/RID canónico (independiente del idioma del SO).
fn is_allowlisted_sid(
    trustee_sid: &str,
    domain_sid: &str,
    ace: &AclEntry,
    danger: &AceDanger,
) -> bool {
    let sid = trustee_sid.trim();
    if sid.eq_ignore_ascii_case("S-1-5-18")
        || sid.eq_ignore_ascii_case("S-1-5-9")
        || sid.eq_ignore_ascii_case("S-1-5-32-544")
    {
        return true;
    }

    let domain_admin_sids = [
        format!("{domain_sid}-500"),
        format!("{domain_sid}-512"),
        format!("{domain_sid}-516"),
        format!("{domain_sid}-518"),
        format!("{domain_sid}-519"),
    ];
    if domain_admin_sids
        .iter()
        .any(|allowed| sid.eq_ignore_ascii_case(allowed))
    {
        return true;
    }

    // En dominios hijo de un bosque, Enterprise/Schema Admins llevan el SID raíz del bosque + -518/-519.
    if sid.starts_with("S-1-5-21-") && (sid.ends_with("-518") || sid.ends_with("-519")) {
        return true;
    }

    // Enterprise Read-only Domain Controllers (-498) solo para lectura de replicación (1131f6aa) en domain_root.
    if ace.target_category == TargetCategory::DomainRoot
        && danger.is_rodc_read_replication_only
        && sid.starts_with("S-1-5-21-")
        && sid.ends_with("-498")
    {
        return true;
    }

    false
}

fn detect_special_principal_tag(trustee_name: Option<&str>) -> Option<&'static str> {
    let name = trustee_name?;
    let upper = name.to_ascii_uppercase();
    if upper.contains("MSOL_") {
        return Some("msol");
    }
    if upper.contains("EXCHANGE") {
        return Some("exchange");
    }
    None
}

fn target_category_str(cat: TargetCategory) -> &'static str {
    match cat {
        TargetCategory::DomainRoot => "domain_root",
        TargetCategory::AdminSdHolder => "admin_sd_holder",
        TargetCategory::PrivilegedGroup => "privileged_group",
        TargetCategory::PrivilegedUser => "privileged_user",
        TargetCategory::DcOu => "dc_ou",
        TargetCategory::Gpo => "gpo",
    }
}
