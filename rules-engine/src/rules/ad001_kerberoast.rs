//! Regla AD-001: Cuentas de usuario Kerberoastables.

use serde_json::{Map, Value};

use crate::model::{
    AccountType, AffectedObject, BreakingChangeRisk, CoverageStatus, FindingStatus, Language,
    RemediationTier, RuleId, Severity, Snapshot,
};

use super::{
    ev_bool, ev_str, ev_u64, make_finding, non_empty_display, tr, RemediationContext,
    RemediationSeed, RuleEvaluation, UserTarget,
};

const UAC_WORKSTATION_TRUST: u32 = 0x1000;
const UAC_SERVER_TRUST: u32 = 0x2000;
const UAC_INTERDOMAIN_TRUST: u32 = 0x0800;
const AES_128_BIT: u32 = 0x08;
const AES_256_BIT: u32 = 0x10;
const AES_BOTH_MASK: u32 = 0x18;

pub fn evaluate(snapshot: &Snapshot, language: Language) -> RuleEvaluation {
    let title = tr(
        language,
        "Cuentas de usuario con SPN expuestas a Kerberoasting",
        "User accounts with SPNs exposed to Kerberoasting",
    )
    .to_string();
    let category = tr(
        language,
        "Credenciales y Delegación Kerberos",
        "Kerberos Credentials & Delegation",
    )
    .to_string();
    let mitre = vec!["T1558.003".to_string()];

    let mut affected_objects = Vec::new();
    let mut targets = Vec::new();
    let mut any_privileged = false;
    let mut no_aes_count = 0_usize;

    for user in &snapshot.users {
        if !user.enabled {
            continue;
        }
        // Exclusiones anti-falso positivo: krbtgt, gMSA, sMSA, trusts y cuentas de equipo.
        if matches!(
            user.account_type,
            AccountType::Krbtgt | AccountType::Gmsa | AccountType::Smsa | AccountType::Trust
        ) || user.sam_account_name.eq_ignore_ascii_case("krbtgt")
            || user.sam_account_name.ends_with('$')
            || (user.user_account_control
                & (UAC_WORKSTATION_TRUST | UAC_SERVER_TRUST | UAC_INTERDOMAIN_TRUST))
                != 0
        {
            continue;
        }

        let spns: Vec<String> = user
            .service_principal_names
            .iter()
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .collect();
        if spns.is_empty() {
            continue;
        }

        let is_priv = user.is_privileged || user.admin_count.unwrap_or(0) >= 1;
        any_privileged |= is_priv;

        let enc = user.supported_encryption_types.unwrap_or(0);
        let has_aes = (enc & (AES_128_BIT | AES_256_BIT)) != 0;
        let has_full_aes = (enc & AES_BOTH_MASK) == AES_BOTH_MASK;
        if !has_aes {
            no_aes_count += 1;
        }

        let risk_tag = match (is_priv, has_aes) {
            (true, false) => "privileged_rc4_only",
            (true, true) => "privileged_aes_enabled",
            (false, false) => "standard_rc4_only",
            (false, true) => "standard_aes_enabled",
        };

        let mut evidence = Map::new();
        ev_str(&mut evidence, "sam_account_name", &user.sam_account_name);
        ev_bool(&mut evidence, "is_privileged", is_priv);
        if let Some(ac) = user.admin_count {
            ev_u64(&mut evidence, "admin_count", u64::from(ac));
        }
        ev_u64(&mut evidence, "supported_encryption_types", u64::from(enc));
        ev_bool(&mut evidence, "aes_enabled", has_aes);
        ev_bool(&mut evidence, "aes_both_128_256", has_full_aes);
        evidence.insert(
            "service_principal_names".to_string(),
            Value::Array(spns.into_iter().map(Value::String).collect()),
        );

        affected_objects.push(AffectedObject {
            id: user.object_sid.clone(),
            display_name: non_empty_display(user.display_name.as_deref(), &user.sam_account_name),
            distinguished_name: Some(user.distinguished_name.clone()),
            object_type: "user".to_string(),
            risk_tag: Some(risk_tag.to_string()),
            evidence,
        });

        targets.push(UserTarget {
            sam_account_name: user.sam_account_name.clone(),
            distinguished_name: user.distinguished_name.clone(),
            object_sid: user.object_sid.clone(),
            user_account_control: user.user_account_control,
            supported_encryption_types: user.supported_encryption_types,
            is_privileged: is_priv,
        });
    }

    if affected_objects.is_empty() {
        let cov = snapshot.metadata.check_coverage.ldap_users;
        if matches!(cov, CoverageStatus::Failed | CoverageStatus::Skipped) {
            let finding = make_finding(
                RuleId::Ad001,
                title,
                FindingStatus::Indeterminate,
                Severity::Info,
                category,
                mitre,
                Vec::new(),
                tr(
                    language,
                    "No se pudo determinar la exposición a Kerberoasting porque la recolección de usuarios LDAP falló o fue omitida.",
                    "Could not determine Kerberoasting exposure because LDAP user collection failed or was skipped.",
                )
                .to_string(),
                tr(
                    language,
                    "Estado de cobertura `ldap_users` insuficiente para confirmar ausencia de cuentas con SPN. Ejecute el recolector con permisos de lectura completos en el dominio.",
                    "Coverage `ldap_users` is insufficient to confirm absence of SPN accounts. Re-run the collector with full read access.",
                )
                .to_string(),
            );
            return RuleEvaluation {
                finding,
                remediation_seed: None,
            };
        }

        let finding = make_finding(
            RuleId::Ad001,
            title,
            FindingStatus::Pass,
            Severity::Info,
            category,
            mitre,
            Vec::new(),
            tr(
                language,
                "No se detectaron cuentas de usuario habilitadas con SPN expuestas a Kerberoasting (tras excluir krbtgt, gMSA, sMSA y equipos).",
                "No enabled user accounts with SPNs exposed to Kerberoasting were detected (after excluding krbtgt, gMSA, sMSA, and computer accounts).",
            )
            .to_string(),
            tr(
                language,
                "Todas las cuentas de usuario humanas/servicio revisadas carecen de `servicePrincipalName` asignado.",
                "All inspected user/service accounts lack `servicePrincipalName` values.",
            )
            .to_string(),
        );
        return RuleEvaluation {
            finding,
            remediation_seed: None,
        };
    }

    let severity = if any_privileged {
        Severity::Critical
    } else {
        Severity::High
    };
    let count = affected_objects.len();

    let executive_summary = match language {
        Language::Es => format!(
            "Se detectaron {count} cuenta(s) de usuario habilitadas con SPN expuestas a Kerberoasting ({no_aes_count} sin soporte AES configurado). Cualquier usuario autenticado puede solicitar tickets TGS y descifrarlos offline. IMPORTANTE: habilitar AES (0x18) mediante `-Mode HardenEncryption` es la opción segura por defecto para no romper servicios, pero solo endurece el cifrado del TGS y NO elimina Kerberoasting si la contraseña es débil; la remediación definitiva exige una contraseña aleatoria >25 caracteres, migración a gMSA o remoción del SPN."
        ),
        Language::En => format!(
            "Detected {count} enabled user account(s) with SPNs exposed to Kerberoasting ({no_aes_count} without AES encryption enabled). Any authenticated user can request TGS tickets for offline cracking. IMPORTANT: enabling AES (0x18) via `-Mode HardenEncryption` is the safe default that avoids breaking services, but it only hardens TGS encryption and does NOT eliminate Kerberoasting if the password is weak; definitive remediation requires a random password >25 characters, gMSA migration, or SPN removal."
        ),
    };

    let technical_details = match language {
        Language::Es => format!(
            "Hallazgo AD-001: {count} cuenta(s) habilitada(s) presentan `servicePrincipalName` no vacío tras excluir `krbtgt`, `gMSA`, `sMSA`, trusts y cuentas de equipo (`$` / `0x1000` / `0x2000`). Cuentas privilegiadas afectadas (`is_privileged` o `adminCount >= 1`): {}. Cuentas sin AES (`msDS-SupportedEncryptionTypes & 0x18 == 0`): {no_aes_count}. Advertencia técnica clave: el modo por defecto `-Mode HardenEncryption` establece `msDS-SupportedEncryptionTypes = 0x18` (AES128+AES256) para eliminar el downgrade a RC4 sin interrumpir aplicaciones; sin embargo, habilitar AES NO elimina el ataque Kerberoasting ante contraseñas débiles o predecibles. La eliminación definitiva requiere: (1) rotar a contraseña aleatoria >25 caracteres, (2) migrar el servicio a `gMSA`, o (3) eliminar el SPN obsoleto con `-ConfirmClearSpn -TargetSamAccountName <cuenta>`.",
            if any_privileged { "Sí" } else { "No" }
        ),
        Language::En => format!(
            "Finding AD-001: {count} enabled user account(s) have non-empty `servicePrincipalName` after excluding `krbtgt`, `gMSA`, `sMSA`, trusts, and machine accounts. Privileged accounts affected: {}. Accounts without AES (`msDS-SupportedEncryptionTypes & 0x18 == 0`): {no_aes_count}. Key technical caveat: default `-Mode HardenEncryption` sets `msDS-SupportedEncryptionTypes = 0x18` (AES128+AES256) to prevent RC4 downgrade without breaking services, yet enabling AES does NOT eliminate Kerberoasting against weak passwords. Definitive fix requires: (1) rotating to a random >25-character password, (2) migrating to `gMSA`, or (3) clearing an obsolete SPN with `-ConfirmClearSpn -TargetSamAccountName <account>`.",
            if any_privileged { "Yes" } else { "No" }
        ),
    };

    let breaking_change_explanation = tr(
        language,
        "El modo seguro por defecto (-Mode HardenEncryption) solo habilita AES (0x18) en msDS-SupportedEncryptionTypes para evitar caídas de servicio, pero NO elimina Kerberoasting si la contraseña es débil (requiere contraseña >25 caracteres, gMSA o remoción del SPN). Eliminar SPNs con -ConfirmClearSpn puede romper autenticación Kerberos si el servicio aún depende del SPN.",
        "Default safe mode (-Mode HardenEncryption) only enables AES (0x18) on msDS-SupportedEncryptionTypes to avoid service outages, but does NOT eliminate Kerberoasting if the password is weak (requires >25-char password, gMSA, or SPN removal). Clearing SPNs with -ConfirmClearSpn may break Kerberos authentication if a service still relies on the SPN.",
    )
    .to_string();

    let finding = make_finding(
        RuleId::Ad001,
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
        rule_id: RuleId::Ad001,
        tier: RemediationTier::SensitiveChange,
        breaking_change_risk: BreakingChangeRisk::High,
        breaking_change_explanation,
        prerequisites: vec![
            tr(
                language,
                "Inventario confirmado de servicios dependientes de cada SPN afectado.",
                "Confirmed inventory of services depending on each affected SPN.",
            )
            .to_string(),
            tr(
                language,
                "Permisos de escritura sobre los atributos de las cuentas objetivo en Active Directory.",
                "Write permissions on target account attributes in Active Directory.",
            )
            .to_string(),
        ],
        manual_steps: vec![
            tr(
                language,
                "Ejecutar en modo seguro -Mode HardenEncryption (habilita AES 0x18 sin retirar SPNs) previa prueba con -WhatIf.",
                "Run in safe mode -Mode HardenEncryption (enables AES 0x18 without removing SPNs) after testing with -WhatIf.",
            )
            .to_string(),
            tr(
                language,
                "Aplicar remediación definitiva: rotar la contraseña a >25 caracteres aleatorios, migrar el servicio a gMSA, o retirar SPNs obsoletos con -ConfirmClearSpn -TargetSamAccountName.",
                "Apply definitive remediation: rotate password to >25 random characters, migrate service to gMSA, or clear obsolete SPNs with -ConfirmClearSpn -TargetSamAccountName.",
            )
            .to_string(),
        ],
        preview_command: ".\\remediate_AD-001.ps1 -Mode HardenEncryption -WhatIf".to_string(),
        verification_steps: vec![
            tr(
                language,
                "Verificar que msDS-SupportedEncryptionTypes incluye 0x18 (24) en las cuentas endurecidas.",
                "Verify msDS-SupportedEncryptionTypes includes 0x18 (24) on hardened accounts.",
            )
            .to_string(),
            tr(
                language,
                "Confirmar que las cuentas humanas privilegiadas no conservan SPNs innecesarios y que las contraseñas de cuentas de servicio superan 25 caracteres aleatorios o usan gMSA.",
                "Confirm privileged human accounts do not retain unnecessary SPNs and service account passwords exceed 25 random characters or use gMSA.",
            )
            .to_string(),
        ],
        context: RemediationContext::Ad001 { targets },
    };

    RuleEvaluation {
        finding,
        remediation_seed: Some(seed),
    }
}
