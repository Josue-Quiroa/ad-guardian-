use std::fs;

use chrono::{Duration, TimeZone, Utc};
use tempfile::TempDir;

use rules_engine::model::*;
use rules_engine::remediation::{
    ps_single_quoted_literal, sha256_hex, validate_guid, validate_sid,
};
use rules_engine::run_audit;
use rules_engine::scoring::{
    blast_radius_multiplier, calculate_coverage_confidence, calculate_score,
    compute_risk_contribution,
};

fn base_hardened_snapshot() -> Snapshot {
    let now = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
    let domain_sid = "S-1-5-21-1111111111-2222222222-3333333333".to_string();

    Snapshot {
        schema_type: "snapshot".to_string(),
        schema_version: "1.0.0".to_string(),
        metadata: SnapshotMetadata {
            snapshot_id: "11111111-2222-4333-8444-555555555555".to_string(),
            collector_version: "1.0.0".to_string(),
            collected_at_utc: now,
            collector_host: "ADM-01.corp.local".to_string(),
            collector_user_sid: Some(format!("{domain_sid}-1105")),
            collector_user_sam: Some("audit_svc".to_string()),
            collector_is_elevated: true,
            collection_duration_ms: 420,
            warnings: vec![],
            check_coverage: CheckCoverage {
                ldap_users: CoverageStatus::Complete,
                ldap_computers: CoverageStatus::Complete,
                ldap_groups: CoverageStatus::Complete,
                domain_policy: CoverageStatus::Complete,
                dc_smb_signing: CoverageStatus::Complete,
                dc_ldap_signing: CoverageStatus::Complete,
                dc_print_spooler: CoverageStatus::Complete,
                acls_critical_objects: CoverageStatus::Complete,
                gpo_sysvol: CoverageStatus::Complete,
            },
        },
        domain: DomainInfo {
            dns_root: "corp.local".to_string(),
            netbios_name: "CORP".to_string(),
            distinguished_name: "DC=corp,DC=local".to_string(),
            domain_sid: domain_sid.clone(),
            forest_dns_root: "corp.local".to_string(),
            functional_level: 7,
            functional_level_name: "Windows2016Domain".to_string(),
            pdc_emulator: Some("DC01.corp.local".to_string()),
            machine_account_quota: Some(0),
            password_policy: PasswordPolicy {
                min_pwd_length: Some(14),
                pwd_history_length: Some(24),
                max_pwd_age_days: Some(90),
                min_pwd_age_days: Some(1),
                pwd_properties: Some(1),
                lockout_threshold: Some(5),
                lockout_duration_mins: Some(15),
                lockout_observation_window_mins: Some(15),
                fine_grained_policies: vec![],
            },
        },
        domain_controllers: vec![DomainController {
            hostname: "DC01.corp.local".to_string(),
            sam_account_name: "DC01$".to_string(),
            distinguished_name: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local".to_string(),
            object_sid: format!("{domain_sid}-1000"),
            operating_system: Some("Windows Server 2022 Datacenter".to_string()),
            is_rodc: false,
            is_pdc_emulator: true,
            ipv4_address: Some("10.0.0.10".to_string()),
            smb_signing: SmbSigningProbe {
                status: SigningStatus::Required,
                probe_method: SmbProbeMethod::Smb2Negotiate,
                gpo_require_security_signature: Some(true),
                error: None,
            },
            ldap_signing: LdapSigningProbe {
                status: SigningStatus::Required,
                probe_method: LdapProbeMethod::LdapUnsignedBind,
                channel_binding: ChannelBindingStatus::Always,
                gpo_ldap_server_integrity: Some(2),
                error: None,
            },
            print_spooler: PrintSpoolerProbe {
                status: SpoolerStatus::Disabled,
                start_mode: SpoolerStartMode::Disabled,
                detection_method: SpoolerDetectionMethod::Combined,
                has_shared_printers: Some(false),
                error: None,
            },
        }],
        users: vec![
            // krbtgt con SPN e inactivo debe ser excluido de AD-001 y AD-006
            AdUser {
                sam_account_name: "krbtgt".to_string(),
                distinguished_name: "CN=krbtgt,CN=Users,DC=corp,DC=local".to_string(),
                object_sid: format!("{domain_sid}-502"),
                user_principal_name: None,
                display_name: Some("krbtgt".to_string()),
                enabled: false,
                user_account_control: 0x0202,
                account_type: AccountType::Krbtgt,
                admin_count: Some(1),
                is_privileged: true,
                privileged_groups: vec![],
                service_principal_names: vec!["kadmin/changepw".to_string()],
                supported_encryption_types: Some(0x18),
                pwd_last_set_utc: Some(now - Duration::days(30)),
                last_logon_utc: None,
                last_logon_source: LastLogonSource::Never,
                when_created_utc: Some(now - Duration::days(1000)),
                password_never_expires: false,
                dont_req_preauth: false,
                trusted_for_delegation: false,
            },
            // gMSA con SPN debe ser excluida de AD-001
            AdUser {
                sam_account_name: "svc_gmsa$".to_string(),
                distinguished_name: "CN=svc_gmsa,CN=Managed Service Accounts,DC=corp,DC=local"
                    .to_string(),
                object_sid: format!("{domain_sid}-1201"),
                user_principal_name: None,
                display_name: Some("gMSA SQL".to_string()),
                enabled: true,
                user_account_control: 0x1000,
                account_type: AccountType::Gmsa,
                admin_count: None,
                is_privileged: false,
                privileged_groups: vec![],
                service_principal_names: vec!["MSSQLSvc/sql01.corp.local:1433".to_string()],
                supported_encryption_types: Some(0x18),
                pwd_last_set_utc: Some(now - Duration::days(5)),
                last_logon_utc: Some(now - Duration::days(1)),
                last_logon_source: LastLogonSource::LastLogonDcMax,
                when_created_utc: Some(now - Duration::days(300)),
                password_never_expires: false,
                dont_req_preauth: false,
                trusted_for_delegation: false,
            },
            // Administrador privilegiado activo y con expiración normal, creado recientemente (<90d)
            AdUser {
                sam_account_name: "adm_nuevo".to_string(),
                distinguished_name: "CN=adm_nuevo,OU=Tier0,DC=corp,DC=local".to_string(),
                object_sid: format!("{domain_sid}-1202"),
                user_principal_name: Some("adm_nuevo@corp.local".to_string()),
                display_name: Some("Admin Nuevo".to_string()),
                enabled: true,
                user_account_control: 0x0200,
                account_type: AccountType::User,
                admin_count: Some(1),
                is_privileged: true,
                privileged_groups: vec!["Admins. del dominio".to_string()],
                service_principal_names: vec![],
                supported_encryption_types: Some(0x18),
                pwd_last_set_utc: Some(now - Duration::days(10)),
                last_logon_utc: None,
                last_logon_source: LastLogonSource::Never,
                when_created_utc: Some(now - Duration::days(15)),
                password_never_expires: false,
                dont_req_preauth: false,
                trusted_for_delegation: false,
            },
        ],
        computers: vec![AdComputer {
            sam_account_name: "DC01$".to_string(),
            dns_host_name: Some("DC01.corp.local".to_string()),
            distinguished_name: "CN=DC01,OU=Domain Controllers,DC=corp,DC=local".to_string(),
            object_sid: format!("{domain_sid}-1000"),
            operating_system: Some("Windows Server 2022".to_string()),
            enabled: true,
            user_account_control: 0x82000, // DC tiene SERVER_TRUST_ACCOUNT + TRUSTED_FOR_DELEGATION
            primary_group_id: Some(516),
            is_domain_controller: true,
            trusted_for_delegation: true,
            last_logon_utc: Some(now - Duration::days(1)),
        }],
        privileged_groups: vec![PrivilegedGroup {
            name: "Admins. del dominio".to_string(),
            sid: format!("{domain_sid}-512"),
            distinguished_name: "CN=Admins. del dominio,CN=Users,DC=corp,DC=local".to_string(),
            direct_member_count: 1,
            recursive_member_sids: vec![format!("{domain_sid}-1202")],
        }],
        acl_entries: vec![
            // Allowlist por SID/RID (-512, S-1-5-32-544, -498 lectura replicación) y Deny/Inherited excluidos
            AclEntry {
                target_dn: "DC=corp,DC=local".to_string(),
                target_name: "corp.local".to_string(),
                target_sid: Some(domain_sid.clone()),
                target_category: TargetCategory::DomainRoot,
                trustee_sid: format!("{domain_sid}-512"),
                trustee_name: Some("Admins. del dominio".to_string()), // Nombre en español!
                trustee_type: TrusteeType::Group,
                access_control_type: AccessControlType::Allow,
                active_directory_rights: vec!["GenericAll".to_string()],
                rights_mask: 0x1000_0000,
                object_type_guid: None,
                inheritance_type: "All".to_string(),
                is_inherited: false,
                sddl_hash: None,
            },
            AclEntry {
                target_dn: "DC=corp,DC=local".to_string(),
                target_name: "corp.local".to_string(),
                target_sid: Some(domain_sid.clone()),
                target_category: TargetCategory::DomainRoot,
                trustee_sid: format!("{domain_sid}-498"),
                trustee_name: Some("Enterprise Read-only Domain Controllers".to_string()),
                trustee_type: TrusteeType::Group,
                access_control_type: AccessControlType::Allow,
                active_directory_rights: vec!["ExtendedRight".to_string()],
                rights_mask: 0x100,
                object_type_guid: Some("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2".to_string()),
                inheritance_type: "None".to_string(),
                is_inherited: false,
                sddl_hash: None,
            },
            // ACE Deny explícito sobre AdminSDHolder no debe disparar falso positivo
            AclEntry {
                target_dn: "CN=AdminSDHolder,CN=System,DC=corp,DC=local".to_string(),
                target_name: "AdminSDHolder".to_string(),
                target_sid: None,
                target_category: TargetCategory::AdminSdHolder,
                trustee_sid: format!("{domain_sid}-1999"),
                trustee_name: Some("CORP\\usuario_restringido".to_string()),
                trustee_type: TrusteeType::User,
                access_control_type: AccessControlType::Deny,
                active_directory_rights: vec!["GenericAll".to_string()],
                rights_mask: 0x1000_0000,
                object_type_guid: None,
                inheritance_type: "None".to_string(),
                is_inherited: false,
                sddl_hash: None,
            },
            // ACE heredado no debe disparar AD-008
            AclEntry {
                target_dn: "CN=Admins. del dominio,CN=Users,DC=corp,DC=local".to_string(),
                target_name: "Admins. del dominio".to_string(),
                target_sid: Some(format!("{domain_sid}-512")),
                target_category: TargetCategory::PrivilegedGroup,
                trustee_sid: format!("{domain_sid}-1998"),
                trustee_name: Some("CORP\\heredado".to_string()),
                trustee_type: TrusteeType::User,
                access_control_type: AccessControlType::Allow,
                active_directory_rights: vec!["WriteDacl".to_string()],
                rights_mask: 0x40000,
                object_type_guid: None,
                inheritance_type: "All".to_string(),
                is_inherited: true,
                sddl_hash: None,
            },
        ],
    }
}

#[test]
fn hardened_domain_scores_zero_and_passes_all_eight_rules() {
    let snap = base_hardened_snapshot();
    let temp = TempDir::new().unwrap();
    let result = run_audit(&snap, temp.path(), Language::Es).unwrap();

    assert_eq!(result.findings.len(), 8);
    assert_eq!(result.summary.risk_score, 0);
    assert_eq!(result.summary.risk_level, RiskLevel::Low);
    assert_eq!(result.summary.coverage_confidence, CoverageConfidence::Complete);
    assert_eq!(result.summary.score_breakdown.rules_passed, 8);
    assert_eq!(result.summary.score_breakdown.rules_failed, 0);
    assert_eq!(result.summary.score_breakdown.rules_indeterminate, 0);
    assert_eq!(result.remediation_manifest.generated_scripts.len(), 0);
    assert!(temp.path().join("manifest.sha256").exists());
}

#[test]
fn all_eight_rules_fail_and_generate_verified_scripts_and_hashes() {
    let mut snap = base_hardened_snapshot();
    let now = snap.metadata.collected_at_utc;
    let domain_sid = snap.domain.domain_sid.clone();

    // AD-001: usuario privilegiado con SPN y sin AES + payload de inyección PS
    snap.users.push(AdUser {
        sam_account_name: "svc_sql'; Start-Process calc.exe; #".to_string(),
        distinguished_name: "CN=svc_sql,OU=Services,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-2001"),
        user_principal_name: None,
        display_name: Some("O'Connor $env:USERNAME".to_string()),
        enabled: true,
        user_account_control: 0x0200,
        account_type: AccountType::User,
        admin_count: Some(1),
        is_privileged: true,
        privileged_groups: vec!["Admins. del dominio".to_string()],
        service_principal_names: vec!["MSSQLSvc/app01.corp.local:1433".to_string()],
        supported_encryption_types: Some(0),
        pwd_last_set_utc: Some(now - Duration::days(30)),
        last_logon_utc: Some(now - Duration::days(2)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(200)),
        password_never_expires: false,
        dont_req_preauth: false,
        trusted_for_delegation: false,
    });

    // AD-002: AS-REP Roasting
    snap.users.push(AdUser {
        sam_account_name: "asrep_user".to_string(),
        distinguished_name: "CN=asrep_user,CN=Users,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-2002"),
        user_principal_name: None,
        display_name: Some("ASREP User".to_string()),
        enabled: true,
        user_account_control: 0x400200,
        account_type: AccountType::User,
        admin_count: Some(0),
        is_privileged: false,
        privileged_groups: vec![],
        service_principal_names: vec![],
        supported_encryption_types: None,
        pwd_last_set_utc: Some(now - Duration::days(10)),
        last_logon_utc: Some(now - Duration::days(1)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(120)),
        password_never_expires: false,
        dont_req_preauth: true,
        trusted_for_delegation: false,
    });

    // AD-003 & AD-004: DC sin firma SMB/LDAP y con Spooler activo + impresora compartida
    snap.domain_controllers[0].smb_signing.status = SigningStatus::NotRequired;
    snap.domain_controllers[0].ldap_signing.status = SigningStatus::NotRequired;
    snap.domain_controllers[0].print_spooler.status = SpoolerStatus::Running;
    snap.domain_controllers[0].print_spooler.start_mode = SpoolerStartMode::Auto;
    snap.domain_controllers[0].print_spooler.has_shared_printers = Some(true);

    // AD-005: equipo no-DC con Unconstrained Delegation
    snap.computers.push(AdComputer {
        sam_account_name: "APP01$".to_string(),
        dns_host_name: Some("APP01.corp.local".to_string()),
        distinguished_name: "CN=APP01,OU=Servers,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-2003"),
        operating_system: Some("Windows Server 2019".to_string()),
        enabled: true,
        user_account_control: 0x81000,
        primary_group_id: Some(515),
        is_domain_controller: false,
        trusted_for_delegation: true,
        last_logon_utc: Some(now - Duration::days(1)),
    });

    // AD-006: cuenta privilegiada inactiva >180d + PasswordNeverExpires
    snap.users.push(AdUser {
        sam_account_name: "old_da".to_string(),
        distinguished_name: "CN=old_da,OU=Admins,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-2004"),
        user_principal_name: None,
        display_name: Some("Old Admin".to_string()),
        enabled: true,
        user_account_control: 0x10200,
        account_type: AccountType::User,
        admin_count: Some(1),
        is_privileged: true,
        privileged_groups: vec!["Admins. del dominio".to_string()],
        service_principal_names: vec![],
        supported_encryption_types: None,
        pwd_last_set_utc: Some(now - Duration::days(400)),
        last_logon_utc: Some(now - Duration::days(240)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(500)),
        password_never_expires: true,
        dont_req_preauth: false,
        trusted_for_delegation: false,
    });

    // AD-007: política de dominio débil
    snap.domain.password_policy.min_pwd_length = Some(7);
    snap.domain.password_policy.lockout_threshold = Some(0);
    snap.domain.machine_account_quota = Some(10);

    // AD-008: DCSync otorgado a MSOL_ (no allowlisted, pero etiquetado)
    snap.acl_entries.push(AclEntry {
        target_dn: "DC=corp,DC=local".to_string(),
        target_name: "corp.local".to_string(),
        target_sid: Some(domain_sid.clone()),
        target_category: TargetCategory::DomainRoot,
        trustee_sid: format!("{domain_sid}-2005"),
        trustee_name: Some("CORP\\MSOL_abc123".to_string()),
        trustee_type: TrusteeType::User,
        access_control_type: AccessControlType::Allow,
        active_directory_rights: vec!["ExtendedRight".to_string()],
        rights_mask: 0x100,
        object_type_guid: Some("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2".to_string()),
        inheritance_type: "None".to_string(),
        is_inherited: false,
        sddl_hash: None,
    });

    let temp = TempDir::new().unwrap();
    let result = run_audit(&snap, temp.path(), Language::Es).unwrap();

    assert_eq!(result.findings.len(), 8);
    assert_eq!(result.summary.score_breakdown.rules_failed, 8);
    assert_eq!(result.summary.risk_level, RiskLevel::Critical);
    assert!(result.summary.risk_score >= 90);
    assert_eq!(result.remediation_manifest.generated_scripts.len(), 16);

    // AD-001 caveat obligatorio en summary, technical_details y script generado
    let ad001 = result
        .findings
        .iter()
        .find(|f| f.rule_id == RuleId::Ad001)
        .unwrap();
    assert_eq!(ad001.severity, Severity::Critical);
    assert!(ad001.executive_summary.contains("NO elimina Kerberoasting"));
    assert!(ad001.technical_details.contains("NO elimina el ataque Kerberoasting"));
    let ad001_script = fs::read_to_string(temp.path().join("remediate_AD-001.ps1")).unwrap();
    assert!(ad001_script.contains("NO elimina Kerberoasting"));
    assert!(ad001_script.contains("svc_sql''; Start-Process calc.exe; #"));

    // AD-008 etiqueta MSOL_
    let ad008 = result
        .findings
        .iter()
        .find(|f| f.rule_id == RuleId::Ad008)
        .unwrap();
    assert_eq!(ad008.severity, Severity::Critical);
    assert!(ad008.affected_objects[0]
        .risk_tag
        .as_deref()
        .unwrap()
        .contains("msol"));

    // Verificar consistencia de manifest.sha256 y todos los scripts
    let manifest_bytes = fs::read(temp.path().join("manifest.sha256")).unwrap();
    assert_eq!(
        result.remediation_manifest.manifest_sha256.as_deref(),
        Some(sha256_hex(&manifest_bytes).as_str())
    );

    let manifest_text = String::from_utf8(manifest_bytes).unwrap();
    for entry in &result.remediation_manifest.generated_scripts {
        let content = fs::read(temp.path().join(&entry.filename)).unwrap();
        let actual_hash = sha256_hex(&content);
        assert_eq!(entry.sha256, actual_hash);
        assert!(manifest_text.contains(&format!("{actual_hash}  {}", entry.filename)));

        let text = String::from_utf8(content).unwrap();
        assert!(text.contains("SupportsShouldProcess = $true"));
        assert!(!text.contains("Get-AD"));
        assert!(!text.contains("Set-AD"));
        assert!(!text.contains("Import-Module ActiveDirectory"));
        assert!(!text.contains("Import-Module 'ActiveDirectory'"));
        assert!(!text.contains("Import-Module \"ActiveDirectory\""));
        if entry.kind == ScriptKind::Remediate {
            assert!(text.contains("SetAccessRuleProtection($true, $false)"));
            assert!(text.contains("S-1-5-32-544"));
        }
    }
}

#[test]
fn unknown_probes_and_failed_coverage_produce_indeterminate_and_degraded() {
    let mut snap = base_hardened_snapshot();
    snap.metadata.check_coverage.dc_smb_signing = CoverageStatus::Failed;
    snap.domain_controllers[0].smb_signing.status = SigningStatus::Unknown;
    snap.domain_controllers[0].print_spooler.status = SpoolerStatus::Unknown;
    snap.domain_controllers[0].print_spooler.start_mode = SpoolerStartMode::Unknown;

    let temp = TempDir::new().unwrap();
    let result = run_audit(&snap, temp.path(), Language::Es).unwrap();

    let ad003 = result
        .findings
        .iter()
        .find(|f| f.rule_id == RuleId::Ad003)
        .unwrap();
    let ad004 = result
        .findings
        .iter()
        .find(|f| f.rule_id == RuleId::Ad004)
        .unwrap();

    assert_eq!(ad003.status, FindingStatus::Indeterminate);
    assert_eq!(ad004.status, FindingStatus::Indeterminate);
    assert_eq!(result.summary.score_breakdown.rules_indeterminate, 2);
    assert_eq!(result.summary.coverage_confidence, CoverageConfidence::Degraded);
    assert_eq!(result.summary.risk_score, 0);
}

#[test]
fn scoring_calibration_matches_formula_and_floors() {
    assert!((blast_radius_multiplier(1) - 1.0).abs() < 1e-9);
    assert!((blast_radius_multiplier(100) - 1.5).abs() < 1e-9);
    assert!((compute_risk_contribution(FindingStatus::Fail, Severity::Critical, 1) - 30.0).abs() < 1e-9);
    assert_eq!(compute_risk_contribution(FindingStatus::Pass, Severity::Critical, 5), 0.0);

    let make = |rule_id, status, severity, n| Finding {
        rule_id,
        title: "t".to_string(),
        status,
        severity,
        category: "c".to_string(),
        mitre_attack: vec![],
        affected_count: n,
        risk_contribution: compute_risk_contribution(status, severity, n),
        executive_summary: "e".to_string(),
        technical_details: "d".to_string(),
        affected_objects: vec![],
        remediation: None,
    };

    // 1 high -> floor 30
    let f1 = vec![make(RuleId::Ad004, FindingStatus::Fail, Severity::High, 1)];
    let (score1, level1, bd1) = calculate_score(&f1);
    assert_eq!(bd1.floor_applied, 30);
    assert_eq!(score1, 30);
    assert_eq!(level1, RiskLevel::Moderate);

    // 1 critical -> floor 55
    let f2 = vec![make(RuleId::Ad001, FindingStatus::Fail, Severity::Critical, 1)];
    let (score2, level2, bd2) = calculate_score(&f2);
    assert_eq!(bd2.floor_applied, 55);
    assert_eq!(score2, 55);
    assert_eq!(level2, RiskLevel::High);

    // 3 critical -> floor 80
    let f3 = vec![
        make(RuleId::Ad001, FindingStatus::Fail, Severity::Critical, 1),
        make(RuleId::Ad003, FindingStatus::Fail, Severity::Critical, 1),
        make(RuleId::Ad005, FindingStatus::Fail, Severity::Critical, 1),
    ];
    let (score3, level3, bd3) = calculate_score(&f3);
    assert_eq!(bd3.floor_applied, 80);
    assert_eq!(score3, 80);
    assert_eq!(level3, RiskLevel::Critical);

    // Coverage confidence partial vs degraded
    let mut cov = base_hardened_snapshot().metadata.check_coverage;
    cov.gpo_sysvol = CoverageStatus::Partial;
    assert_eq!(calculate_coverage_confidence(&cov, &[]), CoverageConfidence::Partial);
}

#[test]
fn zero_trust_ps_validators_reject_injection_and_control_chars() {
    assert!(validate_sid("S-1-5-21-100-200-300-512").is_ok());
    assert!(validate_sid("S-1-5-32-544").is_ok());
    assert!(validate_sid("S-1-5-21-100; calc.exe").is_err());
    assert!(validate_sid("").is_err());

    assert!(validate_guid("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2").is_ok());
    assert!(validate_guid("not-a-guid").is_err());

    assert!(ps_single_quoted_literal("evil\r\ncalc").is_err());
    assert!(ps_single_quoted_literal("evil\ncalc").is_err());
    assert!(ps_single_quoted_literal("evil\0calc").is_err());

    let escaped = ps_single_quoted_literal("O'Connor’test'; calc.exe").unwrap();
    assert_eq!(escaped, "'O''Connor''test''; calc.exe'");
}

#[test]
fn rule_variants_and_anti_false_positive_exclusions() {
    let mut snap = base_hardened_snapshot();
    let now = snap.metadata.collected_at_utc;
    let domain_sid = snap.domain.domain_sid.clone();

    // AD-001 estándar (no privilegiado, con AES) -> High
    snap.users.push(AdUser {
        sam_account_name: "svc_app".to_string(),
        distinguished_name: "CN=svc_app,OU=Apps,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-3001"),
        user_principal_name: None,
        display_name: None,
        enabled: true,
        user_account_control: 0x0200,
        account_type: AccountType::User,
        admin_count: Some(0),
        is_privileged: false,
        privileged_groups: vec![],
        service_principal_names: vec!["HTTP/web01.corp.local".to_string()],
        supported_encryption_types: Some(0x18),
        pwd_last_set_utc: Some(now - Duration::days(20)),
        last_logon_utc: Some(now - Duration::days(1)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(120)),
        password_never_expires: false,
        dont_req_preauth: false,
        trusted_for_delegation: false,
    });

    // AD-003 RODC solamente -> High (no Critical)
    snap.domain_controllers.push(DomainController {
        hostname: "RODC01.corp.local".to_string(),
        sam_account_name: "RODC01$".to_string(),
        distinguished_name: "CN=RODC01,OU=Domain Controllers,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-3002"),
        operating_system: Some("Windows Server 2022".to_string()),
        is_rodc: true,
        is_pdc_emulator: false,
        ipv4_address: Some("10.0.0.11".to_string()),
        smb_signing: SmbSigningProbe {
            status: SigningStatus::NotRequired,
            probe_method: SmbProbeMethod::Smb2Negotiate,
            gpo_require_security_signature: Some(false),
            error: None,
        },
        ldap_signing: LdapSigningProbe {
            status: SigningStatus::Required,
            probe_method: LdapProbeMethod::LdapUnsignedBind,
            channel_binding: ChannelBindingStatus::Always,
            gpo_ldap_server_integrity: Some(2),
            error: None,
        },
        print_spooler: PrintSpoolerProbe {
            status: SpoolerStatus::Disabled,
            start_mode: SpoolerStartMode::Disabled,
            detection_method: SpoolerDetectionMethod::Combined,
            has_shared_printers: Some(false),
            error: None,
        },
    });

    // AD-005 RODC por primaryGroupID=521 debe ser excluido
    snap.computers.push(AdComputer {
        sam_account_name: "RODC01$".to_string(),
        dns_host_name: Some("RODC01.corp.local".to_string()),
        distinguished_name: "CN=RODC01,OU=Domain Controllers,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-3002"),
        operating_system: None,
        enabled: true,
        user_account_control: 0x81000,
        primary_group_id: Some(521),
        is_domain_controller: false,
        trusted_for_delegation: true,
        last_logon_utc: Some(now - Duration::days(1)),
    });

    // AD-007 solo MAQ > 0 -> Medium & quick_win
    snap.domain.machine_account_quota = Some(5);

    // AD-008 acotado en GPO con etiqueta Exchange -> High
    snap.acl_entries.push(AclEntry {
        target_dn: "CN={1234},CN=Policies,CN=System,DC=corp,DC=local".to_string(),
        target_name: "Default Workstation GPO".to_string(),
        target_sid: None,
        target_category: TargetCategory::Gpo,
        trustee_sid: format!("{domain_sid}-3003"),
        trustee_name: Some("CORP\\Exchange Trusted Subsystem".to_string()),
        trustee_type: TrusteeType::Group,
        access_control_type: AccessControlType::Allow,
        active_directory_rights: vec!["WriteDacl".to_string()],
        rights_mask: 0x40000,
        object_type_guid: None,
        inheritance_type: "All".to_string(),
        is_inherited: false,
        sddl_hash: None,
    });

    let temp = TempDir::new().unwrap();
    let result = run_audit(&snap, temp.path(), Language::Es).unwrap();

    let ad001 = result.findings.iter().find(|f| f.rule_id == RuleId::Ad001).unwrap();
    assert_eq!(ad001.status, FindingStatus::Fail);
    assert_eq!(ad001.severity, Severity::High);

    let ad003 = result.findings.iter().find(|f| f.rule_id == RuleId::Ad003).unwrap();
    assert_eq!(ad003.status, FindingStatus::Fail);
    assert_eq!(ad003.severity, Severity::High);

    let ad005 = result.findings.iter().find(|f| f.rule_id == RuleId::Ad005).unwrap();
    assert_eq!(ad005.status, FindingStatus::Pass);

    let ad007 = result.findings.iter().find(|f| f.rule_id == RuleId::Ad007).unwrap();
    assert_eq!(ad007.status, FindingStatus::Fail);
    assert_eq!(ad007.severity, Severity::Medium);
    assert_eq!(ad007.remediation.as_ref().unwrap().tier, RemediationTier::QuickWin);
    assert_eq!(ad007.remediation.as_ref().unwrap().breaking_change_risk, BreakingChangeRisk::Low);

    let ad008 = result.findings.iter().find(|f| f.rule_id == RuleId::Ad008).unwrap();
    assert_eq!(ad008.status, FindingStatus::Fail);
    assert_eq!(ad008.severity, Severity::High);
    assert!(ad008.affected_objects[0].risk_tag.as_deref().unwrap().contains("exchange"));
}

#[test]
fn newline_in_ad_attribute_never_leaks_into_powershell_literals() {
    let mut snap = base_hardened_snapshot();
    let now = snap.metadata.collected_at_utc;
    let domain_sid = snap.domain.domain_sid.clone();

    snap.users.push(AdUser {
        sam_account_name: "bad\nuser".to_string(),
        distinguished_name: "CN=bad,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-4001"),
        user_principal_name: None,
        display_name: Some("Bad\nDisplay".to_string()),
        enabled: true,
        user_account_control: 0x400200,
        account_type: AccountType::User,
        admin_count: Some(0),
        is_privileged: false,
        privileged_groups: vec![],
        service_principal_names: vec![],
        supported_encryption_types: None,
        pwd_last_set_utc: Some(now - Duration::days(10)),
        last_logon_utc: Some(now - Duration::days(1)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(100)),
        password_never_expires: false,
        dont_req_preauth: true,
        trusted_for_delegation: false,
    });

    let temp = TempDir::new().unwrap();
    let result = run_audit(&snap, temp.path(), Language::Es).unwrap();
    assert_eq!(
        result.findings.iter().find(|f| f.rule_id == RuleId::Ad002).unwrap().status,
        FindingStatus::Fail
    );

    let ps = fs::read_to_string(temp.path().join("remediate_AD-002.ps1")).unwrap();
    assert!(!ps.contains("bad\nuser"));
    assert!(!ps.contains("Bad\nDisplay"));
}

#[test]
fn emitted_audit_result_validates_against_json_schema_and_ps51_ast() {
    let mut snap = base_hardened_snapshot();
    let now = snap.metadata.collected_at_utc;
    let domain_sid = snap.domain.domain_sid.clone();

    // Activar las 8 reglas para validar todos los 16 scripts y el AuditResult completo
    snap.users.push(AdUser {
        sam_account_name: "svc_kerb'; Write-Host pwned; #".to_string(),
        distinguished_name: "CN=svc_kerb,OU=Services,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-5001"),
        user_principal_name: None,
        display_name: Some("O’Connor <script>alert(1)</script>".to_string()),
        enabled: true,
        user_account_control: 0x0200,
        account_type: AccountType::User,
        admin_count: Some(1),
        is_privileged: true,
        privileged_groups: vec!["Admins. del dominio".to_string()],
        service_principal_names: vec!["HTTP/intranet.corp.local".to_string()],
        supported_encryption_types: Some(0),
        pwd_last_set_utc: Some(now - Duration::days(30)),
        last_logon_utc: Some(now - Duration::days(1)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(200)),
        password_never_expires: false,
        dont_req_preauth: false,
        trusted_for_delegation: false,
    });
    snap.users.push(AdUser {
        sam_account_name: "asrep_pwn".to_string(),
        distinguished_name: "CN=asrep_pwn,CN=Users,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-5002"),
        user_principal_name: None,
        display_name: None,
        enabled: true,
        user_account_control: 0x410200,
        account_type: AccountType::User,
        admin_count: Some(1),
        is_privileged: true,
        privileged_groups: vec!["Admins. del dominio".to_string()],
        service_principal_names: vec![],
        supported_encryption_types: None,
        pwd_last_set_utc: Some(now - Duration::days(300)),
        last_logon_utc: Some(now - Duration::days(200)),
        last_logon_source: LastLogonSource::LastLogonDcMax,
        when_created_utc: Some(now - Duration::days(400)),
        password_never_expires: true,
        dont_req_preauth: true,
        trusted_for_delegation: false,
    });
    snap.domain_controllers[0].smb_signing.status = SigningStatus::NotRequired;
    snap.domain_controllers[0].print_spooler.status = SpoolerStatus::Running;
    snap.computers.push(AdComputer {
        sam_account_name: "WEB01$".to_string(),
        dns_host_name: Some("WEB01.corp.local".to_string()),
        distinguished_name: "CN=WEB01,OU=Servers,DC=corp,DC=local".to_string(),
        object_sid: format!("{domain_sid}-5003"),
        operating_system: None,
        enabled: true,
        user_account_control: 0x81000,
        primary_group_id: Some(515),
        is_domain_controller: false,
        trusted_for_delegation: true,
        last_logon_utc: Some(now - Duration::days(1)),
    });
    snap.domain.password_policy.min_pwd_length = Some(8);
    snap.acl_entries.push(AclEntry {
        target_dn: "DC=corp,DC=local".to_string(),
        target_name: "corp.local".to_string(),
        target_sid: Some(domain_sid.clone()),
        target_category: TargetCategory::DomainRoot,
        trustee_sid: format!("{domain_sid}-5004"),
        trustee_name: Some("CORP\\helpdesk".to_string()),
        trustee_type: TrusteeType::Group,
        access_control_type: AccessControlType::Allow,
        active_directory_rights: vec!["WriteDacl".to_string()],
        rights_mask: 0x40000,
        object_type_guid: None,
        inheritance_type: "None".to_string(),
        is_inherited: false,
        sddl_hash: None,
    });

    let temp = TempDir::new().unwrap();
    let rem_dir = temp.path().join("remediation");
    let audit_path = temp.path().join("audit_result.json");
    let snap_path = temp.path().join("snapshot.json");

    fs::write(&snap_path, serde_json::to_string_pretty(&snap).unwrap()).unwrap();
    let result = run_audit(&snap, &rem_dir, Language::Es).unwrap();
    rules_engine::write_audit_result(&result, &audit_path).unwrap();

    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("contracts")
        .join("schema.json");

    let py_script = r#"
import json, sys, jsonschema
with open(sys.argv[1], 'r', encoding='utf-8') as f:
    schema = json.load(f)
for p in sys.argv[2:]:
    with open(p, 'r', encoding='utf-8') as f:
        doc = json.load(f)
    jsonschema.validate(instance=doc, schema=schema)
print('SCHEMA_OK')
"#;

    let py_out = std::process::Command::new("python")
        .arg("-c")
        .arg(py_script)
        .arg(&schema_path)
        .arg(&snap_path)
        .arg(&audit_path)
        .output()
        .expect("run python jsonschema");
    assert!(
        py_out.status.success(),
        "Python jsonschema failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );

    let ps_cmd = format!(
        "$errors = @(); Get-ChildItem -LiteralPath '{}' -Filter '*.ps1' | ForEach-Object {{ $t = $null; $e = $null; $null = [System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$t, [ref]$e); if ($e.Count -gt 0) {{ $errors += \"$($_.Name): $($e | Out-String)\" }} }}; if ($errors.Count -gt 0) {{ $errors -join \"`n\" | Write-Error; exit 1 }}; Write-Output 'AST_OK'",
        rem_dir.display()
    );
    let ps_out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &ps_cmd])
        .output()
        .expect("run powershell parser");
    assert!(
        ps_out.status.success(),
        "PowerShell AST parse failed: {}\n{}",
        String::from_utf8_lossy(&ps_out.stdout),
        String::from_utf8_lossy(&ps_out.stderr)
    );
}
