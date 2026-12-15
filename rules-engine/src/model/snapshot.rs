//! Estructuras deserializables para `#/$defs/Snapshot` en `contracts/schema.json`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Snapshot completo de Active Directory producido por `core-collector`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_type: String,
    pub schema_version: String,
    pub metadata: SnapshotMetadata,
    pub domain: DomainInfo,
    pub domain_controllers: Vec<DomainController>,
    pub users: Vec<AdUser>,
    pub computers: Vec<AdComputer>,
    pub privileged_groups: Vec<PrivilegedGroup>,
    pub acl_entries: Vec<AclEntry>,
}

/// Metadatos de recolección del snapshot.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMetadata {
    pub snapshot_id: String,
    pub collector_version: String,
    pub collected_at_utc: DateTime<Utc>,
    pub collector_host: String,
    pub collector_user_sid: Option<String>,
    pub collector_user_sam: Option<String>,
    pub collector_is_elevated: bool,
    pub collection_duration_ms: u64,
    pub warnings: Vec<CollectorWarning>,
    pub check_coverage: CheckCoverage,
}

/// Advertencia emitida durante la recolección (degradación controlada).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CollectorWarning {
    pub code: String,
    pub scope: String,
    pub target: Option<String>,
    pub message: String,
}

/// Estado de cobertura por fuente de datos recolectada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Complete,
    Partial,
    Failed,
    Skipped,
}

/// Cobertura de comprobaciones del recolector.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CheckCoverage {
    pub ldap_users: CoverageStatus,
    pub ldap_computers: CoverageStatus,
    pub ldap_groups: CoverageStatus,
    pub domain_policy: CoverageStatus,
    pub dc_smb_signing: CoverageStatus,
    pub dc_ldap_signing: CoverageStatus,
    pub dc_print_spooler: CoverageStatus,
    pub acls_critical_objects: CoverageStatus,
    pub gpo_sysvol: CoverageStatus,
}

/// Información general y políticas del dominio.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainInfo {
    pub dns_root: String,
    pub netbios_name: String,
    pub distinguished_name: String,
    pub domain_sid: String,
    pub forest_dns_root: String,
    pub functional_level: u32,
    pub functional_level_name: String,
    pub pdc_emulator: Option<String>,
    pub machine_account_quota: Option<u32>,
    pub password_policy: PasswordPolicy,
}

/// Política de contraseñas y bloqueo de la Default Domain Policy.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicy {
    pub min_pwd_length: Option<u32>,
    pub pwd_history_length: Option<u32>,
    pub max_pwd_age_days: Option<u32>,
    pub min_pwd_age_days: Option<u32>,
    pub pwd_properties: Option<u32>,
    pub lockout_threshold: Option<u32>,
    pub lockout_duration_mins: Option<u32>,
    pub lockout_observation_window_mins: Option<u32>,
    pub fine_grained_policies: Vec<FineGrainedPasswordPolicy>,
}

/// Fine-Grained Password Policy (PSO) para contexto adicional.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FineGrainedPasswordPolicy {
    pub name: String,
    pub distinguished_name: String,
    pub precedence: u32,
    pub min_pwd_length: u32,
    pub lockout_threshold: u32,
    pub max_pwd_age_days: Option<u32>,
    pub applies_to_dns: Vec<String>,
}

/// Domain Controller y sus sondas de seguridad.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainController {
    pub hostname: String,
    pub sam_account_name: String,
    pub distinguished_name: String,
    pub object_sid: String,
    pub operating_system: Option<String>,
    pub is_rodc: bool,
    pub is_pdc_emulator: bool,
    pub ipv4_address: Option<String>,
    pub smb_signing: SmbSigningProbe,
    pub ldap_signing: LdapSigningProbe,
    pub print_spooler: PrintSpoolerProbe,
}

/// Estado de firma requerida (SMB/LDAP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SigningStatus {
    Required,
    NotRequired,
    Unknown,
}

/// Método de sonda para firma SMB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SmbProbeMethod {
    Smb2Negotiate,
    GpoSysvol,
    Registry,
    Combined,
    None,
}

/// Resultado de sonda de firma SMB en un DC.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmbSigningProbe {
    pub status: SigningStatus,
    pub probe_method: SmbProbeMethod,
    pub gpo_require_security_signature: Option<bool>,
    pub error: Option<String>,
}

/// Método de sonda para firma LDAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapProbeMethod {
    LdapUnsignedBind,
    GpoSysvol,
    Registry,
    Combined,
    None,
}

/// Estado de LDAP Channel Binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelBindingStatus {
    Always,
    WhenSupported,
    Never,
    Unknown,
}

/// Resultado de sonda de firma LDAP en un DC.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LdapSigningProbe {
    pub status: SigningStatus,
    pub probe_method: LdapProbeMethod,
    pub channel_binding: ChannelBindingStatus,
    pub gpo_ldap_server_integrity: Option<u8>,
    pub error: Option<String>,
}

/// Estado operativo del servicio Print Spooler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpoolerStatus {
    Running,
    Stopped,
    Disabled,
    Unknown,
}

/// Modo de inicio del servicio Print Spooler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpoolerStartMode {
    Auto,
    Manual,
    Disabled,
    Unknown,
}

/// Método de detección para Print Spooler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpoolerDetectionMethod {
    SpoolssPipe,
    Scm,
    Cim,
    GpoSysvol,
    Combined,
    None,
}

/// Resultado de sonda de Print Spooler en un DC.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrintSpoolerProbe {
    pub status: SpoolerStatus,
    pub start_mode: SpoolerStartMode,
    pub detection_method: SpoolerDetectionMethod,
    pub has_shared_printers: Option<bool>,
    pub error: Option<String>,
}

/// Clasificación de cuenta de usuario en AD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountType {
    User,
    Gmsa,
    Smsa,
    Krbtgt,
    BuiltinAdmin,
    Trust,
}

/// Origen de la marca `lastLogon`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum LastLogonSource {
    #[serde(rename = "lastLogon_dc_max")]
    LastLogonDcMax,
    #[serde(rename = "lastLogonTimestamp")]
    LastLogonTimestamp,
    #[serde(rename = "never")]
    Never,
}

/// Objeto de usuario de Active Directory.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdUser {
    pub sam_account_name: String,
    pub distinguished_name: String,
    pub object_sid: String,
    pub user_principal_name: Option<String>,
    pub display_name: Option<String>,
    pub enabled: bool,
    pub user_account_control: u32,
    pub account_type: AccountType,
    pub admin_count: Option<u32>,
    pub is_privileged: bool,
    pub privileged_groups: Vec<String>,
    pub service_principal_names: Vec<String>,
    pub supported_encryption_types: Option<u32>,
    pub pwd_last_set_utc: Option<DateTime<Utc>>,
    pub last_logon_utc: Option<DateTime<Utc>>,
    pub last_logon_source: LastLogonSource,
    pub when_created_utc: Option<DateTime<Utc>>,
    pub password_never_expires: bool,
    pub dont_req_preauth: bool,
    pub trusted_for_delegation: bool,
}

/// Objeto de equipo de Active Directory.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdComputer {
    pub sam_account_name: String,
    pub dns_host_name: Option<String>,
    pub distinguished_name: String,
    pub object_sid: String,
    pub operating_system: Option<String>,
    pub enabled: bool,
    pub user_account_control: u32,
    pub primary_group_id: Option<u32>,
    pub is_domain_controller: bool,
    pub trusted_for_delegation: bool,
    pub last_logon_utc: Option<DateTime<Utc>>,
}

/// Grupo privilegiado expandido recursivamente.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PrivilegedGroup {
    pub name: String,
    pub sid: String,
    pub distinguished_name: String,
    pub direct_member_count: u32,
    pub recursive_member_sids: Vec<String>,
}

/// Categoría de objeto crítico para auditoría de ACLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetCategory {
    DomainRoot,
    AdminSdHolder,
    PrivilegedGroup,
    PrivilegedUser,
    DcOu,
    Gpo,
}

/// Tipo de principal beneficiario en un ACE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrusteeType {
    User,
    Group,
    Computer,
    WellKnown,
    Unknown,
}

/// Tipo de control de acceso (Allow/Deny).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum AccessControlType {
    Allow,
    Deny,
}

/// Entrada de control de acceso (ACE) en un objeto crítico.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AclEntry {
    pub target_dn: String,
    pub target_name: String,
    pub target_sid: Option<String>,
    pub target_category: TargetCategory,
    pub trustee_sid: String,
    pub trustee_name: Option<String>,
    pub trustee_type: TrusteeType,
    pub access_control_type: AccessControlType,
    pub active_directory_rights: Vec<String>,
    pub rights_mask: u64,
    pub object_type_guid: Option<String>,
    pub inheritance_type: String,
    pub is_inherited: bool,
    pub sddl_hash: Option<String>,
}
