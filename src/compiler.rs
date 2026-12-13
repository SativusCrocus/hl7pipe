use crate::mllp::{Delimiters, Hl7Segment, ParsedHl7Message};
use chrono::{NaiveDate, NaiveDateTime, TimeZone};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CompilerError {
    #[error("Invalid IANA timezone '{0}'")]
    InvalidTimezone(String),
    #[error("Failed to read YAML config: {0}")]
    Yaml(#[from] serde_saphyr::Error),
    #[error("Failed to read CSV crosswalk: {0}")]
    Csv(#[from] csv::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Unmapped OBX-3 local code '{code}' quarantined (MLLP AR)")]
    QuarantineAr { code: String },
    #[error("Unmapped OBX-3 local code '{code}' routed to dead letter queue")]
    DeadLetter { code: String },
    #[error("Invalid CPT code format '{0}' (expected 5-char CPT/HCPCS format)")]
    InvalidCptFormat(String),
    #[error("Missing required segment '{0}'")]
    MissingSegment(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UnmappedObxPolicy {
    QuarantineAr,
    DeadLetter,
    PassThroughWithWarn,
}

impl Default for UnmappedObxPolicy {
    fn default() -> Self {
        UnmappedObxPolicy::QuarantineAr
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoincMapping {
    pub loinc_code: String,
    pub display: String,
    #[serde(default)]
    pub ucum_unit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MllpYamlConfig {
    pub bind_addr: String,
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    #[serde(default = "default_idle_sec")]
    pub idle_sec: u64,
    #[serde(default = "default_frame_sec")]
    pub frame_sec: u64,
    #[serde(default = "default_ack_write_sec")]
    pub ack_write_sec: u64,
    #[serde(default = "default_true")]
    pub production_gate: bool,
    #[serde(default = "default_dedup_ttl_hours")]
    pub dedup_ttl_hours: u64,
}

fn default_max_frame_bytes() -> usize {
    15 * 1024 * 1024
}
fn default_idle_sec() -> u64 {
    300
}
fn default_frame_sec() -> u64 {
    30
}
fn default_ack_write_sec() -> u64 {
    10
}
fn default_true() -> bool {
    true
}
fn default_dedup_ttl_hours() -> u64 {
    72
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalYamlConfig {
    pub wal_path: String,
    pub dlq_path: String,
    #[serde(default = "default_max_disk_mb")]
    pub max_disk_mb: u64,
    #[serde(default)]
    pub alert_webhook_url: Option<String>,
}

fn default_max_disk_mb() -> u64 {
    512
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DialectYamlConfig {
    #[serde(default)]
    pub assigning_authorities: HashMap<String, String>,
    #[serde(default = "default_mrn_oid")]
    pub default_mrn_oid: String,
    #[serde(default = "default_obs_system")]
    pub observation_identifier_system: String,
    #[serde(default)]
    pub loinc_crosswalk_csv: Option<String>,
    #[serde(default)]
    pub loinc_overrides: HashMap<String, LoincMapping>,
    #[serde(default)]
    pub unmapped_obx_policy: UnmappedObxPolicy,
    #[serde(default)]
    pub custom_z_segments: Vec<String>,
    #[serde(default)]
    pub allowed_message_types: Vec<String>,
    #[serde(default)]
    pub organization_npi: Option<String>,
    #[serde(default)]
    pub organization_name: Option<String>,
}

fn default_mrn_oid() -> String {
    "urn:oid:2.16.840.1.113883.3.9999.1".to_string()
}
fn default_obs_system() -> String {
    "urn:oid:2.16.840.1.113883.3.9999.2".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartAuthYamlConfig {
    pub client_id: String,
    #[serde(default = "default_scope")]
    pub scope: String,
    #[serde(default = "default_alg")]
    pub algorithm: String,
    pub private_key_env: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub token_endpoint_override: Option<String>,
}

fn default_scope() -> String {
    "system/*.write system/Patient.read system/Claim.write".to_string()
}
fn default_alg() -> String {
    "RS384".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SilenceWatchdogYamlConfig {
    pub start_hour: u32,
    pub end_hour: u32,
    pub max_silence_minutes: u64,
    #[serde(default = "default_true")]
    pub weekdays_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FhirYamlConfig {
    pub base_url: String,
    #[serde(default)]
    pub pas_submit_url: Option<String>,
    #[serde(default)]
    pub pas_inquire_url: Option<String>,
    #[serde(default)]
    pub metrics_bind_addr: Option<String>,
    pub smart_auth: SmartAuthYamlConfig,
    #[serde(default)]
    pub silence_watchdog: Option<SilenceWatchdogYamlConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineConfig {
    pub pipeline_name: String,
    #[serde(default = "default_timezone")]
    pub timezone: String,
    pub mllp: MllpYamlConfig,
    pub wal: WalYamlConfig,
    pub dialect: DialectYamlConfig,
    pub fhir: FhirYamlConfig,
}

fn default_timezone() -> String {
    "America/New_York".to_string()
}

impl PipelineConfig {
    pub fn from_yaml_file(path: &Path) -> Result<Self, CompilerError> {
        let content = std::fs::read_to_string(path)?;
        let cfg: PipelineConfig = serde_saphyr::from_str(&content)?;
        Ok(cfg)
    }
}

/// Immutable, startup-compiled dialect and LOINC crosswalk lookup table.
#[derive(Debug, Clone)]
pub struct CompiledDialect {
    pub pipeline_name: String,
    pub timezone: Tz,
    pub assigning_authorities: HashMap<String, String>,
    pub default_mrn_oid: String,
    pub observation_identifier_system: String,
    pub loinc_table: HashMap<String, LoincMapping>,
    pub unmapped_obx_policy: UnmappedObxPolicy,
    pub custom_z_segments: Vec<String>,
    pub organization_npi: String,
    pub organization_name: String,
}

#[derive(Debug, Deserialize)]
struct CrosswalkRow {
    local_code: String,
    loinc_code: String,
    display: String,
    #[serde(default)]
    ucum_unit: Option<String>,
}

impl CompiledDialect {
    pub fn compile(config: &PipelineConfig, base_dir: Option<&Path>) -> Result<Self, CompilerError> {
        let timezone: Tz = config
            .timezone
            .parse()
            .map_err(|_| CompilerError::InvalidTimezone(config.timezone.clone()))?;

        let mut loinc_table = HashMap::new();

        if let Some(csv_rel) = &config.dialect.loinc_crosswalk_csv {
            let csv_path = if let Some(dir) = base_dir {
                let candidate = dir.join(csv_rel);
                if candidate.exists() {
                    candidate
                } else {
                    Path::new(csv_rel).to_path_buf()
                }
            } else {
                Path::new(csv_rel).to_path_buf()
            };
            if csv_path.exists() {
                let mut rdr = csv::Reader::from_path(&csv_path)?;
                for result in rdr.deserialize::<CrosswalkRow>() {
                    let row = result?;
                    loinc_table.insert(
                        row.local_code.trim().to_string(),
                        LoincMapping {
                            loinc_code: row.loinc_code.trim().to_string(),
                            display: row.display.trim().to_string(),
                            ucum_unit: row.ucum_unit.filter(|s| !s.trim().is_empty()),
                        },
                    );
                }
            }
        }

        for (k, v) in &config.dialect.loinc_overrides {
            loinc_table.insert(k.clone(), v.clone());
        }

        Ok(Self {
            pipeline_name: config.pipeline_name.clone(),
            timezone,
            assigning_authorities: config.dialect.assigning_authorities.clone(),
            default_mrn_oid: config.dialect.default_mrn_oid.clone(),
            observation_identifier_system: config.dialect.observation_identifier_system.clone(),
            loinc_table,
            unmapped_obx_policy: config.dialect.unmapped_obx_policy,
            custom_z_segments: config.dialect.custom_z_segments.clone(),
            organization_npi: config
                .dialect
                .organization_npi
                .clone()
                .unwrap_or_else(|| "1234567893".to_string()),
            organization_name: config
                .dialect
                .organization_name
                .clone()
                .unwrap_or_else(|| "Local Imaging Facility".to_string()),
        })
    }

    pub fn resolve_assigning_authority(&self, auth: &str) -> String {
        let key = auth.trim();
        if key.starts_with("urn:oid:") {
            return key.to_string();
        }
        if let Some(oid) = self.assigning_authorities.get(key) {
            return oid.clone();
        }
        self.default_mrn_oid.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FhirIdentifier {
    pub system: String,
    pub value: String,
    pub type_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledPatient {
    pub identifiers: Vec<FhirIdentifier>,
    pub family_name: String,
    pub given_names: Vec<String>,
    pub birth_date: Option<String>,
    pub gender: String,
    pub race_extension: Option<serde_json::Value>,
    pub merged_prior_identifiers: Vec<FhirIdentifier>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ObxValue {
    Quantity {
        value: f64,
        unit: String,
        code: String,
    },
    Text(String),
    CodeableConcept {
        code: String,
        display: String,
        system: String,
    },
    EncapsulatedData {
        source_app: String,
        media_type: String,
        encoding: String,
        base64_data: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledObservation {
    pub set_id: String,
    pub value_type: String,
    pub local_code: String,
    pub code_system: String,
    pub code: String,
    pub display: String,
    pub status: String,
    pub is_correction: bool,
    pub conditional_put_url: Option<String>,
    pub identifier_value: String,
    pub effective_datetime: Option<String>,
    pub value: ObxValue,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZdsMetadata {
    pub study_instance_uid: String,
    pub accession_number: Option<String>,
    pub modality: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZpaMetadata {
    pub auth_type: String,
    pub certification_type: String,
    pub urgency: String,
    pub service_start: Option<String>,
    pub service_end: Option<String>,
    pub procedure_cpt: String,
    pub ordering_npi: String,
    pub payer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledInsurance {
    pub plan_id: String,
    pub payer_id: String,
    pub payer_name: String,
    pub subscriber_id: String,
    pub group_number: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledDiagnosis {
    pub code: String,
    pub display: String,
    pub system: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledMessage {
    pub message_type: String,
    pub message_control_id: String,
    pub message_datetime: Option<String>,
    pub placer_order_number: Option<String>,
    pub filler_order_number: Option<String>,
    pub service_code: Option<String>,
    pub service_display: Option<String>,
    pub patient: CompiledPatient,
    pub observations: Vec<CompiledObservation>,
    pub zds: Option<ZdsMetadata>,
    pub zpa: Option<ZpaMetadata>,
    pub insurance: Option<CompiledInsurance>,
    pub diagnoses: Vec<CompiledDiagnosis>,
    pub warnings: Vec<String>,
}

/// Format-only CPT / HCPCS validation (5-digit numeric, Category II 4 digits + letter, HCPCS A-V + 4 digits).
pub fn validate_cpt_format(code: &str) -> bool {
    let bytes = code.trim().as_bytes();
    if bytes.len() != 5 {
        return false;
    }
    let all_digits = bytes.iter().all(|b| b.is_ascii_digit());
    let cat2_or_3 = bytes[0..4].iter().all(|b| b.is_ascii_digit()) && bytes[4].is_ascii_uppercase();
    let hcpcs = (b'A'..=b'V').contains(&bytes[0]) && bytes[1..5].iter().all(|b| b.is_ascii_digit());
    all_digits || cat2_or_3 || hcpcs
}

/// Normalizes repeating PID-3 identifiers into US Core 6.1.0 `urn:oid:...` identifier entries.
pub fn normalize_pid3_identifiers(
    pid3: &str,
    dialect: &CompiledDialect,
    delims: &Delimiters,
) -> Vec<FhirIdentifier> {
    let mut out = Vec::new();
    for rep in pid3.split(delims.repetition) {
        let rep = rep.trim();
        if rep.is_empty() {
            continue;
        }
        let comps: Vec<&str> = rep.split(delims.component).collect();
        let val = comps.first().copied().unwrap_or("").trim();
        if val.is_empty() {
            continue;
        }
        let auth_raw = comps.get(3).copied().unwrap_or("").trim();
        // Handle subcomponent OID (e.g., IMG_MRN&2.16.840.1.113883.3.1234.1&ISO)
        let auth_parts: Vec<&str> = auth_raw.split(delims.subcomponent).collect();
        let system = if auth_parts.len() >= 2 && !auth_parts[1].is_empty() {
            let oid = auth_parts[1].trim();
            if oid.starts_with("urn:oid:") {
                oid.to_string()
            } else {
                format!("urn:oid:{}", oid)
            }
        } else {
            dialect.resolve_assigning_authority(auth_parts.first().copied().unwrap_or(""))
        };
        let type_code = comps
            .get(4)
            .copied()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| Some("MR".to_string()));
        out.push(FhirIdentifier {
            system,
            value: val.to_string(),
            type_code,
        });
    }
    out
}

/// Normalizes HL7 PID-7 (`YYYYMMDD...`) to ISO date `YYYY-MM-DD`.
pub fn normalize_pid7_date(pid7: &str) -> Option<String> {
    let clean: String = pid7.chars().filter(|c| c.is_ascii_digit()).collect();
    if clean.len() < 8 {
        return None;
    }
    let date_part = &clean[0..8];
    let parsed = NaiveDate::parse_from_str(date_part, "%Y%m%d").ok()?;
    Some(parsed.format("%Y-%m-%d").to_string())
}

/// Normalizes HL7 PID-8 administrative sex to US Core 6.1.0 lowercase gender.
pub fn normalize_pid8_gender(pid8: &str) -> &'static str {
    match pid8.trim().to_ascii_uppercase().as_str() {
        "M" | "MALE" => "male",
        "F" | "FEMALE" => "female",
        "O" | "OTHER" | "A" | "N" => "other",
        _ => "unknown",
    }
}

/// Normalizes HL7 timestamp (`YYYYMMDDHHMMSS[+/-ZZZZ]`) using site IANA timezone to ISO-8601.
pub fn normalize_hl7_timestamp(ts: &str, tz: Tz) -> Option<String> {
    let raw = ts.trim();
    if raw.is_empty() {
        return None;
    }
    // Check for explicit offset +/-HHMM
    let (core, explicit_offset) = if let Some(pos) = raw.find(['+', '-']) {
        (&raw[..pos], Some(&raw[pos..]))
    } else {
        (raw, None)
    };
    let digits: String = core.chars().filter(|c| c.is_ascii_digit()).collect();
    let naive = if digits.len() >= 14 {
        NaiveDateTime::parse_from_str(&digits[0..14], "%Y%m%d%H%M%S").ok()?
    } else if digits.len() >= 12 {
        NaiveDateTime::parse_from_str(&digits[0..12], "%Y%m%d%H%M").ok()?
    } else if digits.len() >= 8 {
        let d = NaiveDate::parse_from_str(&digits[0..8], "%Y%m%d").ok()?;
        d.and_hms_opt(0, 0, 0)?
    } else {
        return None;
    };

    if let Some(off) = explicit_offset {
        if off.len() == 5 {
            let formatted_off = format!("{}:{}", &off[0..3], &off[3..5]);
            return Some(format!(
                "{}{}",
                naive.format("%Y-%m-%dT%H:%M:%S"),
                formatted_off
            ));
        }
    }

    let zoned = tz.from_local_datetime(&naive).earliest()?;
    Some(zoned.to_rfc3339())
}

/// Normalizes PID-10 into a US Core 6.1.0 Race Extension (`us-core-race`).
pub fn normalize_pid10_race(pid10: &str, delims: &Delimiters) -> Option<serde_json::Value> {
    let trimmed = pid10.trim();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.split(delims.repetition).next().unwrap_or("");
    let comps: Vec<&str> = first.split(delims.component).collect();
    let raw_code = comps.first().copied().unwrap_or("").trim().to_ascii_uppercase();
    let raw_text = comps.get(1).copied().unwrap_or("").trim();

    let (omb_code, omb_display) = match raw_code.as_str() {
        "2106-3" | "W" | "WHITE" => ("2106-3", "White"),
        "2054-5" | "B" | "BLACK" => ("2054-5", "Black or African American"),
        "2028-9" | "A" | "ASIAN" => ("2028-9", "Asian"),
        "1002-5" | "I" | "AIAN" => ("1002-5", "American Indian or Alaska Native"),
        "2076-8" | "P" | "NHPI" => ("2076-8", "Native Hawaiian or Other Pacific Islander"),
        _ => ("UNK", "Unknown"),
    };

    let display_text = if raw_text.is_empty() {
        omb_display
    } else {
        raw_text
    };

    let system = if omb_code == "UNK" {
        "http://terminology.hl7.org/CodeSystem/v3-NullFlavor"
    } else {
        "urn:oid:2.16.840.1.113883.6.238"
    };

    Some(serde_json::json!({
        "url": "http://hl7.org/fhir/us/core/StructureDefinition/us-core-race",
        "extension": [
            {
                "url": "ombCategory",
                "valueCoding": {
                    "system": system,
                    "code": omb_code,
                    "display": omb_display
                }
            },
            {
                "url": "text",
                "valueString": display_text
            }
        ]
    }))
}

/// Decodes standard HL7v2 escape sequences in ST/TX/FT strings.
pub fn decode_hl7_escapes(input: &str, delims: &Delimiters) -> String {
    let e = delims.escape;
    input
        .replace(&format!("{e}.br{e}"), "\n")
        .replace(&format!("{e}F{e}"), &delims.field.to_string())
        .replace(&format!("{e}S{e}"), &delims.component.to_string())
        .replace(&format!("{e}T{e}"), &delims.subcomponent.to_string())
        .replace(&format!("{e}R{e}"), &delims.repetition.to_string())
        .replace(&format!("{e}E{e}"), &delims.escape.to_string())
}

fn map_obx11_status(obx11: &str) -> (&'static str, bool) {
    match obx11.trim().to_ascii_uppercase().as_str() {
        "C" => ("corrected", true),
        "A" => ("amended", true),
        "P" => ("preliminary", false),
        "D" | "W" => ("entered-in-error", false),
        "X" => ("cancelled", false),
        _ => ("final", false),
    }
}

fn parse_zds(seg: &Hl7Segment, delims: &Delimiters) -> ZdsMetadata {
    let study_uid = seg
        .field(1)
        .split(delims.component)
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let accession = {
        let v = seg.field(2).trim();
        if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        }
    };
    let modality = {
        let v = seg.field(3).trim();
        if v.is_empty() {
            None
        } else {
            Some(v.to_string())
        }
    };
    ZdsMetadata {
        study_instance_uid: study_uid,
        accession_number: accession,
        modality,
    }
}

fn parse_zpa(seg: &Hl7Segment) -> Result<ZpaMetadata, CompilerError> {
    let auth_type = seg.field(1).trim().to_string();
    let certification_type = {
        let v = seg.field(2).trim();
        if v.is_empty() { "I" } else { v }.to_string()
    };
    let urgency = {
        let v = seg.field(3).trim();
        if v.is_empty() { "normal" } else { v }.to_string()
    };
    let service_start = normalize_pid7_date(seg.field(4));
    let service_end = normalize_pid7_date(seg.field(5));
    let procedure_cpt = seg.field(6).trim().to_string();
    if !procedure_cpt.is_empty() && !validate_cpt_format(&procedure_cpt) {
        return Err(CompilerError::InvalidCptFormat(procedure_cpt));
    }
    let ordering_npi = seg.field(7).trim().to_string();
    let payer_id = seg.field(8).trim().to_string();
    Ok(ZpaMetadata {
        auth_type,
        certification_type,
        urgency,
        service_start,
        service_end,
        procedure_cpt,
        ordering_npi,
        payer_id,
    })
}

impl CompiledDialect {
    /// Compiles a parsed HL7v2 message into normalized intermediate structures ready for FHIR emission.
    pub fn compile_message(&self, msg: &ParsedHl7Message) -> Result<CompiledMessage, CompilerError> {
        let delims = &msg.delimiters;
        let pid = msg
            .first_segment("PID")
            .ok_or_else(|| CompilerError::MissingSegment("PID".into()))?;

        let identifiers = normalize_pid3_identifiers(pid.field(3), self, delims);
        let pid5_comps: Vec<&str> = pid.field(5).split(delims.component).collect();
        let family_name = pid5_comps.first().copied().unwrap_or("").trim().to_string();
        let mut given_names = Vec::new();
        for g in pid5_comps.iter().skip(1).take(2) {
            let trimmed = g.trim();
            if !trimmed.is_empty() {
                given_names.push(trimmed.to_string());
            }
        }
        let birth_date = normalize_pid7_date(pid.field(7));
        let gender = normalize_pid8_gender(pid.field(8)).to_string();
        let race_extension = normalize_pid10_race(pid.field(10), delims);

        // ADT^A40 patient merge handling (MRG-1 prior patient identifier list)
        let merged_prior_identifiers = if let Some(mrg) = msg.first_segment("MRG") {
            normalize_pid3_identifiers(mrg.field(1), self, delims)
        } else {
            Vec::new()
        };

        let patient = CompiledPatient {
            identifiers,
            family_name,
            given_names,
            birth_date,
            gender,
            race_extension,
            merged_prior_identifiers,
        };

        let obr = msg.first_segment("OBR");
        let orc = msg.first_segment("ORC");
        let placer_order_number = obr
            .map(|s| s.field(2).trim())
            .filter(|s| !s.is_empty())
            .or_else(|| orc.map(|s| s.field(2).trim()).filter(|s| !s.is_empty()))
            .map(|s| s.to_string());
        let filler_order_number = obr
            .map(|s| s.field(3).trim())
            .filter(|s| !s.is_empty())
            .or_else(|| orc.map(|s| s.field(3).trim()).filter(|s| !s.is_empty()))
            .map(|s| s.to_string());

        let (service_code, service_display) = if let Some(obr_seg) = obr {
            let comps: Vec<&str> = obr_seg.field(4).split(delims.component).collect();
            let c = comps.first().copied().unwrap_or("").trim();
            let d = comps.get(1).copied().unwrap_or("").trim();
            if !c.is_empty() && msg.message_type_code().starts_with("ORM") && !validate_cpt_format(c) {
                return Err(CompilerError::InvalidCptFormat(c.to_string()));
            }
            (
                (!c.is_empty()).then(|| c.to_string()),
                (!d.is_empty()).then(|| d.to_string()),
            )
        } else {
            (None, None)
        };

        let mut warnings = Vec::new();
        let mut observations = Vec::new();
        let order_anchor = filler_order_number
            .as_deref()
            .or(placer_order_number.as_deref())
            .unwrap_or(&msg.msh_10);

        for obx in msg.all_segments("OBX") {
            let set_id = {
                let s = obx.field(1).trim();
                if s.is_empty() { "1" } else { s }.to_string()
            };
            let value_type = obx.field(2).trim().to_ascii_uppercase();
            let obx3_comps: Vec<&str> = obx.field(3).split(delims.component).collect();
            let local_code = obx3_comps.first().copied().unwrap_or("").trim().to_string();
            let local_display = obx3_comps.get(1).copied().unwrap_or("").trim().to_string();
            let obx3_sys = obx3_comps.get(2).copied().unwrap_or("").trim().to_ascii_uppercase();

            // Resolve OBX-3 local code to LOINC via compiled crosswalk
            let (code_system, code, display, ucum_override) = if obx3_sys == "LN" || obx3_sys == "LOINC" {
                (
                    "http://loinc.org".to_string(),
                    local_code.clone(),
                    if local_display.is_empty() {
                        local_code.clone()
                    } else {
                        local_display.clone()
                    },
                    None,
                )
            } else if let Some(mapped) = self.loinc_table.get(&local_code) {
                (
                    "http://loinc.org".to_string(),
                    mapped.loinc_code.clone(),
                    mapped.display.clone(),
                    mapped.ucum_unit.clone(),
                )
            } else {
                match self.unmapped_obx_policy {
                    UnmappedObxPolicy::QuarantineAr => {
                        return Err(CompilerError::QuarantineAr { code: local_code });
                    }
                    UnmappedObxPolicy::DeadLetter => {
                        return Err(CompilerError::DeadLetter { code: local_code });
                    }
                    UnmappedObxPolicy::PassThroughWithWarn => {
                        warnings.push(format!(
                            "Unmapped OBX-3 local code '{}' passed through without LOINC mapping",
                            local_code
                        ));
                        (
                            format!("urn:local:{}", self.pipeline_name),
                            local_code.clone(),
                            if local_display.is_empty() {
                                local_code.clone()
                            } else {
                                local_display.clone()
                            },
                            None,
                        )
                    }
                }
            };

            let (status, is_correction) = map_obx11_status(obx.field(11));
            let identifier_value = format!("{}-{}-{}", order_anchor, set_id, local_code);
            let conditional_put_url = if is_correction {
                Some(format!(
                    "Observation?identifier={}|{}",
                    self.observation_identifier_system, identifier_value
                ))
            } else {
                None
            };

            let effective_datetime = normalize_hl7_timestamp(obx.field(14), self.timezone)
                .or_else(|| obr.and_then(|o| normalize_hl7_timestamp(o.field(7), self.timezone)))
                .or_else(|| normalize_hl7_timestamp(&msg.msh_7, self.timezone));

            let raw_obx5 = obx.field(5);
            let value = match value_type.as_str() {
                "NM" => {
                    let numeric: f64 = raw_obx5.trim().parse().unwrap_or(0.0);
                    let unit_raw = obx
                        .field(6)
                        .split(delims.component)
                        .next()
                        .unwrap_or("")
                        .trim();
                    let unit = ucum_override
                        .unwrap_or_else(|| {
                            if unit_raw.is_empty() {
                                "1".to_string()
                            } else {
                                unit_raw.to_string()
                            }
                        });
                    ObxValue::Quantity {
                        value: numeric,
                        unit: unit.clone(),
                        code: unit,
                    }
                }
                "CE" | "CWE" => {
                    let comps: Vec<&str> = raw_obx5.split(delims.component).collect();
                    let vcode = comps.first().copied().unwrap_or("").trim().to_string();
                    let vdisp = comps.get(1).copied().unwrap_or(&vcode).trim().to_string();
                    let vsys = match comps.get(2).copied().unwrap_or("").trim().to_ascii_uppercase().as_str() {
                        "SCT" | "SNM" | "SNOMED" => "http://snomed.info/sct".to_string(),
                        "LN" | "LOINC" => "http://loinc.org".to_string(),
                        other if !other.is_empty() => format!("urn:hl7:{}", other),
                        _ => "http://terminology.hl7.org/CodeSystem/v2-0078".to_string(),
                    };
                    ObxValue::CodeableConcept {
                        code: vcode,
                        display: vdisp,
                        system: vsys,
                    }
                }
                "ED" => {
                    // HL7v2 ED format: SourceApp^TypeOfData^DataSubtype^Encoding^Data
                    let comps: Vec<&str> = raw_obx5.split(delims.component).collect();
                    let source_app = comps.first().copied().unwrap_or("LOCAL").trim().to_string();
                    let data_type = comps.get(1).copied().unwrap_or("Application").trim().to_ascii_lowercase();
                    let data_subtype = comps.get(2).copied().unwrap_or("PDF").trim().to_ascii_lowercase();
                    let encoding = comps.get(3).copied().unwrap_or("Base64").trim().to_string();
                    let b64_data = comps.get(4).copied().unwrap_or("").trim().to_string();
                    let media_type = format!("{}/{}", data_type, data_subtype);
                    ObxValue::EncapsulatedData {
                        source_app,
                        media_type,
                        encoding,
                        base64_data: b64_data,
                    }
                }
                // ST, TX, FT and any text-like types
                _ => ObxValue::Text(decode_hl7_escapes(raw_obx5, delims)),
            };

            observations.push(CompiledObservation {
                set_id,
                value_type,
                local_code,
                code_system,
                code,
                display,
                status: status.to_string(),
                is_correction,
                conditional_put_url,
                identifier_value,
                effective_datetime,
                value,
            });
        }

        let zds = msg.first_segment("ZDS").map(|s| parse_zds(s, delims));
        let zpa = match msg.first_segment("ZPA") {
            Some(s) => Some(parse_zpa(s)?),
            None => None,
        };

        let insurance = msg.first_segment("IN1").map(|in1| {
            let plan_id = in1.field(2).split(delims.component).next().unwrap_or("").trim().to_string();
            let payer_id = in1.field(3).split(delims.component).next().unwrap_or("").trim().to_string();
            let payer_name = in1.field(4).split(delims.component).next().unwrap_or("").trim().to_string();
            let group_number = {
                let g = in1.field(8).trim();
                if g.is_empty() { None } else { Some(g.to_string()) }
            };
            let subscriber_id = {
                let sub36 = in1.field(36).trim();
                if !sub36.is_empty() {
                    sub36.to_string()
                } else {
                    in1.field(49).trim().to_string()
                }
            };
            CompiledInsurance {
                plan_id,
                payer_id,
                payer_name,
                subscriber_id,
                group_number,
            }
        });

        let mut diagnoses = Vec::new();
        for dg1 in msg.all_segments("DG1") {
            let comps: Vec<&str> = dg1.field(3).split(delims.component).collect();
            let code = comps.first().copied().unwrap_or("").trim().to_string();
            if code.is_empty() {
                continue;
            }
            let display = comps.get(1).copied().unwrap_or(&code).trim().to_string();
            let sys_raw = comps.get(2).copied().unwrap_or("I10").trim().to_ascii_uppercase();
            let system = match sys_raw.as_str() {
                "I10" | "ICD10" | "ICD-10-CM" => "http://hl7.org/fhir/sid/icd-10-cm".to_string(),
                "I9" | "ICD9" => "http://hl7.org/fhir/sid/icd-9-cm".to_string(),
                _ => "http://hl7.org/fhir/sid/icd-10-cm".to_string(),
            };
            diagnoses.push(CompiledDiagnosis {
                code,
                display,
                system,
            });
        }

        let message_datetime = normalize_hl7_timestamp(&msg.msh_7, self.timezone);

        Ok(CompiledMessage {
            message_type: msg.message_type_code(),
            message_control_id: msg.msh_10.clone(),
            message_datetime,
            placer_order_number,
            filler_order_number,
            service_code,
            service_display,
            patient,
            observations,
            zds,
            zpa,
            insurance,
            diagnoses,
            warnings,
        })
    }
}
