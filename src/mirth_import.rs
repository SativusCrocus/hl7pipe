use crate::compiler::{
    DialectYamlConfig, FhirYamlConfig, MllpYamlConfig, PipelineConfig, SilenceWatchdogYamlConfig,
    SmartAuthYamlConfig, UnmappedObxPolicy, WalYamlConfig,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MirthImportError {
    #[error("XML parse error: {0}")]
    Xml(#[from] quick_xml::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML serialization error: {0}")]
    Yaml(#[from] serde_saphyr::SerializeError),
    #[error("Invalid Mirth Connect XML: {0}")]
    InvalidChannel(String),
}

#[derive(Debug, Clone)]
pub struct ExtractedMirthChannel {
    pub channel_name: String,
    pub mllp_host: String,
    pub mllp_port: u16,
    pub hl7_filters: Vec<String>,
    pub destination_urls: Vec<String>,
}

/// Parses a legacy Mirth Connect v4.5.2 channel XML export and extracts MLLP listener settings,
/// HL7v2 message type filters, and HTTP/FHIR destination URLs.
pub fn parse_mirth_channel_xml(xml: &str) -> Result<ExtractedMirthChannel, MirthImportError> {
    let mut reader = Reader::from_str(xml);

    let mut buf = Vec::new();
    let mut path_stack: Vec<String> = Vec::new();
    let mut in_source = false;
    let mut in_destinations = false;
    let mut in_filter = false;

    let mut channel_name: Option<String> = None;
    let mut mllp_host: Option<String> = None;
    let mut mllp_port: Option<u16> = None;
    let mut hl7_filters: Vec<String> = Vec::new();
    let mut destination_urls: Vec<String> = Vec::new();

    let mut element_text = String::new();
    loop {
        let event = reader.read_event_into(&mut buf)?;
        // quick-xml emits entity references as separate events. Assemble the
        // text before interpreting a value so escaped URLs remain intact.
        match &event {
            Event::Text(text) => {
                element_text.push_str(text.as_ref());
                buf.clear();
                continue;
            }
            Event::CData(text) => {
                element_text.push_str(text.as_ref());
                buf.clear();
                continue;
            }
            Event::GeneralRef(entity) => {
                if let Some(ch) = entity.resolve_char_ref()? {
                    element_text.push(ch);
                } else if let Some(value) = quick_xml::escape::resolve_xml_entity(entity.as_ref()) {
                    element_text.push_str(value);
                } else {
                    return Err(MirthImportError::InvalidChannel(
                        "Unsupported XML entity reference".to_string(),
                    ));
                }
                buf.clear();
                continue;
            }
            _ => {}
        }

        let text = element_text.trim().to_string();
        if !text.is_empty() {
            let current_tag = path_stack.last().map(|s| s.as_str()).unwrap_or("");
            let parent_tag = if path_stack.len() >= 2 {
                path_stack[path_stack.len() - 2].as_str()
            } else {
                ""
            };

            // Channel top-level <name>
            if current_tag == "name" && parent_tag == "channel" && channel_name.is_none() {
                channel_name = Some(text.clone());
            }

            // Source MLLP listener host & port
            if in_source && parent_tag == "listenerConnectorProperties" {
                if current_tag == "host" {
                    mllp_host = Some(text.clone());
                } else if current_tag == "port" {
                    if let Ok(p) = text.parse::<u16>() {
                        mllp_port = Some(p);
                    }
                }
            }

            // HL7 filter rules (extract ORU^R01, ORM^O01, ADT^A40, ADT^A08, etc.)
            if in_filter
                && (current_tag == "string"
                    || current_tag == "script"
                    || current_tag == "values"
                    || current_tag == "name")
            {
                for token in extract_hl7_message_types(&text) {
                    if !hl7_filters.contains(&token) {
                        hl7_filters.push(token);
                    }
                }
            }

            // Destination HTTP/FHIR URLs
            if in_destinations && (current_tag == "host" || current_tag == "url") {
                if text.starts_with("http://") || text.starts_with("https://") {
                    if !destination_urls.contains(&text) {
                        destination_urls.push(text.clone());
                    }
                }
            }
        }
        element_text.clear();

        match event {
            Event::Start(e) => {
                let tag = e.name().as_ref().to_string();
                if tag == "sourceConnector" {
                    in_source = true;
                } else if tag == "destinationConnectors" {
                    in_destinations = true;
                } else if tag == "filter" {
                    in_filter = true;
                }
                path_stack.push(tag);
            }
            Event::End(e) => {
                let tag = e.name().as_ref().to_string();
                if tag == "sourceConnector" {
                    in_source = false;
                } else if tag == "destinationConnectors" {
                    in_destinations = false;
                } else if tag == "filter" {
                    in_filter = false;
                }
                path_stack.pop();
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    let name = channel_name.unwrap_or_else(|| "imported-mirth-channel".to_string());
    let port = mllp_port.ok_or_else(|| {
        MirthImportError::InvalidChannel(
            "No MLLP <port> found inside <sourceConnector><listenerConnectorProperties>".into(),
        )
    })?;
    let host = mllp_host.unwrap_or_else(|| "0.0.0.0".to_string());

    Ok(ExtractedMirthChannel {
        channel_name: name,
        mllp_host: host,
        mllp_port: port,
        hl7_filters,
        destination_urls,
    })
}

fn extract_hl7_message_types(text: &str) -> Vec<String> {
    let known_prefixes = ["ORU^", "ORM^", "ADT^", "SIU^", "MDM^", "DFT^", "VXU^"];
    let mut found = Vec::new();
    for part in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '^') {
        let up = part.to_ascii_uppercase();
        if known_prefixes.iter().any(|p| up.starts_with(p)) && up.len() == 7 {
            if !found.contains(&up) {
                found.push(up);
            }
        }
    }
    found
}

/// Converts an extracted Mirth Connect v4.5.2 channel into an executable `hl7pipe.yaml` `PipelineConfig`.
pub fn convert_mirth_to_pipeline(extracted: &ExtractedMirthChannel) -> PipelineConfig {
    let slug: String = extracted
        .channel_name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string();
    let pipeline_name = if slug.is_empty() {
        "mirth-migrated".to_string()
    } else {
        slug
    };

    let primary_fhir = extracted
        .destination_urls
        .first()
        .cloned()
        .unwrap_or_else(|| "https://fhir.example.org/r4".to_string());
    let pas_url = extracted
        .destination_urls
        .iter()
        .find(|u| u.contains("$submit") || u.to_ascii_lowercase().contains("pas"))
        .cloned();

    let mut assigning_authorities = HashMap::new();
    assigning_authorities.insert(
        "MRN".to_string(),
        "urn:oid:2.16.840.1.113883.3.1234.1".to_string(),
    );

    PipelineConfig {
        pipeline_name: pipeline_name.clone(),
        timezone: "America/New_York".to_string(),
        mllp: MllpYamlConfig {
            bind_addr: format!("{}:{}", extracted.mllp_host, extracted.mllp_port),
            max_frame_bytes: 15 * 1024 * 1024,
            idle_sec: 300,
            frame_sec: 30,
            ack_write_sec: 10,
            production_gate: true,
            dedup_ttl_hours: 72,
        },
        wal: WalYamlConfig {
            wal_path: format!("/var/lib/hl7pipe/{}.wal.enc", pipeline_name),
            dlq_path: format!("/var/lib/hl7pipe/{}.dlq.enc", pipeline_name),
            max_disk_mb: 512,
            alert_webhook_url: None,
        },
        dialect: DialectYamlConfig {
            assigning_authorities,
            default_mrn_oid: "urn:oid:2.16.840.1.113883.3.1234.1".to_string(),
            observation_identifier_system: "urn:oid:2.16.840.1.113883.3.1234.2".to_string(),
            loinc_crosswalk_csv: Some("loinc-crosswalk.csv".to_string()),
            loinc_overrides: HashMap::new(),
            unmapped_obx_policy: UnmappedObxPolicy::QuarantineAr,
            custom_z_segments: vec!["ZDS".to_string(), "ZPA".to_string()],
            allowed_message_types: extracted.hl7_filters.clone(),
            organization_npi: Some("1234567893".to_string()),
            organization_name: Some(extracted.channel_name.clone()),
        },
        fhir: FhirYamlConfig {
            base_url: primary_fhir,
            pas_submit_url: pas_url,
            pas_inquire_url: None,
            metrics_bind_addr: Some("127.0.0.1:9108".to_string()),
            smart_auth: SmartAuthYamlConfig {
                client_id: format!("hl7pipe-{}", pipeline_name),
                scope: "system/*.write system/Patient.read system/Claim.write".to_string(),
                algorithm: "RS384".to_string(),
                private_key_env: "HL7PIPE_SMART_PRIVATE_KEY_PEM".to_string(),
                kid: Some("hl7pipe-key-1".to_string()),
                token_endpoint_override: None,
            },
            silence_watchdog: Some(SilenceWatchdogYamlConfig {
                start_hour: 7,
                end_hour: 19,
                max_silence_minutes: 60,
                weekdays_only: true,
            }),
        },
    }
}

pub fn import_mirth_file(input_xml: &Path, output_yaml: &Path) -> Result<PipelineConfig, MirthImportError> {
    let xml_content = std::fs::read_to_string(input_xml)?;
    let extracted = parse_mirth_channel_xml(&xml_content)?;
    let pipeline = convert_mirth_to_pipeline(&extracted);
    let yaml_str = serde_saphyr::to_string(&pipeline)?;
    if let Some(parent) = output_yaml.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(output_yaml, yaml_str)?;
    Ok(pipeline)
}
