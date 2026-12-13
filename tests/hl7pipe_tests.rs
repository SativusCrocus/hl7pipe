use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use bytes::BytesMut;
use chrono::{TimeZone, Utc};
use chrono_tz::America::New_York;
use hl7pipe::compiler::{validate_cpt_format, CompiledDialect, PipelineConfig};
use hl7pipe::fhir_emit::{
    build_pas_inquire_bundle, emit_davinci_pas_submit_bundle, emit_us_core_transaction_bundle,
    validate_us_core_610,
};
use hl7pipe::mirth_import::{convert_mirth_to_pipeline, parse_mirth_channel_xml};
use hl7pipe::mllp::{
    parse_hl7_bytes, read_mllp_frame, serve_mllp, wrap_mllp_frame, AckCode, IdempotencyRing,
    MllpConfig, MllpTimers,
};
use hl7pipe::smart_auth::{
    parse_retry_after, ClientAssertionClaims, JwtSigningAlgorithm, PrometheusMetrics,
    SilenceWatchdog, SmartAuthConfig, SmartBackendClient,
};
use hl7pipe::wal::{EncryptedWal, WalConfig, WalError, WalRecord};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, ECDSA_P384_SHA384_ASN1_SIGNING};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::tempdir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn load_fixture_dialect() -> CompiledDialect {
    let yaml_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/imaging-center.yaml");
    let cfg = PipelineConfig::from_yaml_file(&yaml_path).expect("load imaging-center.yaml");
    CompiledDialect::compile(&cfg, yaml_path.parent()).expect("compile fixture dialect")
}

#[tokio::test]
async fn test_mllp_framing_and_msh11_test_ar_rejection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = Arc::new(MllpConfig {
        bind_addr: addr.to_string(),
        max_frame_bytes: 15 * 1024 * 1024,
        timers: MllpTimers {
            idle_sec: 10,
            frame_sec: 10,
            ack_write_sec: 5,
        },
        production_gate: true,
        dedup_ttl_hours: 72,
        dedup_capacity: 1024,
    });
    let dedup = Arc::new(IdempotencyRing::new(72, 1024));
    let invoked = Arc::new(AtomicUsize::new(0));
    let invoked_clone = Arc::clone(&invoked);

    let handler = Arc::new(move |_parsed, _frame| {
        let count = Arc::clone(&invoked_clone);
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            (AckCode::AA, "OK".to_string())
        }
    });

    let (tx, rx) = watch::channel(false);
    let server = tokio::spawn(serve_mllp(listener, cfg, dedup, handler, rx));

    let mut client = TcpStream::connect(addr).await.unwrap();
    // Send MSH-11 = T (Test message) — must be rejected with AR and never invoke handler
    let test_msg = b"MSH|^~\\&|RIS|FAC|HL7PIPE|GW|20261212080000||ORU^R01|CTRL-TEST-1|T|2.5.1\rPID|1||MRN1||DOE^TEST\r";
    client.write_all(&wrap_mllp_frame(test_msg)).await.unwrap();
    client.flush().await.unwrap();

    let mut rbuf = BytesMut::new();
    let ack_bytes = read_mllp_frame(&mut client, &mut rbuf, 1024 * 64, &MllpTimers::default())
        .await
        .unwrap()
        .expect("ACK frame");
    let ack_str = String::from_utf8(ack_bytes.to_vec()).unwrap();
    assert!(ack_str.contains("MSA|AR|CTRL-TEST-1|"), "Expected AR ACK, got: {}", ack_str);
    assert_eq!(invoked.load(Ordering::SeqCst), 0, "Handler must not run on MSH-11=T");

    // Verify MSH-18 ISO-8859-1 normalization to UTF-8 (0xE9 -> 'é')
    let mut latin1_msg = b"MSH|^~\\&|RIS|FAC|HL7PIPE|GW|20261212080000||ORU^R01|CTRL-LATIN1|P|2.5.1||||||8859/1\rPID|1||MRN2||REN".to_vec();
    latin1_msg.push(0xE9); // 'é' in ISO-8859-1
    latin1_msg.extend_from_slice(b"^JOS");
    latin1_msg.push(0xE9);
    latin1_msg.push(b'\r');
    let parsed_latin1 = parse_hl7_bytes(&latin1_msg).unwrap();
    assert_eq!(parsed_latin1.first_segment("PID").unwrap().field(5), "RENé^JOSé");

    drop(client);
    let _ = tx.send(true);
    let _ = server.await;
}

#[tokio::test]
async fn test_72h_msh10_deduplication_instant_aa() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let cfg = Arc::new(MllpConfig {
        bind_addr: addr.to_string(),
        ..MllpConfig::default()
    });
    let dedup = Arc::new(IdempotencyRing::new(72, 1024));
    let invoked = Arc::new(AtomicUsize::new(0));
    let invoked_clone = Arc::clone(&invoked);

    let handler = Arc::new(move |_parsed, _frame| {
        let count = Arc::clone(&invoked_clone);
        async move {
            count.fetch_add(1, Ordering::SeqCst);
            (AckCode::AA, "Committed".to_string())
        }
    });

    let (tx, rx) = watch::channel(false);
    let server = tokio::spawn(serve_mllp(listener, cfg, dedup, handler, rx));

    let mut client = TcpStream::connect(addr).await.unwrap();
    let msg = b"MSH|^~\\&|RIS_APP|FAC_A|HL7PIPE|GW|20261212080000||ORU^R01|DUP-CTRL-42|P|2.5.1\rPID|1||MRN1||DOE^JANE\r";
    let framed = wrap_mllp_frame(msg);
    let mut rbuf = BytesMut::new();

    // First send -> executes handler
    client.write_all(&framed).await.unwrap();
    client.flush().await.unwrap();
    let ack1 = read_mllp_frame(&mut client, &mut rbuf, 65536, &MllpTimers::default())
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&ack1).contains("MSA|AA|DUP-CTRL-42|Committed"));
    assert_eq!(invoked.load(Ordering::SeqCst), 1);

    // Retry with identical (MSH-3, MSH-4, MSH-10) -> instant AA without invoking handler again
    client.write_all(&framed).await.unwrap();
    client.flush().await.unwrap();
    let ack2 = read_mllp_frame(&mut client, &mut rbuf, 65536, &MllpTimers::default())
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&ack2).contains("MSA|AA|DUP-CTRL-42|Duplicate suppressed"));
    assert_eq!(invoked.load(Ordering::SeqCst), 1);

    drop(client);
    let _ = tx.send(true);
    let _ = server.await;
}

#[test]
fn test_aes256gcm_wal_fsync_crash_recovery_backpressure_and_dlq() {
    let dir = tempdir().unwrap();
    let wal_path = dir.path().join("wal.enc");
    let dlq_path = dir.path().join("dlq.enc");
    let key = [0x42u8; 32];

    let cfg = WalConfig {
        wal_path: wal_path.clone(),
        dlq_path: dlq_path.clone(),
        max_disk_bytes: 1024 * 1024,
        alert_webhook_url: None,
        pipeline_name: "test-imaging".to_string(),
    };

    let wal = EncryptedWal::new(cfg.clone(), key).unwrap();
    let rec1 = WalRecord {
        id: "rec-1".to_string(),
        message_hash: "abc123hash".to_string(),
        received_at: Utc::now(),
        payload: b"MSH|^~\\&|RIS|FAC||GW|20261212080000||ORU^R01|M1|P|2.5.1\rPID|1||MRN999||SECRET^PATIENT\r".to_vec(),
    };
    let rec2 = WalRecord {
        id: "rec-2".to_string(),
        message_hash: "def456hash".to_string(),
        received_at: Utc::now(),
        payload: b"MSH|^~\\&|RIS|FAC||GW|20261212080100||ORU^R01|M2|P|2.5.1\rPID|1||MRN888||ANOTHER^PATIENT\r".to_vec(),
    };

    wal.append_and_sync(&rec1).unwrap();
    wal.append_and_sync(&rec2).unwrap();

    // Verify raw file on disk is AES-256-GCM encrypted (no plaintext PHI on disk)
    let raw_disk = std::fs::read(&wal_path).unwrap();
    assert!(!String::from_utf8_lossy(&raw_disk).contains("SECRET^PATIENT"));

    // Simulate process restart / crash recovery
    drop(wal);
    let recovered_wal = EncryptedWal::new(cfg.clone(), key).unwrap();
    let pending = recovered_wal.recover_pending().unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].id, "rec-1");
    assert_eq!(pending[1].id, "rec-2");

    // Confirm 2xx delivery for rec-1 -> tombstoned
    recovered_wal.acknowledge_delivery("rec-1").unwrap();
    let after_ack = recovered_wal.recover_pending().unwrap();
    assert_eq!(after_ack.len(), 1);
    assert_eq!(after_ack[0].id, "rec-2");

    // Permanent 422 error on rec-2 -> routed to dlq.enc with strictly zero-PHI alert
    let alert = recovered_wal
        .route_to_dlq(&rec2, 422, "FHIR_HTTP_422")
        .unwrap();
    let alert_json = serde_json::to_string(&alert).unwrap();
    assert_eq!(alert.http_status, Some(422));
    assert_eq!(alert.message_hash, "def456hash");
    assert!(!alert_json.contains("ANOTHER^PATIENT"));
    assert!(!alert_json.contains("MRN888"));

    let dlq_items = recovered_wal.read_dlq_records().unwrap();
    assert_eq!(dlq_items.len(), 1);
    assert_eq!(dlq_items[0].1, 422);

    // Verify AE backpressure when max_disk_bytes ceiling is exceeded
    let tight_cfg = WalConfig {
        wal_path: dir.path().join("tight.wal.enc"),
        dlq_path: dir.path().join("tight.dlq.enc"),
        max_disk_bytes: 32, // smaller than any single encrypted frame
        alert_webhook_url: None,
        pipeline_name: "tight".to_string(),
    };
    let tight_wal = EncryptedWal::new(tight_cfg, key).unwrap();
    let err = tight_wal.append_and_sync(&rec1).unwrap_err();
    assert!(matches!(err, WalError::DiskCeilingExceeded { .. }));
}

#[test]
fn test_obx11_c_conditional_put_correction() {
    let dialect = load_fixture_dialect();
    let hl7 = concat!(
        "MSH|^~\\&|RIS_APP|MIDTOWN_IMG|HL7PIPE|FHIR_GW|20261212083000||ORU^R01|MSG-CORR-1|P|2.5.1\r",
        "PID|1||MRN998877^^^IMG_MRN^MR||DOE^JANE||19840519|F||2106-3^White^CDCREC\r",
        "OBR|1|PLC-5001|FIL-9001|70553^MRI BRAIN^CPT|||20261212081000\r",
        "OBX|1|NM|RAD_DOSE_DLP^CT Dose^LOCAL||398.2|mGy.cm|||||C|||20261212082500\r"
    );

    let parsed = parse_hl7_bytes(hl7.as_bytes()).unwrap();
    let compiled = dialect.compile_message(&parsed).unwrap();
    assert!(compiled.observations[0].is_correction);
    assert_eq!(compiled.observations[0].status, "corrected");

    let bundle = emit_us_core_transaction_bundle(&compiled, &dialect);
    let report = validate_us_core_610(&bundle);
    assert!(report.valid, "US Core 6.1.0 errors: {:?}", report.errors);

    let obs_entry = bundle["entry"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["resource"]["resourceType"] == "Observation")
        .expect("Observation entry");

    assert_eq!(obs_entry["resource"]["status"], "corrected");
    assert_eq!(obs_entry["request"]["method"], "PUT");
    assert_eq!(
        obs_entry["request"]["url"],
        "Observation?identifier=urn:oid:2.16.840.1.113883.3.7890.10|FIL-9001-1-RAD_DOSE_DLP"
    );
    assert_eq!(obs_entry["resource"]["valueQuantity"]["value"], 398.2);
    assert_eq!(obs_entry["resource"]["code"]["coding"][0]["code"], "72230-6");
}

#[test]
fn test_polymorphic_obx2_ed_base64_document_reference_and_adt_a40_merge() {
    let dialect = load_fixture_dialect();

    // 1. Polymorphic OBX-2 (NM, FT with \.br\, ED Base64 -> DocumentReference) + ZDS
    let oru_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample_oru_r01.hl7");
    let oru_bytes = std::fs::read(oru_path).unwrap();
    let parsed_oru = parse_hl7_bytes(&oru_bytes).unwrap();
    let compiled_oru = dialect.compile_message(&parsed_oru).unwrap();
    let bundle = emit_us_core_transaction_bundle(&compiled_oru, &dialect);

    let validation = validate_us_core_610(&bundle);
    assert!(validation.valid, "Errors: {:?}", validation.errors);

    let entries = bundle["entry"].as_array().unwrap();
    let doc_ref = entries
        .iter()
        .find(|e| e["resource"]["resourceType"] == "DocumentReference")
        .expect("DocumentReference from OBX-2=ED");
    assert_eq!(
        doc_ref["resource"]["content"][0]["attachment"]["contentType"],
        "application/pdf"
    );
    assert_eq!(
        doc_ref["resource"]["content"][0]["attachment"]["data"],
        "JVBERi0xLjQKJeLjz9MK"
    );

    // Check FT escape decoding (\.br\ -> \n)
    let ft_obs = entries
        .iter()
        .find(|e| {
            e["resource"]["resourceType"] == "Observation"
                && e["resource"]["code"]["coding"][0]["code"] == "19005-8"
        })
        .expect("FT Observation");
    assert!(ft_obs["resource"]["valueString"]
        .as_str()
        .unwrap()
        .contains('\n'));

    // 2. ADT^A40 patient merge
    let merge_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample_adt_a40.hl7");
    let merge_bytes = std::fs::read(merge_path).unwrap();
    let parsed_merge = parse_hl7_bytes(&merge_bytes).unwrap();
    let compiled_merge = dialect.compile_message(&parsed_merge).unwrap();
    let merge_bundle = emit_us_core_transaction_bundle(&compiled_merge, &dialect);
    let m_entries = merge_bundle["entry"].as_array().unwrap();
    assert_eq!(m_entries.len(), 2);
    assert_eq!(m_entries[0]["resource"]["link"][0]["type"], "replaces");
    assert_eq!(m_entries[1]["resource"]["active"], false);
    assert_eq!(m_entries[1]["resource"]["link"][0]["type"], "replaced-by");
}

#[test]
fn test_davinci_pas_claim_submit_and_inquire_generation() {
    let dialect = load_fixture_dialect();
    assert!(validate_cpt_format("72148"));
    assert!(validate_cpt_format("0001F"));
    assert!(validate_cpt_format("G0101"));
    assert!(!validate_cpt_format("INVALID"));

    let pas_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample_orm_o01_pas.hl7");
    let raw = std::fs::read(pas_path).unwrap();
    let parsed = parse_hl7_bytes(&raw).unwrap();
    let compiled = dialect.compile_message(&parsed).unwrap();

    let submit_bundle = emit_davinci_pas_submit_bundle(&compiled, &dialect).unwrap();
    assert_eq!(submit_bundle["resourceType"], "Bundle");
    assert_eq!(submit_bundle["type"], "collection");
    assert_eq!(
        submit_bundle["meta"]["profile"][0],
        "http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-pas-request-bundle"
    );

    let claim = &submit_bundle["entry"][0]["resource"];
    assert_eq!(claim["resourceType"], "Claim");
    assert_eq!(claim["use"], "preauthorization");
    assert_eq!(claim["item"][0]["productOrService"]["coding"][0]["code"], "72148");
    assert_eq!(claim["diagnosis"][0]["diagnosisCodeableConcept"]["coding"][0]["code"], "M54.16");

    let inquire = build_pas_inquire_bundle(
        "urn:oid:2.16.840.1.113883.3.7890.1",
        "MRN776655",
        "9988776655",
        "1982736450",
        "PA-REF-991",
        "TRACE-1",
    );
    assert_eq!(inquire["type"], "collection");
    assert_eq!(
        inquire["meta"]["profile"][0],
        "http://hl7.org/fhir/us/davinci-pas/StructureDefinition/profile-pas-inquiry-request-bundle"
    );
}

#[test]
fn test_import_mirth_xml_conversion() {
    let xml_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample_mirth_channel.xml");
    let xml = std::fs::read_to_string(xml_path).unwrap();
    let extracted = parse_mirth_channel_xml(&xml).unwrap();

    assert_eq!(extracted.mllp_port, 6661);
    assert!(extracted.hl7_filters.contains(&"ORU^R01".to_string()));
    assert!(extracted.hl7_filters.contains(&"ORM^O01".to_string()));
    assert!(extracted.hl7_filters.contains(&"ADT^A40".to_string()));
    assert_eq!(extracted.destination_urls.len(), 2);

    let pipeline = convert_mirth_to_pipeline(&extracted);
    assert_eq!(pipeline.mllp.bind_addr, "0.0.0.0:6661");
    assert_eq!(pipeline.fhir.base_url, "https://fhir.midtown-imaging.example/r4");
    assert_eq!(
        pipeline.fhir.pas_submit_url.as_deref(),
        Some("https://payer-pas.example/r4/Claim/$submit")
    );

    // Ensure generated YAML round-trips cleanly back into PipelineConfig
    let yaml = serde_saphyr::to_string(&pipeline).unwrap();
    let reparsed: PipelineConfig = serde_saphyr::from_str(&yaml).unwrap();
    assert_eq!(reparsed.mllp.bind_addr, "0.0.0.0:6661");
}

#[test]
fn test_mirth_import_keeps_escaped_destination_query() {
    let xml = r#"<channel><name>Test &amp; Demo</name>
        <sourceConnector><listenerConnectorProperties><port>2575</port>
        </listenerConnectorProperties></sourceConnector>
        <destinationConnectors><url>https://fhir.example/r4?foo=1&amp;bar=2</url>
        </destinationConnectors></channel>"#;
    let imported = parse_mirth_channel_xml(xml).unwrap();
    assert_eq!(imported.channel_name, "Test & Demo");
    assert_eq!(imported.destination_urls, ["https://fhir.example/r4?foo=1&bar=2"]);
}

#[test]
fn test_smart_es384_jwt_assertion_retry_after_and_silence_watchdog() {
    // Generate an ephemeral P-384 PKCS#8 key in-memory and encode to PEM
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, &rng).unwrap();
    let pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        B64.encode(pkcs8.as_ref())
    );

    let client = SmartBackendClient::new(SmartAuthConfig {
        fhir_base_url: "https://fhir.example.org/r4".to_string(),
        token_endpoint_override: Some("https://auth.example.org/oauth2/token".to_string()),
        client_id: "hl7pipe-test-client".to_string(),
        scope: "system/*.write".to_string(),
        algorithm: JwtSigningAlgorithm::ES384,
        private_key_pem: pem,
        kid: Some("es384-key-1".to_string()),
    })
    .unwrap();

    let jwt1 = client
        .build_client_assertion("https://auth.example.org/oauth2/token")
        .unwrap();
    let jwt2 = client
        .build_client_assertion("https://auth.example.org/oauth2/token")
        .unwrap();

    // Decode payload segments to verify exp <= 5m and unique jti
    let decode_claims = |jwt: &str| -> ClientAssertionClaims {
        let payload_b64 = jwt.split('.').nth(1).unwrap();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    };

    let c1 = decode_claims(&jwt1);
    let c2 = decode_claims(&jwt2);
    assert_eq!(c1.iss, "hl7pipe-test-client");
    assert_eq!(c1.sub, "hl7pipe-test-client");
    assert_eq!(c1.aud, "https://auth.example.org/oauth2/token");
    assert!(c1.exp - c1.iat <= 300);
    assert_ne!(c1.jti, c2.jti, "Each private_key_jwt assertion must have a unique jti");

    // Verify 429 Retry-After parsing
    assert_eq!(
        parse_retry_after("45", Utc::now()),
        Some(std::time::Duration::from_secs(45))
    );

    // Verify strictly PHI-free Prometheus metrics & silence watchdog
    let metrics = PrometheusMetrics::new();
    metrics.record_message_received();
    let prom = metrics.render_prometheus("midtown-imaging");
    assert!(prom.contains("hl7pipe_messages_received_total{pipeline=\"midtown-imaging\"} 1"));

    let wd = SilenceWatchdog {
        timezone: New_York,
        start_hour: 7,
        end_hour: 19,
        max_silence_minutes: 30,
        weekdays_only: true,
    };
    // Wednesday 2026-12-09 15:00 UTC = 10:00 AM EST (inside business hours)
    let now_wed = Utc.with_ymd_and_hms(2026, 12, 9, 15, 0, 0).unwrap();
    let last_msg = Utc.with_ymd_and_hms(2026, 12, 9, 14, 15, 0).unwrap();
    assert!(wd.is_silent_outage(now_wed, last_msg));

    // Saturday 2026-12-12 15:00 UTC (outside weekday business hours)
    let now_sat = Utc.with_ymd_and_hms(2026, 12, 12, 15, 0, 0).unwrap();
    assert!(!wd.is_silent_outage(now_sat, last_msg));
}
