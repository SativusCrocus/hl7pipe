use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::Parser;
use hl7pipe::cli::{Cli, Commands};
use hl7pipe::compiler::{
    CompiledDialect, CompilerError, DialectYamlConfig, FhirYamlConfig, MllpYamlConfig,
    PipelineConfig, SmartAuthYamlConfig, UnmappedObxPolicy, WalYamlConfig,
};
use hl7pipe::fhir_emit::{
    emit_davinci_pas_submit_bundle, emit_us_core_transaction_bundle, validate_us_core_610,
};
use hl7pipe::mirth_import::import_mirth_file;
use hl7pipe::mllp::{
    parse_hl7_bytes, serve_mllp, AckCode, IdempotencyRing, MllpConfig, MllpTimers,
};
use hl7pipe::smart_auth::{
    DeliveryOutcome, JwtSigningAlgorithm, PrometheusMetrics, SilenceWatchdog, SmartAuthConfig,
    SmartBackendClient,
};
use hl7pipe::wal::{EncryptedWal, WalConfig, WalError, WalRecord};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn default_inspection_dialect() -> CompiledDialect {
    let cfg = PipelineConfig {
        pipeline_name: "local-inspect".to_string(),
        timezone: "America/New_York".to_string(),
        mllp: MllpYamlConfig {
            bind_addr: "127.0.0.1:2575".to_string(),
            max_frame_bytes: 15 * 1024 * 1024,
            idle_sec: 300,
            frame_sec: 30,
            ack_write_sec: 10,
            production_gate: true,
            dedup_ttl_hours: 72,
        },
        wal: WalYamlConfig {
            wal_path: "wal.enc".to_string(),
            dlq_path: "dlq.enc".to_string(),
            max_disk_mb: 512,
            alert_webhook_url: None,
        },
        dialect: DialectYamlConfig {
            assigning_authorities: HashMap::new(),
            default_mrn_oid: "urn:oid:2.16.840.1.113883.3.9999.1".to_string(),
            observation_identifier_system: "urn:oid:2.16.840.1.113883.3.9999.2".to_string(),
            loinc_crosswalk_csv: None,
            loinc_overrides: HashMap::new(),
            unmapped_obx_policy: UnmappedObxPolicy::PassThroughWithWarn,
            custom_z_segments: vec!["ZDS".to_string(), "ZPA".to_string()],
            allowed_message_types: Vec::new(),
            organization_npi: Some("1234567893".to_string()),
            organization_name: Some("Local Facility".to_string()),
        },
        fhir: FhirYamlConfig {
            base_url: "https://fhir.example.org/r4".to_string(),
            pas_submit_url: None,
            pas_inquire_url: None,
            metrics_bind_addr: None,
            smart_auth: SmartAuthYamlConfig {
                client_id: "local".to_string(),
                scope: "system/*.write".to_string(),
                algorithm: "RS384".to_string(),
                private_key_env: "HL7PIPE_SMART_PRIVATE_KEY_PEM".to_string(),
                kid: None,
                token_endpoint_override: None,
            },
            silence_watchdog: None,
        },
    };
    CompiledDialect::compile(&cfg, None).expect("default dialect always compiles")
}

fn load_or_default_dialect(config_path: Option<&Path>) -> Result<CompiledDialect> {
    if let Some(p) = config_path {
        let cfg = PipelineConfig::from_yaml_file(p)?;
        Ok(CompiledDialect::compile(&cfg, p.parent())?)
    } else {
        Ok(default_inspection_dialect())
    }
}

async fn run_daemon(config_path: PathBuf) -> Result<()> {
    let cfg = PipelineConfig::from_yaml_file(&config_path)
        .with_context(|| format!("Failed to load pipeline config {:?}", config_path))?;
    let dialect = Arc::new(CompiledDialect::compile(&cfg, config_path.parent())?);

    let wal_cfg = WalConfig::from_mb(
        PathBuf::from(&cfg.wal.wal_path),
        PathBuf::from(&cfg.wal.dlq_path),
        cfg.wal.max_disk_mb,
        cfg.wal.alert_webhook_url.clone(),
        cfg.pipeline_name.clone(),
    );
    let wal = Arc::new(EncryptedWal::from_env(wal_cfg).context(
        "Failed to initialize AES-256-GCM WAL (ensure HL7PIPE_WAL_KEY_B64 is set to 32-byte base64 key)",
    )?);

    let smart_pem = std::env::var(&cfg.fhir.smart_auth.private_key_env).with_context(|| {
        format!(
            "Missing SMART private key env var '{}'",
            cfg.fhir.smart_auth.private_key_env
        )
    })?;
    let smart_alg = JwtSigningAlgorithm::parse(&cfg.fhir.smart_auth.algorithm)?;
    let smart_client = Arc::new(SmartBackendClient::new(SmartAuthConfig {
        fhir_base_url: cfg.fhir.base_url.clone(),
        token_endpoint_override: cfg.fhir.smart_auth.token_endpoint_override.clone(),
        client_id: cfg.fhir.smart_auth.client_id.clone(),
        scope: cfg.fhir.smart_auth.scope.clone(),
        algorithm: smart_alg,
        private_key_pem: smart_pem,
        kid: cfg.fhir.smart_auth.kid.clone(),
    })?);

    let metrics = PrometheusMetrics::new();
    let (tx, mut rx) = mpsc::channel::<WalRecord>(4096);

    // Stage 2 crash recovery: enqueue any unconfirmed records persisted before restart
    let recovered = wal.recover_pending()?;
    if !recovered.is_empty() {
        eprintln!(
            "[hl7pipe] Recovered {} pending encrypted WAL records for redelivery",
            recovered.len()
        );
        for rec in recovered {
            let _ = tx.send(rec).await;
        }
    }

    // Optional strictly PHI-free Prometheus HTTP metrics endpoint
    if let Some(metrics_addr) = &cfg.fhir.metrics_bind_addr {
        let m_listener = TcpListener::bind(metrics_addr).await?;
        let m_ref = Arc::clone(&metrics);
        let p_name = cfg.pipeline_name.clone();
        tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = m_listener.accept().await {
                    let body = m_ref.render_prometheus(&p_name);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            }
        });
    }

    // Optional business-hours silence watchdog
    if let Some(wd_cfg) = &cfg.fhir.silence_watchdog {
        let watchdog = SilenceWatchdog {
            timezone: dialect.timezone,
            start_hour: wd_cfg.start_hour,
            end_hour: wd_cfg.end_hour,
            max_silence_minutes: wd_cfg.max_silence_minutes,
            weekdays_only: wd_cfg.weekdays_only,
        };
        let m_ref = Arc::clone(&metrics);
        let wal_ref = Arc::clone(&wal);
        let http_ref = smart_client.http_client().clone();
        let p_name = cfg.pipeline_name.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                let last_epoch = m_ref.last_message_epoch_sec.load(Ordering::Relaxed);
                if last_epoch > 0 {
                    if let Some(last_dt) = chrono::DateTime::from_timestamp(last_epoch, 0) {
                        if watchdog.is_silent_outage(Utc::now(), last_dt) {
                            let alert = hl7pipe::wal::ZeroPhiAlert {
                                pipeline_name: p_name.clone(),
                                event: "business_hours_silence_watchdog".to_string(),
                                message_hash: "none".to_string(),
                                http_status: None,
                                error_code: "SILENCE_THRESHOLD_EXCEEDED".to_string(),
                                timestamp: Utc::now(),
                            };
                            let _ = wal_ref.dispatch_zero_phi_alert(&http_ref, &alert).await;
                        }
                    }
                }
            }
        });
    }

    // Stage 3 & 4 background delivery worker
    let worker_wal = Arc::clone(&wal);
    let worker_dialect = Arc::clone(&dialect);
    let worker_client = Arc::clone(&smart_client);
    let worker_metrics = Arc::clone(&metrics);
    let fhir_base = cfg.fhir.base_url.clone();
    let pas_submit_url = cfg.fhir.pas_submit_url.clone();

    tokio::spawn(async move {
        while let Some(rec) = rx.recv().await {
            let parsed = match parse_hl7_bytes(&rec.payload) {
                Ok(m) => m,
                Err(_) => {
                    if let Ok(alert) = worker_wal.route_to_dlq(&rec, 400, "HL7_PARSE_FAILURE") {
                        worker_metrics.fhir_4xx_dlq.fetch_add(1, Ordering::Relaxed);
                        let _ = worker_wal
                            .dispatch_zero_phi_alert(worker_client.http_client(), &alert)
                            .await;
                    }
                    continue;
                }
            };

            let compiled = match worker_dialect.compile_message(&parsed) {
                Ok(c) => c,
                Err(CompilerError::DeadLetter { .. }) => {
                    worker_metrics.unmapped_obx.fetch_add(1, Ordering::Relaxed);
                    if let Ok(alert) = worker_wal.route_to_dlq(&rec, 422, "UNMAPPED_OBX3_DLQ") {
                        worker_metrics.fhir_4xx_dlq.fetch_add(1, Ordering::Relaxed);
                        let _ = worker_wal
                            .dispatch_zero_phi_alert(worker_client.http_client(), &alert)
                            .await;
                    }
                    continue;
                }
                Err(_) => {
                    if let Ok(alert) = worker_wal.route_to_dlq(&rec, 422, "DIALECT_COMPILE_ERROR") {
                        worker_metrics.fhir_4xx_dlq.fetch_add(1, Ordering::Relaxed);
                        let _ = worker_wal
                            .dispatch_zero_phi_alert(worker_client.http_client(), &alert)
                            .await;
                    }
                    continue;
                }
            };

            let (target_url, bundle) = if compiled.message_type == "ORM^O01"
                && compiled.zpa.is_some()
                && compiled.insurance.is_some()
            {
                match emit_davinci_pas_submit_bundle(&compiled, &worker_dialect) {
                    Ok(b) => (
                        pas_submit_url
                            .clone()
                            .unwrap_or_else(|| format!("{}/Claim/$submit", fhir_base.trim_end_matches('/'))),
                        b,
                    ),
                    Err(_) => (fhir_base.clone(), emit_us_core_transaction_bundle(&compiled, &worker_dialect)),
                }
            } else {
                (fhir_base.clone(), emit_us_core_transaction_bundle(&compiled, &worker_dialect))
            };

            match worker_client.deliver_bundle(&target_url, &bundle, 5).await {
                Ok(DeliveryOutcome::Accepted { .. }) => {
                    worker_metrics.fhir_2xx.fetch_add(1, Ordering::Relaxed);
                    let _ = worker_wal.acknowledge_delivery(&rec.id);
                    if let Ok(bytes) = worker_wal.current_disk_bytes() {
                        worker_metrics.wal_bytes_used.store(bytes, Ordering::Relaxed);
                    }
                }
                Ok(DeliveryOutcome::PermanentRejection { status, error_code }) => {
                    worker_metrics.fhir_4xx_dlq.fetch_add(1, Ordering::Relaxed);
                    if let Ok(alert) = worker_wal.route_to_dlq(&rec, status, &error_code) {
                        let _ = worker_wal
                            .dispatch_zero_phi_alert(worker_client.http_client(), &alert)
                            .await;
                    }
                }
                Ok(DeliveryOutcome::TransientFailure { .. }) | Err(_) => {
                    worker_metrics.fhir_5xx_retry.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });

    // Stage 1 MLLP TCP Listener
    let mllp_cfg = Arc::new(MllpConfig {
        bind_addr: cfg.mllp.bind_addr.clone(),
        max_frame_bytes: cfg.mllp.max_frame_bytes,
        timers: MllpTimers {
            idle_sec: cfg.mllp.idle_sec,
            frame_sec: cfg.mllp.frame_sec,
            ack_write_sec: cfg.mllp.ack_write_sec,
        },
        production_gate: cfg.mllp.production_gate,
        dedup_ttl_hours: cfg.mllp.dedup_ttl_hours,
        dedup_capacity: 100_000,
    });
    let dedup = Arc::new(IdempotencyRing::new(mllp_cfg.dedup_ttl_hours, mllp_cfg.dedup_capacity));
    let listener = TcpListener::bind(&mllp_cfg.bind_addr).await?;
    eprintln!(
        "[hl7pipe] Listening on MLLP {} (pipeline='{}', production_gate={})",
        mllp_cfg.bind_addr, cfg.pipeline_name, mllp_cfg.production_gate
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
    });

    let mllp_wal = Arc::clone(&wal);
    let mllp_dialect = Arc::clone(&dialect);
    let mllp_metrics = Arc::clone(&metrics);
    let handler = Arc::new(move |parsed: hl7pipe::mllp::ParsedHl7Message, frame: bytes::Bytes| {
        let wal = Arc::clone(&mllp_wal);
        let dialect = Arc::clone(&mllp_dialect);
        let metrics = Arc::clone(&mllp_metrics);
        let tx = tx.clone();
        async move {
            metrics.record_message_received();

            // Pre-flight quarantine_ar check before WAL commit
            if let Err(CompilerError::QuarantineAr { code }) = dialect.compile_message(&parsed) {
                metrics.unmapped_obx.fetch_add(1, Ordering::Relaxed);
                metrics.ack_ar.fetch_add(1, Ordering::Relaxed);
                return (
                    AckCode::AR,
                    format!("Unmapped OBX-3 local code '{}' quarantined", code),
                );
            }

            let record = WalRecord {
                id: Uuid::new_v4().to_string(),
                message_hash: parsed.idempotency_hash(),
                received_at: Utc::now(),
                payload: frame.to_vec(),
            };

            // Strict fdatasync-before-AA guarantee
            match wal.append_and_sync(&record) {
                Ok(()) => {
                    if let Ok(bytes) = wal.current_disk_bytes() {
                        metrics.wal_bytes_used.store(bytes, Ordering::Relaxed);
                    }
                    let _ = tx.send(record).await;
                    metrics.ack_aa.fetch_add(1, Ordering::Relaxed);
                    (AckCode::AA, "Committed to encrypted WAL".to_string())
                }
                Err(WalError::DiskCeilingExceeded { .. }) => {
                    metrics.ack_ae.fetch_add(1, Ordering::Relaxed);
                    (AckCode::AE, "WAL disk ceiling reached (backpressure)".to_string())
                }
                Err(_) => {
                    metrics.ack_ae.fetch_add(1, Ordering::Relaxed);
                    (AckCode::AE, "WAL persistence error".to_string())
                }
            }
        }
    });

    serve_mllp(listener, mllp_cfg, dedup, handler, shutdown_rx).await?;
    Ok(())
}

fn run_check(fixtures_dir: PathBuf) -> Result<()> {
    let mut yaml_files = Vec::new();
    let mut hl7_files = Vec::new();
    for entry in std::fs::read_dir(&fixtures_dir)? {
        let path = entry?.path();
        match path.extension().and_then(|e| e.to_str()) {
            Some("yaml") | Some("yml") => yaml_files.push(path),
            Some("hl7") => hl7_files.push(path),
            _ => {}
        }
    }

    let dialect = if let Some(first_yaml) = yaml_files.first() {
        let cfg = PipelineConfig::from_yaml_file(first_yaml)?;
        println!(
            "OK  config {:?} (pipeline='{}', tz='{}')",
            first_yaml, cfg.pipeline_name, cfg.timezone
        );
        CompiledDialect::compile(&cfg, first_yaml.parent())?
    } else {
        default_inspection_dialect()
    };

    let mut failures = 0usize;
    for hl7_path in &hl7_files {
        let raw = std::fs::read(hl7_path)?;
        let parsed = parse_hl7_bytes(&raw)?;
        let compiled = dialect.compile_message(&parsed)?;
        if compiled.message_type == "ORM^O01" && compiled.zpa.is_some() && compiled.insurance.is_some()
        {
            let pas = emit_davinci_pas_submit_bundle(&compiled, &dialect)?;
            println!(
                "OK  {:?} -> Da Vinci PAS Claim/$submit Bundle ({} entries)",
                hl7_path,
                pas["entry"].as_array().map(|a| a.len()).unwrap_or(0)
            );
        } else {
            let bundle = emit_us_core_transaction_bundle(&compiled, &dialect);
            let report = validate_us_core_610(&bundle);
            if report.valid {
                println!(
                    "OK  {:?} -> US Core 6.1.0 transaction Bundle ({} entries)",
                    hl7_path,
                    bundle["entry"].as_array().map(|a| a.len()).unwrap_or(0)
                );
            } else {
                failures += 1;
                eprintln!("FAIL {:?}: {:?}", hl7_path, report.errors);
            }
        }
    }

    if failures > 0 {
        bail!("{} fixture(s) failed validation", failures);
    }
    println!("All {} fixture(s) passed.", hl7_files.len());
    Ok(())
}

fn run_inspect(message_path: PathBuf, config_path: Option<PathBuf>) -> Result<()> {
    let raw = std::fs::read(&message_path)?;
    let parsed = parse_hl7_bytes(&raw)?;
    let dialect = load_or_default_dialect(config_path.as_deref())?;
    let compiled = dialect.compile_message(&parsed)?;

    let summary = serde_json::json!({
        "message_type": parsed.message_type_code(),
        "control_id": parsed.msh_10,
        "processing_id_msh11": parsed.msh_11,
        "charset_msh18": parsed.msh_18,
        "delimiters": {
            "field": parsed.delimiters.field.to_string(),
            "component": parsed.delimiters.component.to_string(),
            "repetition": parsed.delimiters.repetition.to_string(),
            "escape": parsed.delimiters.escape.to_string(),
            "subcomponent": parsed.delimiters.subcomponent.to_string()
        },
        "idempotency_sha256": parsed.idempotency_hash(),
        "segment_count": parsed.segments.len(),
        "segments": parsed.segments.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        "compiled": compiled
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn run_validate(us_core: String, config_path: Option<PathBuf>, message_path: PathBuf) -> Result<()> {
    if us_core != "6.1.0" {
        bail!("Unsupported --us-core version '{}' (supported: 6.1.0)", us_core);
    }
    let raw = std::fs::read(&message_path)?;
    let parsed = parse_hl7_bytes(&raw)?;
    let dialect = load_or_default_dialect(config_path.as_deref())?;
    let compiled = dialect.compile_message(&parsed)?;
    let bundle = emit_us_core_transaction_bundle(&compiled, &dialect);
    let report = validate_us_core_610(&bundle);
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !report.valid {
        bail!("US Core 6.1.0 validation failed");
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { config } => run_daemon(config).await,
        Commands::Check { fixtures } => run_check(fixtures),
        Commands::ImportMirth { channel_xml, out } => {
            let pipeline = import_mirth_file(&channel_xml, &out)?;
            println!(
                "Imported Mirth Connect channel '{}' -> {:?} (MLLP {}, {} HL7 filter(s))",
                pipeline.pipeline_name,
                out,
                pipeline.mllp.bind_addr,
                pipeline.dialect.allowed_message_types.len()
            );
            Ok(())
        }
        Commands::Inspect { message, config } => run_inspect(message, config),
        Commands::Validate {
            us_core,
            config,
            message,
        } => run_validate(us_core, config, message),
    }
}
