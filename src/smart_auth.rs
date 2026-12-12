use chrono::{DateTime, Datelike, Timelike, Utc, Weekday};
use chrono_tz::Tz;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SmartAuthError {
    #[error("Unsupported JWT algorithm '{0}' (supported: RS384, ES384)")]
    UnsupportedAlgorithm(String),
    #[error("JWT signing error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("SMART discovery failed: {0}")]
    Discovery(String),
    #[error("Token exchange failed with HTTP {status}: {body}")]
    TokenExchange { status: u16, body: String },
    #[error("Exhausted retries after {attempts} attempts")]
    RetriesExhausted { attempts: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtSigningAlgorithm {
    RS384,
    ES384,
}

impl JwtSigningAlgorithm {
    pub fn parse(s: &str) -> Result<Self, SmartAuthError> {
        match s.trim().to_ascii_uppercase().as_str() {
            "RS384" => Ok(Self::RS384),
            "ES384" => Ok(Self::ES384),
            other => Err(SmartAuthError::UnsupportedAlgorithm(other.to_string())),
        }
    }

    fn to_jwt_alg(self) -> Algorithm {
        match self {
            Self::RS384 => Algorithm::RS384,
            Self::ES384 => Algorithm::ES384,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SmartAuthConfig {
    pub fhir_base_url: String,
    pub token_endpoint_override: Option<String>,
    pub client_id: String,
    pub scope: String,
    pub algorithm: JwtSigningAlgorithm,
    pub private_key_pem: String,
    pub kid: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClientAssertionClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub iat: i64,
    pub exp: i64,
    pub jti: String,
}

#[derive(Debug, Deserialize)]
struct SmartConfiguration {
    token_endpoint: String,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: i64,
}

fn default_expires_in() -> i64 {
    300
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryOutcome {
    Accepted { status: u16, body: Value },
    PermanentRejection { status: u16, error_code: String },
    TransientFailure { status: u16 },
}

/// Parses HTTP `Retry-After` header (delta-seconds or RFC 2822 HTTP-date).
pub fn parse_retry_after(header_value: &str, now: DateTime<Utc>) -> Option<Duration> {
    let trimmed = header_value.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(secs.min(600)));
    }
    if let Ok(dt) = DateTime::parse_from_rfc2822(trimmed) {
        let delta = dt.with_timezone(&Utc) - now;
        if delta.num_seconds() > 0 {
            return Some(Duration::from_secs((delta.num_seconds() as u64).min(600)));
        }
    }
    None
}

pub struct SmartBackendClient {
    config: SmartAuthConfig,
    http: reqwest::Client,
    discovered_token_endpoint: RwLock<Option<String>>,
    cached_token: RwLock<Option<CachedToken>>,
}

impl SmartBackendClient {
    pub fn new(config: SmartAuthConfig) -> Result<Self, SmartAuthError> {
        let http = reqwest::Client::builder()
            .use_rustls_tls()
            .http2_prior_knowledge()
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .timeout(Duration::from_secs(30))
            .build()
            .or_else(|_| {
                // Fallback to ALPN-negotiated TLS 1.3 + HTTP/2 if peer requires ALPN
                reqwest::Client::builder()
                    .use_rustls_tls()
                    .min_tls_version(reqwest::tls::Version::TLS_1_3)
                    .timeout(Duration::from_secs(30))
                    .build()
            })?;

        Ok(Self {
            config,
            http,
            discovered_token_endpoint: RwLock::new(None),
            cached_token: RwLock::new(None),
        })
    }

    pub fn http_client(&self) -> &reqwest::Client {
        &self.http
    }

    /// SMART Backend Services 2.2.0 discovery via `/.well-known/smart-configuration`.
    pub async fn discover_token_endpoint(&self) -> Result<String, SmartAuthError> {
        if let Some(override_url) = &self.config.token_endpoint_override {
            return Ok(override_url.clone());
        }
        if let Some(cached) = self.discovered_token_endpoint.read().await.as_ref() {
            return Ok(cached.clone());
        }

        let well_known = format!(
            "{}/.well-known/smart-configuration",
            self.config.fhir_base_url.trim_end_matches('/')
        );
        let resp = self.http.get(&well_known).send().await?;
        if !resp.status().is_success() {
            return Err(SmartAuthError::Discovery(format!(
                "GET {} returned HTTP {}",
                well_known,
                resp.status()
            )));
        }
        let cfg: SmartConfiguration = resp.json().await?;
        let mut guard = self.discovered_token_endpoint.write().await;
        *guard = Some(cfg.token_endpoint.clone());
        Ok(cfg.token_endpoint)
    }

    /// Generates a one-time RS384/ES384 `private_key_jwt` assertion with `exp <= 5m` and unique `jti`.
    pub fn build_client_assertion(&self, token_endpoint: &str) -> Result<String, SmartAuthError> {
        let now = Utc::now().timestamp();
        let claims = ClientAssertionClaims {
            iss: self.config.client_id.clone(),
            sub: self.config.client_id.clone(),
            aud: token_endpoint.to_string(),
            iat: now,
            exp: now + 300, // SMART Backend Services 2.2.0: strictly <= 5 minutes
            jti: Uuid::new_v4().to_string(),
        };

        let mut header = Header::new(self.config.algorithm.to_jwt_alg());
        header.typ = Some("JWT".to_string());
        header.kid = self.config.kid.clone();

        let encoding_key = match self.config.algorithm {
            JwtSigningAlgorithm::RS384 => {
                EncodingKey::from_rsa_pem(self.config.private_key_pem.as_bytes())?
            }
            JwtSigningAlgorithm::ES384 => {
                EncodingKey::from_ec_pem(self.config.private_key_pem.as_bytes())?
            }
        };

        let token = encode(&header, &claims, &encoding_key)?;
        Ok(token)
    }

    /// Returns a cached in-memory bearer token, rotating proactively 60s before expiry.
    pub async fn get_bearer_token(&self) -> Result<String, SmartAuthError> {
        {
            let guard = self.cached_token.read().await;
            if let Some(tok) = guard.as_ref() {
                if tok.expires_at - chrono::Duration::seconds(60) > Utc::now() {
                    return Ok(tok.access_token.clone());
                }
            }
        }

        let token_endpoint = self.discover_token_endpoint().await?;
        let assertion = self.build_client_assertion(&token_endpoint)?;

        let form = [
            ("grant_type", "client_credentials"),
            ("scope", self.config.scope.as_str()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
        ];

        let resp = self.http.post(&token_endpoint).form(&form).send().await?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(SmartAuthError::TokenExchange {
                status: status.as_u16(),
                body,
            });
        }
        let tr: TokenResponse = resp.json().await?;
        let expires_at = Utc::now() + chrono::Duration::seconds(tr.expires_in.max(60));
        let mut guard = self.cached_token.write().await;
        *guard = Some(CachedToken {
            access_token: tr.access_token.clone(),
            expires_at,
        });
        Ok(tr.access_token)
    }

    /// Delivers a FHIR Bundle over HTTP/2 TLS 1.3 honoring `429 Retry-After` and classifying 2xx/400/422/5xx.
    pub async fn deliver_bundle(
        &self,
        url: &str,
        bundle: &Value,
        max_attempts: u32,
    ) -> Result<DeliveryOutcome, SmartAuthError> {
        let mut attempt = 0u32;
        while attempt < max_attempts {
            attempt += 1;
            let bearer = self.get_bearer_token().await?;
            let resp = self
                .http
                .post(url)
                .bearer_auth(&bearer)
                .header("Content-Type", "application/fhir+json")
                .header("Accept", "application/fhir+json")
                .json(bundle)
                .send()
                .await?;

            let status = resp.status().as_u16();
            if (200..300).contains(&status) {
                let body: Value = resp.json().await.unwrap_or(Value::Null);
                return Ok(DeliveryOutcome::Accepted { status, body });
            }
            if status == 400 || status == 422 {
                // Permanent schema/validation error — route to dlq.enc, never log PHI body
                return Ok(DeliveryOutcome::PermanentRejection {
                    status,
                    error_code: format!("FHIR_HTTP_{}", status),
                });
            }
            if status == 401 {
                // Clear cached token and retry immediately once
                *self.cached_token.write().await = None;
                continue;
            }
            if status == 429 {
                let wait = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| parse_retry_after(s, Utc::now()))
                    .unwrap_or_else(|| Duration::from_secs(2u64.pow(attempt.min(5))));
                tokio::time::sleep(wait).await;
                continue;
            }
            if status >= 500 {
                let backoff = Duration::from_secs(2u64.pow(attempt.min(5)));
                tokio::time::sleep(backoff).await;
                continue;
            }
            return Ok(DeliveryOutcome::TransientFailure { status });
        }
        Err(SmartAuthError::RetriesExhausted {
            attempts: max_attempts,
        })
    }
}

/// Strictly PHI-free Prometheus metrics collector.
#[derive(Default)]
pub struct PrometheusMetrics {
    pub messages_received: AtomicU64,
    pub ack_aa: AtomicU64,
    pub ack_ae: AtomicU64,
    pub ack_ar: AtomicU64,
    pub duplicates_suppressed: AtomicU64,
    pub fhir_2xx: AtomicU64,
    pub fhir_4xx_dlq: AtomicU64,
    pub fhir_5xx_retry: AtomicU64,
    pub unmapped_obx: AtomicU64,
    pub wal_bytes_used: AtomicU64,
    pub last_message_epoch_sec: AtomicI64,
}

impl PrometheusMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record_message_received(&self) {
        self.messages_received.fetch_add(1, Ordering::Relaxed);
        self.last_message_epoch_sec
            .store(Utc::now().timestamp(), Ordering::Relaxed);
    }

    /// Renders strictly PHI-free Prometheus text exposition format.
    pub fn render_prometheus(&self, pipeline_name: &str) -> String {
        format!(
            concat!(
                "# HELP hl7pipe_messages_received_total Total HL7v2 MLLP messages received\n",
                "# TYPE hl7pipe_messages_received_total counter\n",
                "hl7pipe_messages_received_total{{pipeline=\"{p}\"}} {recv}\n",
                "# HELP hl7pipe_acks_sent_total Total MLLP ACKs returned by code\n",
                "# TYPE hl7pipe_acks_sent_total counter\n",
                "hl7pipe_acks_sent_total{{pipeline=\"{p}\",code=\"AA\"}} {aa}\n",
                "hl7pipe_acks_sent_total{{pipeline=\"{p}\",code=\"AE\"}} {ae}\n",
                "hl7pipe_acks_sent_total{{pipeline=\"{p}\",code=\"AR\"}} {ar}\n",
                "# HELP hl7pipe_duplicates_suppressed_total Idempotent 72h duplicates suppressed\n",
                "# TYPE hl7pipe_duplicates_suppressed_total counter\n",
                "hl7pipe_duplicates_suppressed_total{{pipeline=\"{p}\"}} {dup}\n",
                "# HELP hl7pipe_fhir_deliveries_total FHIR R4 HTTP/2 delivery outcomes\n",
                "# TYPE hl7pipe_fhir_deliveries_total counter\n",
                "hl7pipe_fhir_deliveries_total{{pipeline=\"{p}\",class=\"2xx\"}} {f2}\n",
                "hl7pipe_fhir_deliveries_total{{pipeline=\"{p}\",class=\"4xx_dlq\"}} {f4}\n",
                "hl7pipe_fhir_deliveries_total{{pipeline=\"{p}\",class=\"5xx_retry\"}} {f5}\n",
                "# HELP hl7pipe_unmapped_obx_total Unmapped OBX-3 local codes encountered\n",
                "# TYPE hl7pipe_unmapped_obx_total counter\n",
                "hl7pipe_unmapped_obx_total{{pipeline=\"{p}\"}} {unmapped}\n",
                "# HELP hl7pipe_wal_bytes_used Encrypted local WAL bytes currently on disk\n",
                "# TYPE hl7pipe_wal_bytes_used gauge\n",
                "hl7pipe_wal_bytes_used{{pipeline=\"{p}\"}} {wal}\n",
                "# HELP hl7pipe_last_message_timestamp_seconds Unix epoch of last received HL7 message\n",
                "# TYPE hl7pipe_last_message_timestamp_seconds gauge\n",
                "hl7pipe_last_message_timestamp_seconds{{pipeline=\"{p}\"}} {last}\n"
            ),
            p = pipeline_name,
            recv = self.messages_received.load(Ordering::Relaxed),
            aa = self.ack_aa.load(Ordering::Relaxed),
            ae = self.ack_ae.load(Ordering::Relaxed),
            ar = self.ack_ar.load(Ordering::Relaxed),
            dup = self.duplicates_suppressed.load(Ordering::Relaxed),
            f2 = self.fhir_2xx.load(Ordering::Relaxed),
            f4 = self.fhir_4xx_dlq.load(Ordering::Relaxed),
            f5 = self.fhir_5xx_retry.load(Ordering::Relaxed),
            unmapped = self.unmapped_obx.load(Ordering::Relaxed),
            wal = self.wal_bytes_used.load(Ordering::Relaxed),
            last = self.last_message_epoch_sec.load(Ordering::Relaxed),
        )
    }
}

/// Business-hours silence watchdog detecting silent upstream MLLP feed outages without exposing PHI.
#[derive(Debug, Clone)]
pub struct SilenceWatchdog {
    pub timezone: Tz,
    pub start_hour: u32,
    pub end_hour: u32,
    pub max_silence_minutes: u64,
    pub weekdays_only: bool,
}

impl SilenceWatchdog {
    pub fn is_silent_outage(&self, now_utc: DateTime<Utc>, last_message_utc: DateTime<Utc>) -> bool {
        let local = now_utc.with_timezone(&self.timezone);
        if self.weekdays_only && matches!(local.weekday(), Weekday::Sat | Weekday::Sun) {
            return false;
        }
        let hour = local.hour();
        if hour < self.start_hour || hour >= self.end_hour {
            return false;
        }
        let elapsed_secs = (now_utc - last_message_utc).num_seconds();
        elapsed_secs >= (self.max_silence_minutes * 60) as i64
    }
}
