use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;

const WAL_MAGIC: &[u8; 4] = b"HL7W";
const RECORD_PUT: u8 = 0x01;
const RECORD_DELETE: u8 = 0x02;
const NONCE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum WalError {
    #[error("Missing HL7PIPE_WAL_KEY_B64 environment variable")]
    MissingKeyEnv,
    #[error("Invalid HL7PIPE_WAL_KEY_B64 key (must decode to 32 bytes for AES-256-GCM)")]
    InvalidKey,
    #[error("WAL disk ceiling exceeded ({current_bytes} / {max_bytes} bytes) — triggering MLLP AE backpressure")]
    DiskCeilingExceeded { current_bytes: u64, max_bytes: u64 },
    #[error("AEAD encryption/decryption failure")]
    CryptoFailure,
    #[error("Corrupt WAL framing at offset {0}")]
    CorruptFrame(u64),
    #[error("Serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct WalConfig {
    pub wal_path: PathBuf,
    pub dlq_path: PathBuf,
    pub max_disk_bytes: u64,
    pub alert_webhook_url: Option<String>,
    pub pipeline_name: String,
}

impl WalConfig {
    pub fn from_mb(
        wal_path: PathBuf,
        dlq_path: PathBuf,
        max_disk_mb: u64,
        alert_webhook_url: Option<String>,
        pipeline_name: String,
    ) -> Self {
        Self {
            wal_path,
            dlq_path,
            max_disk_bytes: max_disk_mb.saturating_mul(1024 * 1024),
            alert_webhook_url,
            pipeline_name,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalRecord {
    pub id: String,
    pub message_hash: String,
    pub received_at: DateTime<Utc>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DlqEntry {
    pub record: WalRecord,
    pub http_status: u16,
    pub error_code: String,
    pub dead_lettered_at: DateTime<Utc>,
}

/// Strictly PHI-free operational webhook alert payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ZeroPhiAlert {
    pub pipeline_name: String,
    pub event: String,
    pub message_hash: String,
    pub http_status: Option<u16>,
    pub error_code: String,
    pub timestamp: DateTime<Utc>,
}

pub struct EncryptedWal {
    config: WalConfig,
    key: [u8; 32],
    lock: Mutex<()>,
}

impl EncryptedWal {
    pub fn from_env(config: WalConfig) -> Result<Self, WalError> {
        let b64 = std::env::var("HL7PIPE_WAL_KEY_B64").map_err(|_| WalError::MissingKeyEnv)?;
        let decoded = B64.decode(b64.trim()).map_err(|_| WalError::InvalidKey)?;
        let key: [u8; 32] = decoded.try_into().map_err(|_| WalError::InvalidKey)?;
        Self::new(config, key)
    }

    pub fn new(config: WalConfig, key: [u8; 32]) -> Result<Self, WalError> {
        if let Some(parent) = config.wal_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        if let Some(parent) = config.dlq_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        Ok(Self {
            config,
            key,
            lock: Mutex::new(()),
        })
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(&self.key).expect("32-byte AES-256 key is always valid")
    }

    fn encrypt_frame(&self, record_type: u8, plaintext: &[u8]) -> Result<Vec<u8>, WalError> {
        let cipher = self.cipher();
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext)
            .map_err(|_| WalError::CryptoFailure)?;

        let mut frame = Vec::with_capacity(4 + 1 + NONCE_LEN + 4 + ciphertext.len());
        frame.extend_from_slice(WAL_MAGIC);
        frame.push(record_type);
        frame.extend_from_slice(&nonce_bytes);
        frame.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
        frame.extend_from_slice(&ciphertext);
        Ok(frame)
    }

    fn decrypt_frames(&self, path: &Path) -> Result<Vec<(u8, Vec<u8>)>, WalError> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let mut file = File::open(path)?;
        let file_len = file.metadata()?.len();
        let mut results = Vec::new();
        let cipher = self.cipher();

        let mut offset = 0u64;
        while offset < file_len {
            let mut header = [0u8; 4 + 1 + NONCE_LEN + 4];
            if file.read_exact(&mut header).is_err() {
                break;
            }
            if &header[0..4] != WAL_MAGIC {
                return Err(WalError::CorruptFrame(offset));
            }
            let record_type = header[4];
            let nonce = Nonce::from_slice(&header[5..5 + NONCE_LEN]);
            let ct_len = u32::from_be_bytes([
                header[17], header[18], header[19], header[20],
            ]) as usize;

            let mut ciphertext = vec![0u8; ct_len];
            if file.read_exact(&mut ciphertext).is_err() {
                break;
            }
            let plaintext = cipher
                .decrypt(nonce, ciphertext.as_ref())
                .map_err(|_| WalError::CryptoFailure)?;
            results.push((record_type, plaintext));
            offset += (header.len() + ct_len) as u64;
        }
        Ok(results)
    }

    pub fn current_disk_bytes(&self) -> Result<u64, WalError> {
        let wal_sz = std::fs::metadata(&self.config.wal_path)
            .map(|m| m.len())
            .unwrap_or(0);
        let dlq_sz = std::fs::metadata(&self.config.dlq_path)
            .map(|m| m.len())
            .unwrap_or(0);
        Ok(wal_sz + dlq_sz)
    }

    /// Encrypts and appends a record to the WAL, enforcing `fdatasync()` (`sync_data`) BEFORE returning.
    pub fn append_and_sync(&self, record: &WalRecord) -> Result<(), WalError> {
        let _guard = self.lock.lock().expect("WAL lock poisoned");
        let plaintext = serde_json::to_vec(record)?;
        let frame = self.encrypt_frame(RECORD_PUT, &plaintext)?;

        let current_bytes = self.current_disk_bytes()?;
        if current_bytes + frame.len() as u64 > self.config.max_disk_bytes {
            return Err(WalError::DiskCeilingExceeded {
                current_bytes,
                max_bytes: self.config.max_disk_bytes,
            });
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.wal_path)?;
        file.write_all(&frame)?;
        file.flush()?;
        file.sync_data()?;
        Ok(())
    }

    /// Marks a WAL record as delivered (2xx confirmation) via an encrypted DELETE tombstone + fdatasync,
    /// compacting the WAL when all records are cleared.
    pub fn acknowledge_delivery(&self, record_id: &str) -> Result<(), WalError> {
        let _guard = self.lock.lock().expect("WAL lock poisoned");
        let frame = self.encrypt_frame(RECORD_DELETE, record_id.as_bytes())?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.wal_path)?;
        file.write_all(&frame)?;
        file.flush()?;
        file.sync_data()?;

        let pending = self.recover_pending_unlocked()?;
        if pending.is_empty() {
            let mut trunc = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.config.wal_path)?;
            trunc.seek(SeekFrom::Start(0))?;
            trunc.sync_data()?;
        }
        Ok(())
    }

    fn recover_pending_unlocked(&self) -> Result<Vec<WalRecord>, WalError> {
        let frames = self.decrypt_frames(&self.config.wal_path)?;
        let mut order: Vec<String> = Vec::new();
        let mut records: HashMap<String, WalRecord> = HashMap::new();
        let mut deleted: HashSet<String> = HashSet::new();

        for (rtype, plaintext) in frames {
            match rtype {
                RECORD_PUT => {
                    let rec: WalRecord = serde_json::from_slice(&plaintext)?;
                    if !records.contains_key(&rec.id) {
                        order.push(rec.id.clone());
                    }
                    deleted.remove(&rec.id);
                    records.insert(rec.id.clone(), rec);
                }
                RECORD_DELETE => {
                    let id = String::from_utf8_lossy(&plaintext).into_owned();
                    deleted.insert(id.clone());
                    records.remove(&id);
                }
                _ => {}
            }
        }

        let mut pending = Vec::new();
        for id in order {
            if !deleted.contains(&id) {
                if let Some(rec) = records.remove(&id) {
                    pending.push(rec);
                }
            }
        }
        Ok(pending)
    }

    /// Crash recovery: replays the encrypted WAL and returns all unconfirmed records in FIFO order.
    pub fn recover_pending(&self) -> Result<Vec<WalRecord>, WalError> {
        let _guard = self.lock.lock().expect("WAL lock poisoned");
        self.recover_pending_unlocked()
    }

    /// Routes a permanent 400/422 error record to `dlq.enc` (AES-256-GCM encrypted), removes it from
    /// active WAL replay, and returns a strictly zero-PHI webhook alert payload.
    pub fn route_to_dlq(
        &self,
        record: &WalRecord,
        http_status: u16,
        error_code: &str,
    ) -> Result<ZeroPhiAlert, WalError> {
        let _guard = self.lock.lock().expect("WAL lock poisoned");
        let dlq_entry = DlqEntry {
            record: record.clone(),
            http_status,
            error_code: error_code.to_string(),
            dead_lettered_at: Utc::now(),
        };
        let plaintext = serde_json::to_vec(&dlq_entry)?;
        let frame = self.encrypt_frame(RECORD_PUT, &plaintext)?;

        let mut dlq_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.dlq_path)?;
        dlq_file.write_all(&frame)?;
        dlq_file.flush()?;
        dlq_file.sync_data()?;

        let del_frame = self.encrypt_frame(RECORD_DELETE, record.id.as_bytes())?;
        let mut wal_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.wal_path)?;
        wal_file.write_all(&del_frame)?;
        wal_file.flush()?;
        wal_file.sync_data()?;

        Ok(ZeroPhiAlert {
            pipeline_name: self.config.pipeline_name.clone(),
            event: "dlq_permanent_failure".to_string(),
            message_hash: record.message_hash.clone(),
            http_status: Some(http_status),
            error_code: error_code.to_string(),
            timestamp: Utc::now(),
        })
    }

    /// Reads and decrypts all entries currently stored in `dlq.enc`.
    pub fn read_dlq_records(&self) -> Result<Vec<(WalRecord, u16, String)>, WalError> {
        let _guard = self.lock.lock().expect("WAL lock poisoned");
        let frames = self.decrypt_frames(&self.config.dlq_path)?;
        let mut out = Vec::new();
        for (_rtype, plaintext) in frames {
            let entry: DlqEntry = serde_json::from_slice(&plaintext)?;
            out.push((entry.record, entry.http_status, entry.error_code));
        }
        Ok(out)
    }

    /// Asynchronously fires the zero-PHI webhook alert if `alert_webhook_url` is configured.
    pub async fn dispatch_zero_phi_alert(
        &self,
        client: &reqwest::Client,
        alert: &ZeroPhiAlert,
    ) -> Result<(), reqwest::Error> {
        if let Some(url) = &self.config.alert_webhook_url {
            let _ = client.post(url).json(alert).send().await?;
        }
        Ok(())
    }
}
