use bytes::{Buf, Bytes, BytesMut};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub const MLLP_START: u8 = 0x0B;
pub const MLLP_END_1: u8 = 0x1C;
pub const MLLP_END_2: u8 = 0x0D;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 15 * 1024 * 1024; // 15 MiB

#[derive(Debug, Error)]
pub enum MllpError {
    #[error("MLLP frame exceeded max size ceiling of {0} bytes")]
    FrameTooLarge(usize),
    #[error("MLLP idle timeout after {0}s")]
    IdleTimeout(u64),
    #[error("MLLP frame read timeout after {0}s")]
    FrameTimeout(u64),
    #[error("MLLP ACK write timeout after {0}s")]
    AckWriteTimeout(u64),
    #[error("Invalid MLLP framing: {0}")]
    InvalidFraming(String),
    #[error("Invalid HL7v2 message: {0}")]
    InvalidHl7(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct MllpTimers {
    pub idle_sec: u64,
    pub frame_sec: u64,
    pub ack_write_sec: u64,
}

impl Default for MllpTimers {
    fn default() -> Self {
        Self {
            idle_sec: 300,
            frame_sec: 30,
            ack_write_sec: 10,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MllpConfig {
    pub bind_addr: String,
    pub max_frame_bytes: usize,
    pub timers: MllpTimers,
    pub production_gate: bool,
    pub dedup_ttl_hours: u64,
    pub dedup_capacity: usize,
}

impl Default for MllpConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:2575".to_string(),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            timers: MllpTimers::default(),
            production_gate: true,
            dedup_ttl_hours: 72,
            dedup_capacity: 100_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckCode {
    AA,
    AE,
    AR,
}

impl AckCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AckCode::AA => "AA",
            AckCode::AE => "AE",
            AckCode::AR => "AR",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delimiters {
    pub field: char,
    pub component: char,
    pub repetition: char,
    pub escape: char,
    pub subcomponent: char,
}

impl Default for Delimiters {
    fn default() -> Self {
        Self {
            field: '|',
            component: '^',
            repetition: '~',
            escape: '\\',
            subcomponent: '&',
        }
    }
}

#[derive(Debug, Clone)]
pub struct Hl7Segment {
    pub name: String,
    pub raw_fields: Vec<String>,
    pub field_sep: char,
}

impl Hl7Segment {
    /// 1-indexed HL7v2 field accessor.
    pub fn field(&self, index: usize) -> &str {
        if self.name == "MSH" {
            if index == 0 {
                return "MSH";
            }
            if index == 1 {
                return match self.field_sep {
                    '|' => "|",
                    '^' => "^",
                    _ => "",
                };
            }
            self.raw_fields
                .get(index - 1)
                .map(|s| s.as_str())
                .unwrap_or("")
        } else {
            self.raw_fields
                .get(index)
                .map(|s| s.as_str())
                .unwrap_or("")
        }
    }

    pub fn component(&self, field_idx: usize, comp_idx: usize, comp_sep: char) -> &str {
        if comp_idx == 0 {
            return "";
        }
        self.field(field_idx)
            .split(comp_sep)
            .nth(comp_idx - 1)
            .unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub struct ParsedHl7Message {
    pub raw_utf8: String,
    pub delimiters: Delimiters,
    pub segments: Vec<Hl7Segment>,
    pub msh_3: String,
    pub msh_4: String,
    pub msh_5: String,
    pub msh_6: String,
    pub msh_7: String,
    pub msh_9: String,
    pub msh_10: String,
    pub msh_11: String,
    pub msh_12: String,
    pub msh_18: String,
}

impl ParsedHl7Message {
    pub fn first_segment(&self, name: &str) -> Option<&Hl7Segment> {
        self.segments.iter().find(|s| s.name == name)
    }

    pub fn all_segments(&self, name: &str) -> Vec<&Hl7Segment> {
        self.segments.iter().filter(|s| s.name == name).collect()
    }

    pub fn message_type_code(&self) -> String {
        let mut parts = self.msh_9.split(self.delimiters.component);
        let msg_code = parts.next().unwrap_or("");
        let trigger = parts.next().unwrap_or("");
        if trigger.is_empty() {
            msg_code.to_string()
        } else {
            format!("{}^{}", msg_code, trigger)
        }
    }

    pub fn idempotency_hash(&self) -> String {
        IdempotencyRing::compute_key(&self.msh_3, &self.msh_4, &self.msh_10)
    }
}

/// Normalizes raw HL7v2 bytes to UTF-8 based on the MSH-18 character set field.
fn decode_with_msh18(raw: &[u8], msh18: &str) -> String {
    let cs = msh18.trim().to_ascii_uppercase();
    if cs.is_empty()
        || cs.contains("UTF-8")
        || cs.contains("UTF8")
        || cs == "ASCII"
        || cs == "UNICODE"
    {
        return String::from_utf8_lossy(raw).into_owned();
    }
    if cs.contains("8859/1") || cs.contains("8859-1") || cs.contains("IR100") || cs == "LATIN1" {
        return raw.iter().map(|&b| b as char).collect();
    }
    if cs.contains("1252") || cs.contains("CP1252") || cs.contains("WINDOWS") {
        return raw
            .iter()
            .map(|&b| match b {
                0x80 => '\u{20AC}',
                0x82 => '\u{201A}',
                0x83 => '\u{0192}',
                0x84 => '\u{201E}',
                0x85 => '\u{2026}',
                0x86 => '\u{2020}',
                0x87 => '\u{2021}',
                0x88 => '\u{02C6}',
                0x89 => '\u{2030}',
                0x8A => '\u{0160}',
                0x8B => '\u{2039}',
                0x8C => '\u{0152}',
                0x8E => '\u{017D}',
                0x91 => '\u{2018}',
                0x92 => '\u{2019}',
                0x93 => '\u{201C}',
                0x94 => '\u{201D}',
                0x95 => '\u{2022}',
                0x96 => '\u{2013}',
                0x97 => '\u{2014}',
                0x98 => '\u{02DC}',
                0x99 => '\u{2122}',
                0x9A => '\u{0161}',
                0x9B => '\u{203A}',
                0x9C => '\u{0153}',
                0x9E => '\u{017E}',
                0x9F => '\u{0178}',
                other => other as char,
            })
            .collect();
    }
    String::from_utf8_lossy(raw).into_owned()
}

/// Parses raw HL7v2 bytes with dynamic MSH-1 / MSH-2 delimiter detection and MSH-18 UTF-8 normalization.
pub fn parse_hl7_bytes(raw: &[u8]) -> Result<ParsedHl7Message, MllpError> {
    let trimmed = raw.strip_prefix(&[MLLP_START]).unwrap_or(raw);
    let trimmed = trimmed
        .strip_suffix(&[MLLP_END_1, MLLP_END_2])
        .unwrap_or(trimmed);

    if trimmed.len() < 8 || &trimmed[0..3] != b"MSH" {
        return Err(MllpError::InvalidHl7(
            "Message must begin with MSH segment and encoding characters".into(),
        ));
    }

    let field_sep = trimmed[3] as char;
    let first_line_end = trimmed
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or(trimmed.len());
    let msh_header_ascii = String::from_utf8_lossy(&trimmed[..first_line_end]);
    let msh_parts: Vec<&str> = msh_header_ascii.split(field_sep).collect();
    if msh_parts.len() < 2 || msh_parts[1].chars().count() < 4 {
        return Err(MllpError::InvalidHl7(
            "MSH-2 encoding characters must contain at least 4 characters".into(),
        ));
    }

    let enc_chars: Vec<char> = msh_parts[1].chars().collect();
    let delimiters = Delimiters {
        field: field_sep,
        component: enc_chars[0],
        repetition: enc_chars[1],
        escape: enc_chars[2],
        subcomponent: enc_chars[3],
    };

    let msh_18_raw = msh_parts.get(17).copied().unwrap_or("").trim().to_string();
    let raw_utf8 = decode_with_msh18(trimmed, &msh_18_raw);

    let mut segments = Vec::new();
    for line in raw_utf8.split(['\r', '\n']) {
        let line = line.trim_matches('\0').trim();
        if line.is_empty() {
            continue;
        }
        let raw_fields: Vec<String> = line.split(delimiters.field).map(|s| s.to_string()).collect();
        if let Some(name) = raw_fields.first() {
            if name.len() == 3 {
                segments.push(Hl7Segment {
                    name: name.clone(),
                    raw_fields,
                    field_sep: delimiters.field,
                });
            }
        }
    }

    let msh = segments
        .first()
        .filter(|s| s.name == "MSH")
        .ok_or_else(|| MllpError::InvalidHl7("Missing MSH segment".into()))?;

    let msh_3 = msh.field(3).to_string();
    let msh_4 = msh.field(4).to_string();
    let msh_5 = msh.field(5).to_string();
    let msh_6 = msh.field(6).to_string();
    let msh_7 = msh.field(7).to_string();
    let msh_9 = msh.field(9).to_string();
    let msh_10 = msh.field(10).to_string();
    let msh_11 = msh
        .field(11)
        .split(delimiters.component)
        .next()
        .unwrap_or("")
        .to_string();
    let msh_12 = msh.field(12).to_string();
    let msh_18 = msh.field(18).to_string();

    Ok(ParsedHl7Message {
        raw_utf8,
        delimiters,
        segments,
        msh_3,
        msh_4,
        msh_5,
        msh_6,
        msh_7,
        msh_9,
        msh_10,
        msh_11,
        msh_12,
        msh_18,
    })
}

/// Builds an HL7v2 ACK payload.
pub fn build_ack_payload(msg: &ParsedHl7Message, code: AckCode, text: &str) -> String {
    let f = msg.delimiters.field;
    let enc = format!(
        "{}{}{}{}",
        msg.delimiters.component,
        msg.delimiters.repetition,
        msg.delimiters.escape,
        msg.delimiters.subcomponent
    );
    let now_ts = Utc::now().format("%Y%m%d%H%M%S");
    let ack_ctrl_id = format!("ACK-{}", msg.msh_10);
    let version = if msg.msh_12.is_empty() {
        "2.5.1"
    } else {
        msg.msh_12.as_str()
    };
    let proc_id = if msg.msh_11.is_empty() {
        "P"
    } else {
        msg.msh_11.as_str()
    };
    let recv_app = if msg.msh_5.is_empty() {
        "HL7PIPE"
    } else {
        msg.msh_5.as_str()
    };
    let recv_fac = if msg.msh_6.is_empty() {
        "LOCAL"
    } else {
        msg.msh_6.as_str()
    };

    format!(
        "MSH{f}{enc}{f}{recv_app}{f}{recv_fac}{f}{send_app}{f}{send_fac}{f}{now_ts}{f}{f}ACK{c}A01{f}{ack_ctrl_id}{f}{proc_id}{f}{version}\rMSA{f}{ack_code}{f}{orig_id}{f}{text}\r",
        f = f,
        enc = enc,
        recv_app = recv_app,
        recv_fac = recv_fac,
        send_app = msg.msh_3,
        send_fac = msg.msh_4,
        now_ts = now_ts,
        c = msg.delimiters.component,
        ack_ctrl_id = ack_ctrl_id,
        proc_id = proc_id,
        version = version,
        ack_code = code.as_str(),
        orig_id = msg.msh_10,
        text = text,
    )
}

pub fn wrap_mllp_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 3);
    out.push(MLLP_START);
    out.extend_from_slice(payload);
    out.push(MLLP_END_1);
    out.push(MLLP_END_2);
    out
}

/// 72-hour bounded SHA-256 `(MSH-3, MSH-4, MSH-10)` idempotency ring.
pub struct IdempotencyRing {
    ttl: ChronoDuration,
    capacity: usize,
    inner: Mutex<RingInner>,
}

struct RingInner {
    order: VecDeque<(String, DateTime<Utc>)>,
    index: HashMap<String, DateTime<Utc>>,
}

impl IdempotencyRing {
    pub fn new(ttl_hours: u64, capacity: usize) -> Self {
        Self {
            ttl: ChronoDuration::hours(ttl_hours as i64),
            capacity: capacity.max(1),
            inner: Mutex::new(RingInner {
                order: VecDeque::with_capacity(capacity.min(4096)),
                index: HashMap::with_capacity(capacity.min(4096)),
            }),
        }
    }

    pub fn compute_key(msh_3: &str, msh_4: &str, msh_10: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(msh_3.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(msh_4.as_bytes());
        hasher.update(b"\x1f");
        hasher.update(msh_10.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn prune_locked(&self, inner: &mut RingInner, now: DateTime<Utc>) {
        while let Some((front_key, ts)) = inner.order.front() {
            if now - *ts > self.ttl {
                let key = front_key.clone();
                let ts_val = *ts;
                inner.order.pop_front();
                if inner.index.get(&key) == Some(&ts_val) {
                    inner.index.remove(&key);
                }
            } else {
                break;
            }
        }
    }

    pub fn contains_at(&self, key: &str, now: DateTime<Utc>) -> bool {
        let mut inner = self.inner.lock().expect("idempotency ring lock poisoned");
        self.prune_locked(&mut inner, now);
        inner
            .index
            .get(key)
            .map(|ts| now - *ts <= self.ttl)
            .unwrap_or(false)
    }

    pub fn contains(&self, key: &str) -> bool {
        self.contains_at(key, Utc::now())
    }

    pub fn record_at(&self, key: String, now: DateTime<Utc>) {
        let mut inner = self.inner.lock().expect("idempotency ring lock poisoned");
        self.prune_locked(&mut inner, now);
        if inner.order.len() >= self.capacity {
            if let Some((evicted_key, evicted_ts)) = inner.order.pop_front() {
                if inner.index.get(&evicted_key) == Some(&evicted_ts) {
                    inner.index.remove(&evicted_key);
                }
            }
        }
        inner.index.insert(key.clone(), now);
        inner.order.push_back((key, now));
    }

    pub fn record(&self, key: String) {
        self.record_at(key, Utc::now());
    }
}

/// Zero-copy MLLP frame reader enforcing `idle_sec`, `frame_sec`, and `max_frame_bytes` (default 15 MiB).
pub async fn read_mllp_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut BytesMut,
    max_frame_bytes: usize,
    timers: &MllpTimers,
) -> Result<Option<Bytes>, MllpError> {
    let idle_dur = Duration::from_secs(timers.idle_sec);
    let frame_dur = Duration::from_secs(timers.frame_sec);

    loop {
        if let Some(start_pos) = buf.iter().position(|&b| b == MLLP_START) {
            buf.advance(start_pos + 1);
            break;
        }
        buf.clear();
        let mut tmp = [0u8; 4096];
        let n = tokio::time::timeout(idle_dur, reader.read(&mut tmp))
            .await
            .map_err(|_| MllpError::IdleTimeout(timers.idle_sec))??;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let deadline = tokio::time::Instant::now() + frame_dur;
    loop {
        if let Some(end_pos) = find_mllp_end(buf) {
            if end_pos > max_frame_bytes {
                return Err(MllpError::FrameTooLarge(max_frame_bytes));
            }
            let frame = buf.split_to(end_pos).freeze();
            buf.advance(2);
            return Ok(Some(frame));
        }

        if buf.len() > max_frame_bytes + 2 {
            return Err(MllpError::FrameTooLarge(max_frame_bytes));
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(MllpError::FrameTimeout(timers.frame_sec));
        }

        let mut tmp = [0u8; 8192];
        let n = tokio::time::timeout(remaining, reader.read(&mut tmp))
            .await
            .map_err(|_| MllpError::FrameTimeout(timers.frame_sec))??;
        if n == 0 {
            return Err(MllpError::InvalidFraming(
                "Connection closed before MLLP end sequence 0x1C 0x0D".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn find_mllp_end(buf: &[u8]) -> Option<usize> {
    buf.windows(2)
        .position(|w| w[0] == MLLP_END_1 && w[1] == MLLP_END_2)
}

pub async fn write_mllp_ack<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ack_payload: &str,
    ack_write_sec: u64,
) -> Result<(), MllpError> {
    let framed = wrap_mllp_frame(ack_payload.as_bytes());
    let dur = Duration::from_secs(ack_write_sec);
    tokio::time::timeout(dur, async {
        writer.write_all(&framed).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| MllpError::AckWriteTimeout(ack_write_sec))??;
    Ok(())
}

/// Evaluates Stage 1 MLLP gates (MSH-11 production gate + 72h deduplication) and dispatches to handler.
pub async fn handle_mllp_connection<S, F, Fut>(
    mut stream: S,
    config: Arc<MllpConfig>,
    dedup: Arc<IdempotencyRing>,
    handler: Arc<F>,
) -> Result<(), MllpError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: Fn(ParsedHl7Message, Bytes) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = (AckCode, String)> + Send,
{
    let mut buf = BytesMut::with_capacity(8192);
    while let Some(frame) =
        read_mllp_frame(&mut stream, &mut buf, config.max_frame_bytes, &config.timers).await?
    {
        let parsed = match parse_hl7_bytes(&frame) {
            Ok(msg) => msg,
            Err(e) => {
                let fallback_ack = format!(
                    "MSH|^~\\&|HL7PIPE|LOCAL|UNKNOWN|UNKNOWN|{}||ACK^A01|ERR-0|P|2.5.1\rMSA|AR|0|{}\r",
                    Utc::now().format("%Y%m%d%H%M%S"),
                    e
                );
                let _ = write_mllp_ack(&mut stream, &fallback_ack, config.timers.ack_write_sec).await;
                continue;
            }
        };

        // Gate 1: MSH-11 == P production gate
        if config.production_gate && parsed.msh_11 != "P" {
            let reason = format!(
                "Production gate rejected MSH-11='{}' (expected 'P')",
                parsed.msh_11
            );
            let ack = build_ack_payload(&parsed, AckCode::AR, &reason);
            write_mllp_ack(&mut stream, &ack, config.timers.ack_write_sec).await?;
            continue;
        }

        // Gate 2: 72-hour (MSH-3, MSH-4, MSH-10) SHA-256 idempotency ring
        let key = parsed.idempotency_hash();
        if dedup.contains(&key) {
            let ack = build_ack_payload(&parsed, AckCode::AA, "Duplicate suppressed (idempotent)");
            write_mllp_ack(&mut stream, &ack, config.timers.ack_write_sec).await?;
            continue;
        }

        // Hand off to Stage 2+ (WAL fsync-before-AA + compiler/delivery)
        let (ack_code, ack_text) = handler(parsed.clone(), frame).await;

        if ack_code == AckCode::AA {
            dedup.record(key);
        }

        let ack = build_ack_payload(&parsed, ack_code, &ack_text);
        write_mllp_ack(&mut stream, &ack, config.timers.ack_write_sec).await?;
    }
    Ok(())
}

/// Runs the TCP MLLP listener until a shutdown signal is received.
pub async fn serve_mllp<F, Fut>(
    listener: TcpListener,
    config: Arc<MllpConfig>,
    dedup: Arc<IdempotencyRing>,
    handler: Arc<F>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), MllpError>
where
    F: Fn(ParsedHl7Message, Bytes) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = (AckCode, String)> + Send + 'static,
{
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _peer) = accepted?;
                let _ = stream.set_nodelay(true);
                let cfg = Arc::clone(&config);
                let ring = Arc::clone(&dedup);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let _ = handle_mllp_connection(stream, cfg, ring, h).await;
                });
            }
        }
    }
    Ok(())
}
