//! Transparent client-side compression and storage envelopes.
//!
//! Byte-for-byte parity with `omnigent/db/compression.py`,
//! `omnigent/db/bounded_binary.py`, and `omnigent/db/envelope.py`.
//!
//! Framed layout:
//! - Byte 0: `0x00` NUL sentinel distinguishing framed payloads from legacy unframed UTF-8 text.
//! - Byte 1: codec ID (`0x00` raw for `< 64` UTF-8 bytes, `0x01` zstd level 19 for `>= 64` bytes,
//!   `0x02` encrypted envelope `[u32_be config_len][config_json][ciphertext]`).

use std::collections::BTreeMap;
use std::io::Read;

use rusqlite::types::ValueRef;

use crate::error::{DbError, Result};

/// Leading byte marking a framed (post-migration) value.
pub const SENTINEL: u8 = 0x00;

/// Codec ID for uncompressed framed payloads (`< MIN_COMPRESS_BYTES`).
pub const CODEC_RAW: u8 = 0x00;

/// Codec ID for zstd-compressed payloads (`>= MIN_COMPRESS_BYTES`).
pub const CODEC_ZSTD: u8 = 0x01;

/// Codec ID for encrypted payloads (`[u32_be cfg_len][cfg_json][ciphertext]`).
pub const CODEC_ENCRYPTED: u8 = 0x02;

/// Below this UTF-8 byte count, zstd framing overhead outweighs compression gains.
pub const MIN_COMPRESS_BYTES: usize = 64;

/// Default compression level used for opaque text columns.
pub const ZSTD_LEVEL: i32 = 19;

/// Storage envelope format marker (matching `omnigent/db/envelope.py`).
pub const ENVELOPE_FORMAT: u8 = 0x01;
const ENVELOPE_PLAINTEXT: u8 = 0x00;
const ENVELOPE_CIPHERTEXT: u8 = 0x01;

/// Maximum decoded JSON size accepted by storage envelopes (4 MiB).
pub const MAX_ENVELOPE_DECODED_BYTES: usize = 4 * 1024 * 1024;

/// Ciphertext and non-secret configuration needed to decrypt an encrypted text frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedTextPayload {
    /// Deployment-produced ciphertext bytes.
    pub ciphertext: Vec<u8>,
    /// Non-empty map of non-empty string configuration fields (e.g., provider, key_id).
    pub configuration: BTreeMap<String, String>,
}

/// Callback type for decrypting an encrypted text frame.
pub type DecryptFn<'a> = &'a dyn Fn(&EncryptedTextPayload) -> Result<String>;

/// Callback type for encrypting plaintext into an `EncryptedTextPayload`.
pub type EncryptFn<'a> = &'a dyn Fn(&str) -> Result<EncryptedTextPayload>;

fn validate_configuration(config: &BTreeMap<String, String>) -> Result<()> {
    if config.is_empty() || config.iter().any(|(k, v)| k.is_empty() || v.is_empty()) {
        return Err(DbError::Compression(
            "Encrypted text requires non-empty string configuration fields".to_owned(),
        ));
    }
    Ok(())
}

/// Frame `text` for storage using the upstream sentinel + codec format.
pub fn encode(text: Option<&str>) -> Result<Option<Vec<u8>>> {
    match text {
        None => Ok(None),
        Some(t) => encode_str(t).map(Some),
    }
}

/// Frame a non-null `text` value for storage.
pub fn encode_str(text: &str) -> Result<Vec<u8>> {
    let raw = text.as_bytes();
    if raw.len() < MIN_COMPRESS_BYTES {
        let mut out = Vec::with_capacity(2 + raw.len());
        out.push(SENTINEL);
        out.push(CODEC_RAW);
        out.extend_from_slice(raw);
        return Ok(out);
    }

    let packed = zstd::bulk::compress(raw, ZSTD_LEVEL)
        .map_err(|e| DbError::Compression(format!("zstd compression failed: {e}")))?;
    let mut out = Vec::with_capacity(2 + packed.len());
    out.push(SENTINEL);
    out.push(CODEC_ZSTD);
    out.extend_from_slice(&packed);
    Ok(out)
}

/// Encode an encrypted text envelope:
/// `[0x00, 0x02][4-byte big-endian config JSON len][config JSON][ciphertext]`.
pub fn encode_encrypted(payload: &EncryptedTextPayload) -> Result<Vec<u8>> {
    validate_configuration(&payload.configuration)?;
    if payload.ciphertext.is_empty() {
        return Err(DbError::Compression(
            "Encrypted text requires ciphertext".to_owned(),
        ));
    }
    let config_json = serde_json::to_vec(&payload.configuration)?;
    let config_len = u32::try_from(config_json.len())
        .map_err(|_| DbError::Compression("Encrypted configuration too large".to_owned()))?;

    let mut out = Vec::with_capacity(2 + 4 + config_json.len() + payload.ciphertext.len());
    out.push(SENTINEL);
    out.push(CODEC_ENCRYPTED);
    out.extend_from_slice(&config_len.to_be_bytes());
    out.extend_from_slice(&config_json);
    out.extend_from_slice(&payload.ciphertext);
    Ok(out)
}

/// Parse a `0x00 0x02` encrypted text frame into its `EncryptedTextPayload` without decrypting.
pub fn parse_encrypted_envelope(value: &[u8]) -> Result<EncryptedTextPayload> {
    if value.len() < 2 || value[0] != SENTINEL || value[1] != CODEC_ENCRYPTED {
        return Err(DbError::Compression(
            "Invalid encrypted text envelope".to_owned(),
        ));
    }
    let payload = &value[2..];
    if payload.len() < 4 {
        return Err(DbError::Compression(
            "Invalid encrypted text envelope".to_owned(),
        ));
    }
    let config_size = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
    if config_size == 0 || config_size >= payload.len() - 4 {
        return Err(DbError::Compression(
            "Invalid encrypted text envelope".to_owned(),
        ));
    }
    let config_slice = &payload[4..4 + config_size];
    let configuration: BTreeMap<String, String> = serde_json::from_slice(config_slice)
        .map_err(|e| DbError::Compression(format!("Invalid encrypted text envelope: {e}")))?;
    validate_configuration(&configuration)?;
    let ciphertext = payload[4 + config_size..].to_vec();
    Ok(EncryptedTextPayload {
        ciphertext,
        configuration,
    })
}

/// Decode stored bytes (either framed `[0x00, codec, ...]` or legacy unframed UTF-8).
pub fn decode_bytes(
    value: &[u8],
    max_decoded_bytes: Option<usize>,
    decrypt: Option<DecryptFn<'_>>,
) -> Result<String> {
    if value.is_empty() || value[0] != SENTINEL {
        // Legacy unframed UTF-8 bytes (or empty bytes).
        if let Some(limit) = max_decoded_bytes
            && value.len() > limit
        {
            return Err(DbError::Compression(
                "Decoded text exceeds size limit".to_owned(),
            ));
        }
        return String::from_utf8(value.to_vec())
            .map_err(|e| DbError::Compression(format!("Invalid UTF-8 in stored text: {e}")));
    }

    if value.len() < 2 {
        return Err(DbError::Compression(
            "Truncated compression frame".to_owned(),
        ));
    }

    let codec = value[1];
    let payload = &value[2..];

    match codec {
        CODEC_RAW => {
            if let Some(limit) = max_decoded_bytes
                && payload.len() > limit
            {
                return Err(DbError::Compression(
                    "Decoded text exceeds size limit".to_owned(),
                ));
            }
            String::from_utf8(payload.to_vec())
                .map_err(|e| DbError::Compression(format!("Invalid UTF-8 in raw frame: {e}")))
        }
        CODEC_ZSTD => {
            let decoded = decompress_zstd(payload, max_decoded_bytes)?;
            String::from_utf8(decoded)
                .map_err(|e| DbError::Compression(format!("Invalid UTF-8 in zstd frame: {e}")))
        }
        CODEC_ENCRYPTED => {
            let envelope = parse_encrypted_envelope(value)?;
            let decrypt_fn = decrypt.ok_or_else(|| {
                DbError::Compression("Encrypted text requires a configured decryptor".to_owned())
            })?;
            let plaintext = decrypt_fn(&envelope)?;
            if let Some(limit) = max_decoded_bytes
                && plaintext.len() > limit
            {
                return Err(DbError::Compression(
                    "Decoded text exceeds size limit".to_owned(),
                ));
            }
            Ok(plaintext)
        }
        _ => Err(DbError::Compression("Unknown compression codec".to_owned())),
    }
}

fn decompress_zstd(payload: &[u8], max_decoded_bytes: Option<usize>) -> Result<Vec<u8>> {
    match max_decoded_bytes {
        None => zstd::stream::decode_all(payload)
            .map_err(|e| DbError::Compression(format!("zstd decompression failed: {e}"))),
        Some(limit) => {
            // Check frame content size header first if present to fail fast before allocating.
            if let Ok(Some(content_size)) = zstd::zstd_safe::get_frame_content_size(payload)
                && content_size > limit as u64
            {
                return Err(DbError::Compression(
                    "Decoded text exceeds size limit".to_owned(),
                ));
            }
            let decoder = zstd::stream::read::Decoder::new(payload)
                .map_err(|e| DbError::Compression(format!("zstd decoder init failed: {e}")))?;
            let mut out = Vec::new();
            let mut bounded = decoder.take((limit as u64).saturating_add(1));
            bounded
                .read_to_end(&mut out)
                .map_err(|e| DbError::Compression(format!("zstd decompression failed: {e}")))?;
            if out.len() > limit {
                return Err(DbError::Compression(
                    "Decoded text exceeds size limit".to_owned(),
                ));
            }
            Ok(out)
        }
    }
}

/// Decode a legacy unframed string (e.g., returned as SQLite `TEXT`).
pub fn decode_legacy_str(text: &str, max_decoded_bytes: Option<usize>) -> Result<String> {
    if let Some(limit) = max_decoded_bytes
        && (text.chars().count() > limit || text.len() > limit)
    {
        return Err(DbError::Compression(
            "Decoded text exceeds size limit".to_owned(),
        ));
    }
    Ok(text.to_owned())
}

/// Decode a SQLite column value (`NULL`, `TEXT`, or `BLOB`) transparently.
pub fn decode_sqlite_value(
    val: ValueRef<'_>,
    max_decoded_bytes: Option<usize>,
    decrypt: Option<DecryptFn<'_>>,
) -> rusqlite::Result<Option<String>> {
    match val {
        ValueRef::Null => Ok(None),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            decode_legacy_str(s, max_decoded_bytes)
                .map(Some)
                .map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })
        }
        ValueRef::Blob(bytes) => decode_bytes(bytes, max_decoded_bytes, decrypt)
            .map(Some)
            .map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    Box::new(e),
                )
            }),
        other => Err(rusqlite::Error::InvalidColumnType(
            0,
            "compressed_text".to_owned(),
            other.data_type(),
        )),
    }
}

/// Codec configuration matching `omnigent.db.compression.CompressedText`.
#[derive(Debug, Clone, Default)]
pub struct CompressedText {
    /// Optional upper bound on encoded byte length.
    pub max_stored_bytes: Option<usize>,
    /// Optional upper bound on decoded UTF-8 byte length.
    pub max_decoded_bytes: Option<usize>,
}

impl CompressedText {
    /// Create an unbounded `CompressedText` codec.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a `CompressedText` codec enforcing `max_stored_bytes`.
    pub fn with_max_stored_bytes(max_stored_bytes: usize) -> Self {
        Self {
            max_stored_bytes: Some(max_stored_bytes),
            max_decoded_bytes: None,
        }
    }

    /// Encode optional text, enforcing `max_stored_bytes` if configured.
    pub fn encode(&self, text: Option<&str>) -> Result<Option<Vec<u8>>> {
        let encoded = encode(text)?;
        if let (Some(bytes), Some(limit)) = (&encoded, self.max_stored_bytes)
            && bytes.len() > limit
        {
            return Err(DbError::Compression(
                "Compressed text exceeds size limit".to_owned(),
            ));
        }
        Ok(encoded)
    }

    /// Encode using a deployment encryption callback, enforcing `max_stored_bytes`.
    pub fn encode_with_encrypt(
        &self,
        text: Option<&str>,
        encrypt: EncryptFn<'_>,
    ) -> Result<Option<Vec<u8>>> {
        let Some(t) = text else {
            return Ok(None);
        };
        let payload = encrypt(t)?;
        let encoded = encode_encrypted(&payload)?;
        if let Some(limit) = self.max_stored_bytes
            && encoded.len() > limit
        {
            return Err(DbError::Compression(
                "Compressed text exceeds size limit".to_owned(),
            ));
        }
        Ok(Some(encoded))
    }

    /// Decode stored bytes using optional decryption and `max_decoded_bytes`.
    pub fn decode_bytes(&self, bytes: &[u8], decrypt: Option<DecryptFn<'_>>) -> Result<String> {
        decode_bytes(bytes, self.max_decoded_bytes, decrypt)
    }
}

/// Validate a bounded binary slice against `max_bytes` (matching `BoundedBinary`).
pub fn validate_bounded_binary(bytes: &[u8], max_bytes: usize) -> Result<()> {
    if bytes.len() > max_bytes {
        return Err(DbError::InvalidInput(format!(
            "stored value exceeds {max_bytes} bytes"
        )));
    }
    Ok(())
}

/// Deployment cipher trait matching `omnigent.db.envelope.EnvelopeCipher`.
pub trait EnvelopeCipher {
    /// Encrypt framed plaintext bytes, returning metadata and ciphertext.
    fn encrypt(&self, plaintext: &[u8]) -> Result<(BTreeMap<String, String>, Vec<u8>)>;
    /// Decrypt ciphertext bytes using metadata.
    fn decrypt(&self, metadata: &BTreeMap<String, String>, ciphertext: &[u8]) -> Result<Vec<u8>>;
}

fn wrap_envelope(framed: &[u8], cipher: Option<&dyn EnvelopeCipher>) -> Result<Vec<u8>> {
    match cipher {
        None => {
            let mut out = Vec::with_capacity(2 + framed.len());
            out.push(ENVELOPE_FORMAT);
            out.push(ENVELOPE_PLAINTEXT);
            out.extend_from_slice(framed);
            Ok(out)
        }
        Some(c) => {
            let (metadata, ciphertext) = c.encrypt(framed)?;
            let header = serde_json::to_vec(&metadata)?;
            let header_len = u16::try_from(header.len())
                .map_err(|_| DbError::Compression("envelope metadata is too large".to_owned()))?;
            let mut out = Vec::with_capacity(4 + header.len() + ciphertext.len());
            out.push(ENVELOPE_FORMAT);
            out.push(ENVELOPE_CIPHERTEXT);
            out.extend_from_slice(&header_len.to_be_bytes());
            out.extend_from_slice(&header);
            out.extend_from_slice(&ciphertext);
            Ok(out)
        }
    }
}

fn unwrap_envelope(stored: &[u8], cipher: Option<&dyn EnvelopeCipher>) -> Result<Vec<u8>> {
    if stored.len() < 2 || stored[0] != ENVELOPE_FORMAT {
        return Err(DbError::Compression(
            "unknown storage envelope format".to_owned(),
        ));
    }
    let variant = stored[1];
    let rest = &stored[2..];
    match variant {
        ENVELOPE_PLAINTEXT => Ok(rest.to_vec()),
        ENVELOPE_CIPHERTEXT => {
            if rest.len() < 2 {
                return Err(DbError::Compression(
                    "truncated envelope metadata".to_owned(),
                ));
            }
            let size = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            if rest.len() < 2 + size {
                return Err(DbError::Compression(
                    "truncated envelope metadata".to_owned(),
                ));
            }
            let metadata: BTreeMap<String, String> = serde_json::from_slice(&rest[2..2 + size])
                .map_err(|e| DbError::Compression(format!("invalid envelope metadata: {e}")))?;
            let ciphertext = &rest[2 + size..];
            if ciphertext.is_empty() {
                return Err(DbError::Compression(
                    "ciphertext envelope holds no ciphertext".to_owned(),
                ));
            }
            let c = cipher.ok_or_else(|| {
                DbError::Compression(
                    "this value is encrypted and no envelope cipher is configured".to_owned(),
                )
            })?;
            c.decrypt(&metadata, ciphertext)
        }
        _ => Err(DbError::Compression(
            "unknown storage envelope variant".to_owned(),
        )),
    }
}

/// Seal text into a storage envelope (`ENVELOPE_FORMAT` + compression frame).
pub fn seal_text(
    text: &str,
    max_stored_bytes: Option<usize>,
    cipher: Option<&dyn EnvelopeCipher>,
) -> Result<Vec<u8>> {
    if let Some(limit) = max_stored_bytes
        && text.len() > limit
    {
        return Err(DbError::InvalidInput(format!("text exceeds {limit} bytes")));
    }
    let framed = encode_str(text)?;
    let wrapped = wrap_envelope(&framed, cipher)?;
    if let Some(limit) = max_stored_bytes {
        validate_bounded_binary(&wrapped, limit)?;
    }
    Ok(wrapped)
}

/// Open a text storage envelope written by `seal_text`.
pub fn open_text(
    stored: &[u8],
    max_decoded_bytes: usize,
    cipher: Option<&dyn EnvelopeCipher>,
) -> Result<String> {
    let framed = unwrap_envelope(stored, cipher)?;
    if framed.first().copied() != Some(SENTINEL) {
        return Err(DbError::Compression(
            "storage envelope holds no compression frame".to_owned(),
        ));
    }
    decode_bytes(&framed, Some(max_decoded_bytes), None)
}

/// Seal a JSON value into a storage envelope (`ENVELOPE_FORMAT` + compression frame).
pub fn seal_json(
    value: &serde_json::Value,
    max_stored_bytes: Option<usize>,
    cipher: Option<&dyn EnvelopeCipher>,
) -> Result<Vec<u8>> {
    let text = serde_json::to_string(value)?;
    if text.len() > MAX_ENVELOPE_DECODED_BYTES {
        return Err(DbError::InvalidInput(format!(
            "value exceeds {MAX_ENVELOPE_DECODED_BYTES} bytes of JSON"
        )));
    }
    let framed = encode_str(&text)?;
    let wrapped = wrap_envelope(&framed, cipher)?;
    if let Some(limit) = max_stored_bytes {
        validate_bounded_binary(&wrapped, limit)?;
    }
    Ok(wrapped)
}

/// Open a JSON storage envelope written by `seal_json`.
pub fn open_json(stored: &[u8], cipher: Option<&dyn EnvelopeCipher>) -> Result<serde_json::Value> {
    let framed = unwrap_envelope(stored, cipher)?;
    let text = decode_bytes(&framed, Some(MAX_ENVELOPE_DECODED_BYTES), None)?;
    if text.is_empty() {
        return Err(DbError::Compression("empty storage envelope".to_owned()));
    }
    Ok(serde_json::from_str(&text)?)
}
