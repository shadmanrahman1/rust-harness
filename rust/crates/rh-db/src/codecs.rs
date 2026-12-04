//! Stable enum codecs, binary UUID normalization, timestamps, and SHA-256 helpers.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::types::ValueRef;

use crate::error::{DbError, Result};

/// Length of a bare lowercase hex UUID string.
pub const UUID_HEX_LEN: usize = 32;

/// Legacy prefixes accepted when normalizing caller-supplied UUID identifiers.
const LEGACY_ID_PREFIXES: &[&str] = &[
    "ag", "conv", "host", "pol", "file", "cmt", "msg", "fc", "fco", "err", "rs", "cmp", "nt",
    "rse", "sc", "tc", "rd", "agy_conv",
];

static UUID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Return current Unix epoch seconds.
pub fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Return current Unix epoch microseconds.
pub fn now_epoch_us() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

/// Generate a random 16-byte UUIDv4 and return it as a bare 32-char lowercase hex string.
pub fn generate_uuid_hex() -> String {
    let mut bytes = [0u8; 16];
    if !fill_os_random(&mut bytes) {
        fill_fallback_random(&mut bytes);
    }
    // Set RFC 4122 version 4 and variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes_to_hex(&bytes)
}

#[cfg(unix)]
fn fill_os_random(buf: &mut [u8]) -> bool {
    use std::fs::File;
    use std::io::Read;
    let Ok(mut f) = File::open("/dev/urandom") else {
        return false;
    };
    f.read_exact(buf).is_ok()
}

#[cfg(not(unix))]
fn fill_os_random(_buf: &mut [u8]) -> bool {
    false
}

fn fill_fallback_random(buf: &mut [u8; 16]) {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = UUID_COUNTER.fetch_add(1, Ordering::Relaxed);

    let mut h1 = RandomState::new().build_hasher();
    h1.write_u128(ns);
    h1.write_u64(seq);
    let hi = h1.finish();

    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(seq.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    h2.write_u64(hi);
    let lo = h2.finish();

    buf[..8].copy_from_slice(&hi.to_be_bytes());
    buf[8..].copy_from_slice(&lo.to_be_bytes());
}

/// Encode 16 raw bytes to lowercase 32-char hex.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Normalize a supported UUID spelling (bare 32-hex, dashed, or known legacy-prefixed)
/// into its 16 raw big-endian bytes, matching upstream `omnigent.util.uuid.uuid_to_bytes`.
pub fn uuid_to_bytes(value: &str) -> Result<[u8; 16]> {
    let no_dash: String = value.chars().filter(|&c| c != '-').collect();
    let candidate = if let Some((prefix, tail)) = no_dash.rsplit_once('_') {
        if LEGACY_ID_PREFIXES.contains(&prefix) && tail.len() == UUID_HEX_LEN {
            tail
        } else {
            no_dash.as_str()
        }
    } else {
        no_dash.as_str()
    };

    if candidate.len() != UUID_HEX_LEN {
        return Err(DbError::InvalidInput(format!(
            "expected a 32-char hex uuid, got {value:?}"
        )));
    }

    let mut out = [0u8; 16];
    let raw = candidate.as_bytes();
    for i in 0..16 {
        let hi = hex_nibble(raw[i * 2])
            .ok_or_else(|| DbError::InvalidInput(format!("invalid hex uuid: {value:?}")))?;
        let lo = hex_nibble(raw[i * 2 + 1])
            .ok_or_else(|| DbError::InvalidInput(format!("invalid hex uuid: {value:?}")))?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Normalize a caller-supplied ID to bare 32-char lowercase hex when valid,
/// or pass through unchanged on malformed input (preserving "unknown id = not found").
pub fn normalize_uuid(value: &str) -> String {
    match uuid_to_bytes(value) {
        Ok(bytes) => bytes_to_hex(&bytes),
        Err(_) => value.to_owned(),
    }
}

/// Decode a SQLite `Uuid16` column value (either 16-byte BLOB or legacy TEXT)
/// into a bare 32-char hex string.
pub fn decode_uuid_ref(val: ValueRef<'_>) -> rusqlite::Result<String> {
    match val {
        ValueRef::Blob(bytes) => {
            if bytes.len() == 16 {
                Ok(bytes_to_hex(bytes))
            } else {
                Ok(String::from_utf8_lossy(bytes).into_owned())
            }
        }
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            Ok(normalize_uuid(s))
        }
        other => Err(rusqlite::Error::InvalidColumnType(
            0,
            "uuid16".to_owned(),
            other.data_type(),
        )),
    }
}

/// Decode an optional SQLite `Uuid16` column value.
pub fn decode_opt_uuid_ref(val: ValueRef<'_>) -> rusqlite::Result<Option<String>> {
    match val {
        ValueRef::Null => Ok(None),
        other => decode_uuid_ref(other).map(Some),
    }
}

/// Compute the 32-byte SHA-256 digest of a UTF-8 policy name (matching `policy_name_cksum`).
pub fn policy_name_cksum(name: &str) -> [u8; 32] {
    sha256(name.as_bytes())
}

/// Pure-Rust FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ── Enum Codecs (matching omnigent/db/enum_codecs.py) ─────────────────────────

fn encode_from_table(table: &[(&str, i64)], name: &str, field: &str) -> Result<i64> {
    table
        .iter()
        .find(|&&(k, _)| k == name)
        .map(|&(_, code)| code)
        .ok_or_else(|| DbError::InvalidInput(format!("unknown {field} value: {name:?}")))
}

fn decode_from_table(
    table: &[(&'static str, i64)],
    code: i64,
    field: &str,
) -> Result<&'static str> {
    table
        .iter()
        .find(|&&(_, c)| c == code)
        .map(|&(name, _)| name)
        .ok_or_else(|| DbError::InvalidInput(format!("unknown {field} code: {code}")))
}

/// Stable `conversations.kind` codes.
pub const CONVERSATION_KIND: &[(&str, i64)] = &[("default", 1), ("sub_agent", 2)];

/// Stable `conversation_items.type` codes.
pub const ITEM_TYPE: &[(&str, i64)] = &[
    ("message", 1),
    ("function_call", 2),
    ("function_call_output", 3),
    ("reasoning", 4),
    ("error", 5),
    ("compaction", 6),
    ("native_tool", 7),
    ("resource_event", 8),
    ("routing_decision", 9),
    ("slash_command", 10),
    ("terminal_command", 11),
];

/// Stable `conversation_items.status` codes.
pub const ITEM_STATUS: &[(&str, i64)] = &[
    ("completed", 1),
    ("in_progress", 2),
    ("incomplete", 3),
    ("failed", 4),
];

/// Stable `comments.status` codes.
pub const COMMENT_STATUS: &[(&str, i64)] = &[("draft", 1), ("addressed", 2)];

/// Stable `omnigent_conversation_metadata.live_status` codes.
pub const SESSION_LIVE_STATUS: &[(&str, i64)] =
    &[("idle", 1), ("running", 2), ("waiting", 3), ("failed", 4)];

/// Stable `account_tokens.kind` codes.
pub const ACCOUNT_TOKEN_KIND: &[(&str, i64)] = &[("invite", 1), ("magic", 2)];

/// Stable `policies.type` codes.
pub const POLICY_TYPE: &[(&str, i64)] = &[("python", 1), ("url", 2)];

/// Stable `device_grants.status` codes.
pub const DEVICE_GRANT_STATUS: &[(&str, i64)] = &[
    ("pending", 1),
    ("approved", 2),
    ("denied", 3),
    ("redeemed", 4),
    ("revoked", 5),
];

/// Stable `hosts.status` codes.
pub const HOST_STATUS: &[(&str, i64)] = &[("online", 1), ("offline", 2)];

/// Stable `agents.kind` codes.
pub const AGENT_KIND: &[(&str, i64)] = &[("server", 1), ("user", 2)];

/// Stable `policies.scope` codes.
pub const POLICY_SCOPE: &[(&str, i64)] = &[("default", 1), ("session", 2)];

/// Stable `scheduled_tasks.state` codes.
pub const SCHEDULED_TASK_STATE: &[(&str, i64)] = &[
    ("active", 1),
    ("paused", 2),
    ("deleted", 3),
    ("completed", 4),
];

/// Stable `scheduled_tasks.execution_target` codes.
pub const SCHEDULED_TASK_EXECUTION_TARGET: &[(&str, i64)] =
    &[("connected_host", 1), ("managed_sandbox", 2)];

/// Stable `scheduled_tasks.kind` codes.
pub const SCHEDULED_TASK_KIND: &[(&str, i64)] = &[("automation", 1), ("reminder", 2), ("timer", 3)];

/// Stable `scheduled_tasks.session_mode` codes.
pub const SCHEDULED_TASK_SESSION_MODE: &[(&str, i64)] = &[("new", 1), ("continue", 2)];

/// Stable `scheduled_task_runs.status` codes.
pub const SCHEDULED_TASK_RUN_STATUS: &[(&str, i64)] = &[
    ("scheduled", 1),
    ("running", 2),
    ("succeeded", 3),
    ("failed", 4),
    ("skipped", 5),
    ("starting", 6),
];

/// Stable `session_journal_entries.kind` codes.
pub const JOURNAL_ENTRY_KIND: &[(&str, i64)] = &[
    ("status", 1),
    ("note", 2),
    ("dispatch", 3),
    ("dispatch_result", 4),
    ("plan", 5),
    ("plan_status", 6),
];

/// Stable `inbox_items.status` codes.
pub const INBOX_ITEM_STATUS: &[(&str, i64)] =
    &[("unread", 1), ("read", 2), ("done", 3), ("dismissed", 4)];

/// Stable `memories.actor_type` codes.
pub const MEMORY_ACTOR_TYPE: &[(&str, i64)] = &[("user", 1)];

pub fn encode_conversation_kind(name: &str) -> Result<i64> {
    encode_from_table(CONVERSATION_KIND, name, "conversations.kind")
}

pub fn decode_conversation_kind(code: i64) -> Result<&'static str> {
    decode_from_table(CONVERSATION_KIND, code, "conversations.kind")
}

pub fn encode_item_type(name: &str) -> Result<i64> {
    encode_from_table(ITEM_TYPE, name, "conversation_items.type")
}

pub fn decode_item_type(code: i64) -> Result<&'static str> {
    decode_from_table(ITEM_TYPE, code, "conversation_items.type")
}

pub fn encode_item_status(name: &str) -> Result<i64> {
    encode_from_table(ITEM_STATUS, name, "conversation_items.status")
}

pub fn decode_item_status(code: i64) -> Result<&'static str> {
    decode_from_table(ITEM_STATUS, code, "conversation_items.status")
}

pub fn encode_comment_status(name: &str) -> Result<i64> {
    encode_from_table(COMMENT_STATUS, name, "comments.status")
}

pub fn decode_comment_status(code: i64) -> Result<&'static str> {
    decode_from_table(COMMENT_STATUS, code, "comments.status")
}

pub fn encode_session_live_status(name: &str) -> Result<i64> {
    encode_from_table(
        SESSION_LIVE_STATUS,
        name,
        "omnigent_conversation_metadata.live_status",
    )
}

pub fn decode_session_live_status(code: i64) -> Result<&'static str> {
    decode_from_table(
        SESSION_LIVE_STATUS,
        code,
        "omnigent_conversation_metadata.live_status",
    )
}

pub fn encode_account_token_kind(name: &str) -> Result<i64> {
    encode_from_table(ACCOUNT_TOKEN_KIND, name, "account_tokens.kind")
}

pub fn decode_account_token_kind(code: i64) -> Result<&'static str> {
    decode_from_table(ACCOUNT_TOKEN_KIND, code, "account_tokens.kind")
}

pub fn encode_device_grant_status(name: &str) -> Result<i64> {
    encode_from_table(DEVICE_GRANT_STATUS, name, "device_grants.status")
}

pub fn decode_device_grant_status(code: i64) -> Result<&'static str> {
    decode_from_table(DEVICE_GRANT_STATUS, code, "device_grants.status")
}

pub fn encode_policy_type(name: &str) -> Result<i64> {
    encode_from_table(POLICY_TYPE, name, "policies.type")
}

pub fn decode_policy_type(code: i64) -> Result<&'static str> {
    decode_from_table(POLICY_TYPE, code, "policies.type")
}

pub fn encode_host_status(name: &str) -> Result<i64> {
    encode_from_table(HOST_STATUS, name, "hosts.status")
}

pub fn decode_host_status(code: i64) -> Result<&'static str> {
    decode_from_table(HOST_STATUS, code, "hosts.status")
}

pub fn encode_agent_kind(name: &str) -> Result<i64> {
    encode_from_table(AGENT_KIND, name, "agents.kind")
}

pub fn decode_agent_kind(code: i64) -> Result<&'static str> {
    decode_from_table(AGENT_KIND, code, "agents.kind")
}

pub fn encode_policy_scope(name: &str) -> Result<i64> {
    encode_from_table(POLICY_SCOPE, name, "policies.scope")
}

pub fn decode_policy_scope(code: i64) -> Result<&'static str> {
    decode_from_table(POLICY_SCOPE, code, "policies.scope")
}

pub fn encode_scheduled_task_state(name: &str) -> Result<i64> {
    encode_from_table(SCHEDULED_TASK_STATE, name, "scheduled_tasks.state")
}

pub fn decode_scheduled_task_state(code: i64) -> Result<&'static str> {
    decode_from_table(SCHEDULED_TASK_STATE, code, "scheduled_tasks.state")
}

pub fn encode_scheduled_task_execution_target(name: &str) -> Result<i64> {
    encode_from_table(
        SCHEDULED_TASK_EXECUTION_TARGET,
        name,
        "scheduled_tasks.execution_target",
    )
}

pub fn decode_scheduled_task_execution_target(code: i64) -> Result<&'static str> {
    decode_from_table(
        SCHEDULED_TASK_EXECUTION_TARGET,
        code,
        "scheduled_tasks.execution_target",
    )
}

pub fn encode_scheduled_task_kind(name: &str) -> Result<i64> {
    encode_from_table(SCHEDULED_TASK_KIND, name, "scheduled_tasks.kind")
}

pub fn decode_scheduled_task_kind(code: i64) -> Result<&'static str> {
    decode_from_table(SCHEDULED_TASK_KIND, code, "scheduled_tasks.kind")
}

pub fn encode_scheduled_task_session_mode(name: &str) -> Result<i64> {
    encode_from_table(
        SCHEDULED_TASK_SESSION_MODE,
        name,
        "scheduled_tasks.session_mode",
    )
}

pub fn decode_scheduled_task_session_mode(code: i64) -> Result<&'static str> {
    decode_from_table(
        SCHEDULED_TASK_SESSION_MODE,
        code,
        "scheduled_tasks.session_mode",
    )
}

pub fn encode_scheduled_task_run_status(name: &str) -> Result<i64> {
    encode_from_table(
        SCHEDULED_TASK_RUN_STATUS,
        name,
        "scheduled_task_runs.status",
    )
}

pub fn decode_scheduled_task_run_status(code: i64) -> Result<&'static str> {
    decode_from_table(
        SCHEDULED_TASK_RUN_STATUS,
        code,
        "scheduled_task_runs.status",
    )
}

pub fn encode_journal_entry_kind(name: &str) -> Result<i64> {
    encode_from_table(JOURNAL_ENTRY_KIND, name, "session_journal_entries.kind")
}

pub fn decode_journal_entry_kind(code: i64) -> Result<&'static str> {
    decode_from_table(JOURNAL_ENTRY_KIND, code, "session_journal_entries.kind")
}

pub fn encode_inbox_item_status(name: &str) -> Result<i64> {
    encode_from_table(INBOX_ITEM_STATUS, name, "inbox_items.status")
}

pub fn decode_inbox_item_status(code: i64) -> Result<&'static str> {
    decode_from_table(INBOX_ITEM_STATUS, code, "inbox_items.status")
}

pub fn encode_memory_actor_type(name: &str) -> Result<i64> {
    encode_from_table(MEMORY_ACTOR_TYPE, name, "memories.actor_type")
}

pub fn decode_memory_actor_type(code: i64) -> Result<&'static str> {
    decode_from_table(MEMORY_ACTOR_TYPE, code, "memories.actor_type")
}
