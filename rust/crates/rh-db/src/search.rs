//! Full-text search text extraction and SQLite FTS5 query execution.
//!
//! Matches `omnigent/server/DBSPEC.md` and `omnigent/db/utils.py`.

use serde_json::Value;

use crate::Db;
use crate::codecs::{
    decode_item_status, decode_item_type, decode_uuid_ref, normalize_uuid, uuid_to_bytes,
};
use crate::error::{DbError, Result};
use crate::schema::is_legacy_standalone_fts;
use crate::store::{ConversationItem, DEFAULT_WORKSPACE_ID};

/// Remove NUL (`0x00`) bytes from a string bound for a text column,
/// keeping SQLite and PostgreSQL behavior identical.
pub fn strip_nul_bytes(value: &str) -> String {
    if value.contains('\0') {
        value.replace('\0', "")
    } else {
        value.to_owned()
    }
}

fn json_field_as_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn join_text_blocks(blocks: Option<&Vec<Value>>) -> String {
    let Some(arr) = blocks else {
        return String::new();
    };
    let mut parts = Vec::new();
    for block in arr {
        if let Some(text) = block.get("text").and_then(Value::as_str)
            && !text.is_empty()
        {
            parts.push(text);
        }
    }
    parts.join(" ")
}

fn join_non_empty<'a>(parts: impl IntoIterator<Item = Option<&'a str>>) -> String {
    let collected: Vec<&str> = parts
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
        .collect();
    collected.join(" ")
}

/// Extract plain text for full-text search from an item's `type` and JSON `data` string.
pub fn extract_search_text(item_type: &str, data_json: &str) -> Result<String> {
    let data: Value = serde_json::from_str(data_json)?;
    extract_search_text_value(item_type, &data)
}

/// Extract plain text for full-text search from an item's `type` and parsed JSON `Value`.
pub fn extract_search_text_value(item_type: &str, data: &Value) -> Result<String> {
    let extracted = match item_type {
        "message" => join_text_blocks(data.get("content").and_then(Value::as_array)),
        "function_call" => {
            let name = data
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| DbError::InvalidInput("function_call missing 'name'".to_owned()))?;
            let arguments = data
                .get("arguments")
                .map(json_field_as_string)
                .ok_or_else(|| {
                    DbError::InvalidInput("function_call missing 'arguments'".to_owned())
                })?;
            format!("{name} {arguments}")
        }
        "function_call_output" => {
            let output = data.get("output").ok_or_else(|| {
                DbError::InvalidInput("function_call_output missing 'output'".to_owned())
            })?;
            json_field_as_string(output)
        }
        "reasoning" => join_text_blocks(data.get("summary").and_then(Value::as_array)),
        "error" => join_non_empty([
            data.get("source").and_then(Value::as_str),
            data.get("code").and_then(Value::as_str),
            data.get("message").and_then(Value::as_str),
        ]),
        "compaction" => data
            .get("summary")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        "native_tool" => String::new(),
        "resource_event" => join_non_empty([
            data.get("event_type").and_then(Value::as_str),
            data.get("resource_id").and_then(Value::as_str),
            data.get("resource_type").and_then(Value::as_str),
        ]),
        "slash_command" => join_non_empty([
            data.get("name").and_then(Value::as_str),
            data.get("arguments").and_then(Value::as_str),
            data.get("output").and_then(Value::as_str),
        ]),
        "terminal_command" => join_non_empty([
            data.get("input").and_then(Value::as_str),
            data.get("stdout").and_then(Value::as_str),
        ]),
        "routing_decision" => join_non_empty([
            data.get("model").and_then(Value::as_str),
            data.get("rationale").and_then(Value::as_str),
        ]),
        other => {
            return Err(DbError::InvalidInput(format!(
                "unknown item type: {other:?}"
            )));
        }
    };
    Ok(strip_nul_bytes(&extracted))
}

/// Build a short excerpt of `text` centered on the first case-insensitive `query` match.
pub fn build_search_snippet(
    text: &str,
    query: &str,
    context: usize,
    max_len: usize,
) -> Option<String> {
    if query.is_empty() {
        return None;
    }
    let collapsed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let collapsed_lower = collapsed.to_lowercase();
    let query_lower = query.to_lowercase();
    let byte_idx = collapsed_lower.find(&query_lower)?;

    // Convert byte offset in lowercased string safely via char boundary mapping.
    let char_idx = collapsed_lower[..byte_idx].chars().count();
    let query_chars = query.chars().count();
    let chars: Vec<char> = collapsed.chars().collect();

    let match_end = (char_idx + query_chars).min(chars.len());
    let start = char_idx.saturating_sub(context);
    let mut end = (match_end + context).min(chars.len());
    if end.saturating_sub(start) > max_len {
        end = (start + max_len).max(match_end).min(chars.len());
    }

    let mut snippet: String = chars[start..end].iter().collect();
    if start > 0 {
        snippet.insert(0, '…');
    }
    if end < chars.len() {
        snippet.push('…');
    }
    Some(snippet)
}

/// Search conversation items in the default workspace using SQLite FTS5 `MATCH` and ranking.
pub fn search(
    db: &Db,
    query: &str,
    conversation_id: Option<&str>,
    limit: usize,
) -> Result<Vec<ConversationItem>> {
    search_in_workspace(db, DEFAULT_WORKSPACE_ID, query, conversation_id, limit)
}

/// Search conversation items in `workspace_id` using SQLite FTS5 `MATCH` and ranking.
pub fn search_in_workspace(
    db: &Db,
    workspace_id: i64,
    query: &str,
    conversation_id: Option<&str>,
    limit: usize,
) -> Result<Vec<ConversationItem>> {
    if query.trim().is_empty() || limit == 0 {
        return Ok(Vec::new());
    }

    let conv_bytes = match conversation_id {
        Some(cid) => Some(uuid_to_bytes(cid)?),
        None => None,
    };
    let conv_hex = conversation_id.map(normalize_uuid);

    db.with_read_tx("search_conversations", |conn| {
        if is_legacy_standalone_fts(conn)? {
            return search_legacy_fts(
                conn,
                workspace_id,
                query,
                conv_hex.as_deref(),
                conv_bytes.as_ref(),
                limit,
            );
        }

        let sql = if conv_bytes.is_some() {
            "SELECT ci.id, ci.conversation_id, ci.response_id, ci.created_at,
                    ci.status, ci.position, ci.type, ci.data, ci.created_by
             FROM conversation_items AS ci
             JOIN conversation_items_fts AS fts ON ci.rowid = fts.rowid
             WHERE ci.workspace_id = ?1
               AND ci.conversation_id = ?2
               AND conversation_items_fts MATCH ?3
             ORDER BY fts.rank, ci.position
             LIMIT ?4"
        } else {
            "SELECT ci.id, ci.conversation_id, ci.response_id, ci.created_at,
                    ci.status, ci.position, ci.type, ci.data, ci.created_by
             FROM conversation_items AS ci
             JOIN conversation_items_fts AS fts ON ci.rowid = fts.rowid
             WHERE ci.workspace_id = ?1
               AND conversation_items_fts MATCH ?2
             ORDER BY fts.rank, ci.position
             LIMIT ?3"
        };

        let mut stmt = conn.prepare(sql)?;
        let rows = if let Some(ref cid_bytes) = conv_bytes {
            stmt.query_map(
                rusqlite::params![workspace_id, cid_bytes.as_slice(), query, limit as i64],
                row_to_item,
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            stmt.query_map(
                rusqlite::params![workspace_id, query, limit as i64],
                row_to_item,
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?
        };

        rows.into_iter()
            .map(raw_row_to_conversation_item)
            .collect::<Result<Vec<_>>>()
    })
}

fn search_legacy_fts(
    conn: &rusqlite::Connection,
    workspace_id: i64,
    query: &str,
    conv_hex: Option<&str>,
    conv_bytes: Option<&[u8; 16]>,
    limit: usize,
) -> Result<Vec<ConversationItem>> {
    let mut keys: Vec<(String, String)> = Vec::new();
    if let Some(hex) = conv_hex {
        let dashed = format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        );
        let prefixed = format!("conv_{hex}");
        let mut stmt = conn.prepare(
            "SELECT f.conversation_id, f.item_id
             FROM conversation_items_fts AS f
             WHERE f.search_text MATCH ?1
               AND f.conversation_id IN (?2, ?3, ?4)
             ORDER BY f.rank, f.conversation_id, f.item_id
             LIMIT ?5",
        )?;
        let rows = stmt.query_map(
            rusqlite::params![query, hex, dashed, prefixed, limit as i64],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )?;
        for pair in rows {
            let (cid, iid) = pair?;
            keys.push((normalize_uuid(&cid), normalize_uuid(&iid)));
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT f.conversation_id, f.item_id
             FROM conversation_items_fts AS f
             WHERE f.search_text MATCH ?1
             ORDER BY f.rank, f.conversation_id, f.item_id
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![query, limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        for pair in rows {
            let (cid, iid) = pair?;
            keys.push((normalize_uuid(&cid), normalize_uuid(&iid)));
        }
    }

    let mut out = Vec::with_capacity(keys.len());
    for (cid_hex, iid_hex) in keys {
        if let Some(target_bytes) = conv_bytes
            && uuid_to_bytes(&cid_hex).ok().as_ref() != Some(target_bytes)
        {
            continue;
        }
        let cid_bytes = uuid_to_bytes(&cid_hex)?;
        let iid_bytes = uuid_to_bytes(&iid_hex)?;
        let cid_conv = format!("conv_{cid_hex}");
        let iid_msg = format!("msg_{iid_hex}");
        let mut stmt = conn.prepare(
            "SELECT id, conversation_id, response_id, created_at,
                    status, position, type, data, created_by
             FROM conversation_items
             WHERE workspace_id = ?1
               AND conversation_id IN (?2, ?3, ?4)
               AND id IN (?5, ?6, ?7)
             LIMIT 1",
        )?;
        let mut rows = stmt.query_map(
            rusqlite::params![
                workspace_id,
                cid_bytes.as_slice(),
                &cid_hex,
                &cid_conv,
                iid_bytes.as_slice(),
                &iid_hex,
                &iid_msg,
            ],
            row_to_item,
        )?;
        if let Some(row) = rows.next() {
            out.push(raw_row_to_conversation_item(row?)?);
        }
    }
    Ok(out)
}

struct RawItemRow {
    id: String,
    conversation_id: String,
    response_id: String,
    created_at: i64,
    status_code: i64,
    position: i64,
    type_code: i64,
    data: String,
    created_by: Option<String>,
}

fn row_to_item(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawItemRow> {
    Ok(RawItemRow {
        id: decode_uuid_ref(row.get_ref(0)?)?,
        conversation_id: decode_uuid_ref(row.get_ref(1)?)?,
        response_id: row.get(2)?,
        created_at: row.get(3)?,
        status_code: row.get(4)?,
        position: row.get(5)?,
        type_code: row.get(6)?,
        data: row.get(7)?,
        created_by: row.get(8)?,
    })
}

fn raw_row_to_conversation_item(raw: RawItemRow) -> Result<ConversationItem> {
    let data: Value = serde_json::from_str(&raw.data)?;
    Ok(ConversationItem {
        id: raw.id,
        conversation_id: raw.conversation_id,
        item_type: decode_item_type(raw.type_code)?.to_owned(),
        status: decode_item_status(raw.status_code)?.to_owned(),
        response_id: raw.response_id,
        created_at: raw.created_at,
        position: raw.position,
        data,
        created_by: raw.created_by,
        deduplicated: false,
    })
}
