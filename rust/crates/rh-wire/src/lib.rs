//! Wire contracts and byte-bounded serialization for Rust Harness.

use serde_json::Value;
use thiserror::Error;

/// Maximum byte length of an encoded session event batch request body (10 MiB).
pub const MAX_SESSION_EVENT_REQUEST_BYTES: usize = 10 * 1024 * 1024;

/// Maximum number of events permitted in a single session event batch.
pub const MAX_SESSION_EVENT_BATCH_EVENTS: usize = 100;

/// Errors returned when validating or encoding session event batches.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("session event batch count {count} exceeds maximum {max}")]
    TooManyEvents { count: usize, max: usize },

    #[error("session event batch encoded size {bytes} bytes exceeds maximum {max} bytes")]
    PayloadTooLarge { bytes: usize, max: usize },

    #[error("session event at index {index} must be a JSON object")]
    EventNotObject { index: usize },

    #[error("failed to serialize session event batch: {0}")]
    Serialization(String),
}

/// Encode an event array as compact UTF-8 JSON matching Python's
/// `json.dumps(list(events), ensure_ascii=False, separators=(",", ":")).encode("utf-8")`.
///
/// Unbounded helper matching `omnigent.session_event_batch.encode_session_event_batch`.
pub fn encode_session_event_batch(events: &[Value]) -> Result<Vec<u8>, WireError> {
    for (index, event) in events.iter().enumerate() {
        if !event.is_object() {
            return Err(WireError::EventNotObject { index });
        }
    }
    serde_json::to_vec(events).map_err(|err| WireError::Serialization(err.to_string()))
}

/// Encode an arbitrary JSON value using Python's `list(events)` coercion semantics:
/// arrays serialize their elements as-is; objects serialize their key names in order.
pub fn encode_session_event_batch_from_json(value: &Value) -> Result<Vec<u8>, WireError> {
    match value {
        Value::Array(items) => {
            serde_json::to_vec(items).map_err(|err| WireError::Serialization(err.to_string()))
        }
        Value::Object(map) => {
            let keys: Vec<&str> = map.keys().map(String::as_str).collect();
            serde_json::to_vec(&keys).map_err(|err| WireError::Serialization(err.to_string()))
        }
        Value::String(text) => {
            let chars: Vec<String> = text.chars().map(|ch| ch.to_string()).collect();
            serde_json::to_vec(&chars).map_err(|err| WireError::Serialization(err.to_string()))
        }
        _ => Err(WireError::Serialization(
            "expected JSON sequence or mapping".to_string(),
        )),
    }
}

/// Encode and validate both `MAX_SESSION_EVENT_BATCH_EVENTS` and
/// `MAX_SESSION_EVENT_REQUEST_BYTES` limits.
pub fn encode_session_event_batch_checked(events: &[Value]) -> Result<Vec<u8>, WireError> {
    if events.len() > MAX_SESSION_EVENT_BATCH_EVENTS {
        return Err(WireError::TooManyEvents {
            count: events.len(),
            max: MAX_SESSION_EVENT_BATCH_EVENTS,
        });
    }
    let bytes = encode_session_event_batch(events)?;
    if bytes.len() > MAX_SESSION_EVENT_REQUEST_BYTES {
        return Err(WireError::PayloadTooLarge {
            bytes: bytes.len(),
            max: MAX_SESSION_EVENT_REQUEST_BYTES,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn encodes_empty_batch() {
        let encoded = encode_session_event_batch(&[]).unwrap();
        assert_eq!(encoded, b"[]");
    }

    #[test]
    fn encodes_compact_utf8_unescaped() {
        let events = vec![json!({
            "type": "external_conversation_item",
            "text": "hello — বাংলা 🚀",
            "nested": {"b": 2, "a": 1.5}
        })];
        let encoded = encode_session_event_batch(&events).unwrap();
        let text = std::str::from_utf8(&encoded).unwrap();
        assert_eq!(
            text,
            r#"[{"type":"external_conversation_item","text":"hello — বাংলা 🚀","nested":{"b":2,"a":1.5}}]"#
        );
    }

    #[test]
    fn enforces_event_count_and_byte_limits() {
        let single = json!({"type": "ping"});
        let too_many = vec![single; MAX_SESSION_EVENT_BATCH_EVENTS + 1];
        assert_eq!(
            encode_session_event_batch_checked(&too_many),
            Err(WireError::TooManyEvents {
                count: 101,
                max: 100
            })
        );

        let large_text = "a".repeat(MAX_SESSION_EVENT_REQUEST_BYTES);
        let oversized = vec![json!({"type": "big", "data": large_text})];
        match encode_session_event_batch_checked(&oversized) {
            Err(WireError::PayloadTooLarge { bytes, max }) => {
                assert!(bytes > max);
                assert_eq!(max, MAX_SESSION_EVENT_REQUEST_BYTES);
            }
            other => panic!("expected PayloadTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn rejects_non_object_events() {
        let events = vec![json!("not-an-object")];
        assert_eq!(
            encode_session_event_batch(&events),
            Err(WireError::EventNotObject { index: 0 })
        );
    }

    #[test]
    fn encodes_json_with_python_list_coercion() {
        let map = json!({"zebra": 1, "apple": 2, "é": 3});
        assert_eq!(
            encode_session_event_batch_from_json(&map).unwrap(),
            r#"["zebra","apple","é"]"#.as_bytes()
        );
    }
}
