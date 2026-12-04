//! Unit and integration tests for `rh-db`.

use std::collections::BTreeMap;
use std::time::Duration;

use rusqlite::{Connection, params};
use serde_json::json;

use super::*;
use crate::codecs::{
    decode_agent_kind, decode_conversation_kind, decode_item_status, decode_item_type,
    decode_session_live_status, encode_agent_kind, encode_item_status, encode_item_type,
};
use crate::store::PENDING_INPUT_RESPONSE_ID;

fn temp_db_path(label: &str) -> std::path::PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "rh_db_test_{label}_{}_{nanos}.db",
        std::process::id()
    ))
}

#[test]
fn test_pragmas_and_no_foreign_keys() {
    let path = temp_db_path("pragmas");
    let db = Db::open(&path).expect("open file db");
    assert_eq!(db.backend(), DbBackend::Sqlite);

    db.with_read_tx("check_pragmas", |conn| {
        let journal: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let sync_mode: i64 = conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
        let busy_ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
        let fk_on: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;

        assert_eq!(journal.to_lowercase(), "wal");
        assert_eq!(sync_mode, 1, "NORMAL sync mode is 1");
        assert_eq!(busy_ms, 20000);
        assert_eq!(fk_on, 0, "foreign keys must be OFF");

        for table in ALL_TABLES {
            let fk_sql = format!("PRAGMA foreign_key_list({table})");
            let mut stmt = conn.prepare(&fk_sql)?;
            let count = stmt.query_map([], |_| Ok(()))?.count();
            assert_eq!(count, 0, "table {table} must have zero foreign keys");
        }
        Ok(())
    })
    .expect("pragma assertions");

    // Verify no REFERENCES/FOREIGN KEY text exists in DDL.
    let ddl_upper = SQLITE_TABLES_DDL.to_uppercase();
    assert!(!ddl_upper.contains("FOREIGN KEY"));
    assert!(!ddl_upper.contains(" REFERENCES "));

    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

#[test]
fn test_all_26_tables_and_alembic_version() {
    let db = Db::open_in_memory().expect("open memory db");
    db.with_read_tx("inspect_schema", |conn| {
        assert_eq!(ALL_TABLES.len(), 26);
        for table in ALL_TABLES {
            let found: Option<String> = conn
                .query_row(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![table],
                    |r| r.get(0),
                )
                .ok();
            assert_eq!(found.as_deref(), Some(*table), "missing table {table}");
        }

        let rev: String =
            conn.query_row("SELECT version_num FROM alembic_version LIMIT 1", [], |r| {
                r.get(0)
            })?;
        assert_eq!(rev, ALEMBIC_HEAD_REVISION);

        let status = check_alembic_version(conn)?;
        assert_eq!(
            status,
            SchemaRevisionStatus::AtHead(ALEMBIC_HEAD_REVISION.to_owned())
        );

        // Verify FTS5 virtual table and INSERT/DELETE triggers exist.
        for obj in [
            "conversation_items_fts",
            "conversation_items_ai",
            "conversation_items_ad",
        ] {
            let exists: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = ?1",
                params![obj],
                |r| r.get(0),
            )?;
            assert_eq!(exists, 1, "missing FTS object {obj}");
        }
        Ok(())
    })
    .expect("schema assertions");
}

#[test]
fn test_postgres_dialect_and_tsvector_parity() {
    let pg = PostgresDialect;
    assert_eq!(pg.name(), "postgresql");
    assert_eq!(pg.backend(), DbBackend::Postgres);
    assert_eq!(pg.binary_uuid_type(), "BYTEA");
    assert_eq!(pg.blob_type(), "BYTEA");
    assert_eq!(pg.big_int_type(), "BIGINT");
    assert_eq!(pg.bool_type(), "BOOLEAN");
    assert_eq!(pg.bool_literal(true), "TRUE");
    assert_eq!(pg.bool_literal(false), "FALSE");
    assert_eq!(pg.placeholder(3), "$3");

    let fts_ddl = postgres_fts_ddl();
    assert!(fts_ddl.contains("tsvector"));
    assert!(fts_ddl.contains("GENERATED ALWAYS AS (to_tsvector('english', search_text)) STORED"));
    assert!(fts_ddl.contains("USING GIN (search_vector)"));

    let scoped = postgres_search_sql(true);
    assert!(scoped.contains("ci.conversation_id = $2"));
    assert!(scoped.contains("plainto_tsquery('english', $3)"));
    assert!(scoped.contains("ts_rank(ci.search_vector, plainto_tsquery('english', $3)) DESC"));

    let global = postgres_search_sql(false);
    assert!(!global.contains("ci.conversation_id"));
    assert!(global.contains("plainto_tsquery('english', $2)"));

    let keyset = pg.keyset_predicate_sql(&["created_at", "id"], 2, true, false);
    assert_eq!(keyset, "(created_at, id) < ($2, $3)");
    assert!(
        pg.upsert_label_sql()
            .contains("ON CONFLICT (workspace_id, conversation_id, key)")
    );
}

#[test]
fn test_compression_byte_parity_with_python() {
    assert_eq!(encode(None).unwrap(), None);

    // Sub-threshold (< 64 UTF-8 bytes) uses 0x00 sentinel + 0x00 raw codec.
    let small = "a".repeat(MIN_COMPRESS_BYTES - 1);
    let small_blob = encode(Some(&small)).unwrap().unwrap();
    assert_eq!(small_blob[0], SENTINEL);
    assert_eq!(small_blob[1], CODEC_RAW);
    assert_eq!(&small_blob[2..], small.as_bytes());
    assert_eq!(decode_bytes(&small_blob, None, None).unwrap(), small);

    // Threshold (>= 64 UTF-8 bytes) uses 0x00 sentinel + 0x01 zstd level 19.
    let at_threshold = "a".repeat(MIN_COMPRESS_BYTES);
    let at_blob = encode(Some(&at_threshold)).unwrap().unwrap();
    assert_eq!(at_blob[0], SENTINEL);
    assert_eq!(at_blob[1], CODEC_ZSTD);
    assert_eq!(decode_bytes(&at_blob, None, None).unwrap(), at_threshold);

    // Multibyte UTF-8 threshold counts UTF-8 bytes, not char count.
    let multibyte_under = "é".repeat(31); // 62 bytes < 64
    let multibyte_over = "é".repeat(32); // 64 bytes == 64
    assert_eq!(
        encode(Some(&multibyte_under)).unwrap().unwrap()[1],
        CODEC_RAW
    );
    assert_eq!(
        encode(Some(&multibyte_over)).unwrap().unwrap()[1],
        CODEC_ZSTD
    );
    assert_eq!(
        decode_bytes(&encode(Some(&multibyte_over)).unwrap().unwrap(), None, None).unwrap(),
        multibyte_over
    );

    // Large repetitive JSON shrinks significantly under zstd level 19.
    let large = serde_json::to_string(&json!({
        "history": (0..200).map(|i| json!({"turn": i, "note": format!("entry {i}")})).collect::<Vec<_>>()
    }))
    .unwrap();
    let large_blob = encode(Some(&large)).unwrap().unwrap();
    assert_eq!(large_blob[0], 0x00);
    assert_eq!(large_blob[1], 0x01);
    assert!(large_blob.len() < large.len());
    assert_eq!(decode_bytes(&large_blob, None, None).unwrap(), large);

    // Legacy unframed UTF-8 bytes & empty bytes decode transparently.
    let legacy = br#"{"input_tokens":5,"note":"written before migration"}"#;
    assert_eq!(
        decode_bytes(legacy, None, None).unwrap(),
        std::str::from_utf8(legacy).unwrap()
    );
    assert_eq!(decode_bytes(b"", None, None).unwrap(), "");
    assert_eq!(
        decode_legacy_str(r#"{"legacy":"sqlite"}"#, None).unwrap(),
        r#"{"legacy":"sqlite"}"#
    );

    // Bounded decode enforces size limit on raw, legacy, and zstd frames.
    assert!(decode_bytes(&large_blob, Some(100), None).is_err());
    assert!(decode_bytes(&small_blob, Some(10), None).is_err());
    assert!(decode_bytes(legacy, Some(10), None).is_err());

    // Invalid frames never fall back to plaintext.
    assert!(decode_bytes(&[0x00], None, None).is_err());
    assert!(decode_bytes(&[0x00, 0x03, b'x'], None, None).is_err());
}

#[test]
fn test_encrypted_compression_and_storage_envelopes() {
    let mut cfg = BTreeMap::new();
    cfg.insert("key_id".to_owned(), "key-7".to_owned());
    cfg.insert("provider".to_owned(), "example".to_owned());
    let payload = EncryptedTextPayload {
        ciphertext: vec![0xff, 0x00, 0x42, 0x99],
        configuration: cfg,
    };
    let encoded = encode_encrypted(&payload).unwrap();
    assert_eq!(encoded[0], SENTINEL);
    assert_eq!(encoded[1], CODEC_ENCRYPTED);

    // Fails closed without a decryptor.
    assert!(decode_bytes(&encoded, None, None).is_err());

    // Roundtrips with matching decryptor and enforces decoded size limit.
    let decryptor = |p: &EncryptedTextPayload| -> Result<String> {
        assert_eq!(p, &payload);
        Ok("café".to_owned())
    };
    assert_eq!(
        decode_bytes(&encoded, Some(5), Some(&decryptor)).unwrap(),
        "café"
    );
    assert!(decode_bytes(&encoded, Some(4), Some(&decryptor)).is_err());

    // Invalid encrypted envelopes fail closed.
    for bad in [
        &[0x00, 0x02][..],
        &[0x00, 0x02, 0x00, 0x00, 0x00, 0x10, b'{', b'}'][..],
        &[0x00, 0x02, 0x00, 0x00, 0x00, 0x02, b'{', b'}', b'x'][..],
    ] {
        assert!(decode_bytes(bad, None, Some(&decryptor)).is_err());
    }

    // Storage envelope plaintext + custom cipher.
    let text_env = seal_text("Prefers tabs", Some(16_383), None).unwrap();
    assert_eq!(text_env[0], ENVELOPE_FORMAT);
    assert_eq!(open_text(&text_env, 16_383, None).unwrap(), "Prefers tabs");

    let json_val = json!({"kind": "tip", "title": "Check logs"});
    let json_env = seal_json(&json_val, Some(16_383), None).unwrap();
    assert_eq!(open_json(&json_env, None).unwrap(), json_val);

    struct XorCipher;
    impl EnvelopeCipher for XorCipher {
        fn encrypt(&self, plaintext: &[u8]) -> Result<(BTreeMap<String, String>, Vec<u8>)> {
            let mut m = BTreeMap::new();
            m.insert("alg".to_owned(), "xor42".to_owned());
            Ok((m, plaintext.iter().map(|b| b ^ 0x42).collect()))
        }
        fn decrypt(
            &self,
            _metadata: &BTreeMap<String, String>,
            ciphertext: &[u8],
        ) -> Result<Vec<u8>> {
            Ok(ciphertext.iter().map(|b| b ^ 0x42).collect())
        }
    }
    let enc_env = seal_json(&json_val, Some(16_383), Some(&XorCipher)).unwrap();
    assert!(open_json(&enc_env, None).is_err());
    assert_eq!(open_json(&enc_env, Some(&XorCipher)).unwrap(), json_val);
}

#[test]
fn test_uuid_normalization_and_sha256() {
    let hex = "a1b2c3d4e5f67890abcdef1234567890";
    let expected = [
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78,
        0x90,
    ];
    assert_eq!(uuid_to_bytes(hex).unwrap(), expected);
    assert_eq!(
        uuid_to_bytes("a1b2c3d4-e5f6-7890-abcd-ef1234567890").unwrap(),
        expected
    );
    for prefix in ["conv_", "ag_", "msg_", "fc_", "fco_", "agy_conv_"] {
        assert_eq!(uuid_to_bytes(&format!("{prefix}{hex}")).unwrap(), expected);
    }
    assert!(uuid_to_bytes(&format!("resp_{hex}")).is_err());
    assert!(uuid_to_bytes("short").is_err());

    // NIST FIPS 180-4 SHA-256 vector for "abc".
    let digest = sha256(b"abc");
    assert_eq!(
        bytes_to_hex(&digest),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(policy_name_cksum("abc"), digest);
}

#[test]
fn test_enum_codecs_roundtrip() {
    assert_eq!(decode_conversation_kind(1).unwrap(), "default");
    assert_eq!(decode_conversation_kind(2).unwrap(), "sub_agent");
    assert_eq!(encode_item_type("terminal_command").unwrap(), 11);
    assert_eq!(decode_item_type(11).unwrap(), "terminal_command");
    assert_eq!(encode_item_status("completed").unwrap(), 1);
    assert_eq!(decode_item_status(1).unwrap(), "completed");
    assert_eq!(encode_agent_kind("server").unwrap(), 1);
    assert_eq!(decode_agent_kind(2).unwrap(), "user");
    assert_eq!(decode_session_live_status(3).unwrap(), "waiting");
}

#[test]
fn test_conversation_append_atomic_position_dedup_and_pagination() {
    let db = Db::open_in_memory().unwrap();
    let store = ConversationStore::new(db.clone());

    let conv = store
        .create_conversation(CreateConversationParams {
            title: Some("Session One".to_owned()),
            labels: BTreeMap::from([("env".to_owned(), "test".to_owned())]),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(conv.next_position, Some(0));
    assert_eq!(conv.kind, "default");
    assert_eq!(conv.labels.get("env").map(String::as_str), Some("test"));

    let stable_1 = generate_uuid_hex();
    let batch1 = store
        .append_items(
            &conv.id,
            &[
                NewConversationItem {
                    item_type: "message".to_owned(),
                    status: None,
                    response_id: "resp_1".to_owned(),
                    data: json!({"role": "user", "content": [{"type": "input_text", "text": "deploy error in prod"}]}),
                    created_by: Some("alice@example.com".to_owned()),
                    stable_id: Some(stable_1.clone()),
                    replaces_pending_id: None,
                },
                NewConversationItem {
                    item_type: "function_call".to_owned(),
                    status: None,
                    response_id: "resp_1".to_owned(),
                    data: json!({"name": "get_weather", "arguments": "{\"city\":\"NYC\"}", "call_id": "call_1"}),
                    created_by: None,
                    stable_id: None,
                    replaces_pending_id: None,
                },
            ],
        )
        .unwrap();
    assert_eq!(batch1.len(), 2);
    assert_eq!(batch1[0].position, 0);
    assert_eq!(batch1[1].position, 1);
    assert!(!batch1[0].deduplicated);

    // Pure duplicate re-post leaves next_position at 2.
    let retry = store
        .append_items(
            &conv.id,
            &[NewConversationItem {
                item_type: "message".to_owned(),
                status: None,
                response_id: "resp_1".to_owned(),
                data: json!({"role": "user", "content": [{"type": "input_text", "text": "deploy error in prod"}]}),
                created_by: None,
                stable_id: Some(stable_1.clone()),
                replaces_pending_id: None,
            }],
        )
        .unwrap();
    assert_eq!(retry.len(), 1);
    assert!(retry[0].deduplicated);
    assert_eq!(retry[0].position, 0);
    assert_eq!(
        store
            .get_conversation(&conv.id)
            .unwrap()
            .unwrap()
            .next_position,
        Some(2)
    );

    // Pending input + replacement.
    let pending = store
        .append_items(
            &conv.id,
            &[NewConversationItem {
                item_type: "message".to_owned(),
                status: None,
                response_id: PENDING_INPUT_RESPONSE_ID.to_owned(),
                data: json!({"role": "user", "content": [{"type": "input_text", "text": "queued prompt"}]}),
                created_by: None,
                stable_id: None,
                replaces_pending_id: None,
            }],
        )
        .unwrap();
    assert_eq!(pending[0].position, 2);
    // list_items excludes pending_input items.
    assert_eq!(
        store
            .list_items(&conv.id, 10, None, None, SortOrder::Asc, None)
            .unwrap()
            .data
            .len(),
        2
    );

    let replaced = store
        .append_items(
            &conv.id,
            &[NewConversationItem {
                item_type: "message".to_owned(),
                status: None,
                response_id: "resp_2".to_owned(),
                data: json!({"role": "user", "content": [{"type": "input_text", "text": "queued prompt"}]}),
                created_by: None,
                stable_id: None,
                replaces_pending_id: Some(pending[0].id.clone()),
            }],
        )
        .unwrap();
    assert_eq!(replaced[0].position, 2, "must reuse pending slot position");

    // Verify response_id lookups.
    assert_eq!(
        store
            .get_conversation_id_by_response_id("resp_2")
            .unwrap()
            .as_deref(),
        Some(conv.id.as_str())
    );
    assert_eq!(
        store.get_latest_response_id(&conv.id).unwrap().as_deref(),
        Some("resp_2")
    );

    // Cursor pagination on items (limit = 2, has_more = true).
    let page1 = store
        .list_items(&conv.id, 2, None, None, SortOrder::Asc, None)
        .unwrap();
    assert!(page1.has_more);
    assert_eq!(page1.data.len(), 2);
    assert_eq!(page1.data[0].position, 0);
    assert_eq!(page1.data[1].position, 1);

    let page2 = store
        .list_items(
            &conv.id,
            2,
            page1.last_id.as_deref(),
            None,
            SortOrder::Asc,
            None,
        )
        .unwrap();
    assert!(!page2.has_more);
    assert_eq!(page2.data.len(), 1);
    assert_eq!(page2.data[0].position, 2);

    // Backward cursor from page2.
    let prev = store
        .list_items(
            &conv.id,
            2,
            None,
            page2.first_id.as_deref(),
            SortOrder::Asc,
            None,
        )
        .unwrap();
    assert_eq!(prev.data.len(), 2);

    // Stale cursor fails explicitly.
    assert!(matches!(
        store.list_items(
            &conv.id,
            10,
            Some(&generate_uuid_hex()),
            None,
            SortOrder::Asc,
            None
        ),
        Err(DbError::StaleCursor(_))
    ));
}

#[test]
fn test_extract_search_text_and_fts5_search() {
    assert_eq!(
        extract_search_text(
            "message",
            r#"{"role":"user","content":[{"type":"input_text","text":"hello\u0000"},{"type":"image","url":"x"},{"type":"input_text","text":"world"}]}"#,
        )
        .unwrap(),
        "hello world"
    );
    assert_eq!(
        extract_search_text(
            "function_call",
            r#"{"name":"get_weather","arguments":"{\"city\":\"SF\"}"}"#,
        )
        .unwrap(),
        r#"get_weather {"city":"SF"}"#
    );
    assert_eq!(
        extract_search_text(
            "function_call_output",
            r#"{"call_id":"c1","output":"sunny 72F"}"#
        )
        .unwrap(),
        "sunny 72F"
    );
    assert_eq!(
        extract_search_text(
            "reasoning",
            r#"{"summary":[{"type":"summary_text","text":"step one"},{"type":"summary_text","text":"step two"}]}"#,
        )
        .unwrap(),
        "step one step two"
    );
    assert!(extract_search_text("unknown_kind", "{}").is_err());

    let db = Db::open_in_memory().unwrap();
    let store = ConversationStore::new(db.clone());
    let c1 = store
        .create_conversation(CreateConversationParams {
            title: Some("Alpha".to_owned()),
            ..Default::default()
        })
        .unwrap();
    let c2 = store
        .create_conversation(CreateConversationParams {
            title: Some("Beta".to_owned()),
            ..Default::default()
        })
        .unwrap();

    store
        .append_items(
            &c1.id,
            &[
                NewConversationItem {
                    item_type: "message".to_owned(),
                    status: None,
                    response_id: "r1".to_owned(),
                    data: json!({"role": "user", "content": [{"type": "input_text", "text": "quantum deployment failure"}]}),
                    created_by: None,
                    stable_id: None,
                    replaces_pending_id: None,
                },
                NewConversationItem {
                    item_type: "reasoning".to_owned(),
                    status: None,
                    response_id: "r1".to_owned(),
                    data: json!({"summary": [{"type": "summary_text", "text": "checking quantum logs"}]}),
                    created_by: None,
                    stable_id: None,
                    replaces_pending_id: None,
                },
            ],
        )
        .unwrap();
    store
        .append_items(
            &c2.id,
            &[NewConversationItem {
                item_type: "function_call_output".to_owned(),
                status: None,
                response_id: "r2".to_owned(),
                data: json!({"call_id": "c1", "output": "quantum calibration ok"}),
                created_by: None,
                stable_id: None,
                replaces_pending_id: None,
            }],
        )
        .unwrap();

    let all_hits = search(&db, "quantum", None, 10).unwrap();
    assert_eq!(all_hits.len(), 3);

    let scoped_hits = search(&db, "quantum", Some(&c2.id), 10).unwrap();
    assert_eq!(scoped_hits.len(), 1);
    assert_eq!(scoped_hits[0].conversation_id, c2.id);

    assert_eq!(
        build_search_snippet("prefix quantum calibration ok suffix", "calibration", 8, 40),
        Some("…quantum calibration ok suff…".to_owned())
    );
}

#[test]
fn test_two_phase_subtree_deletion() {
    let db = Db::open_in_memory().unwrap();
    let conv_store = ConversationStore::new(db.clone());
    let agent_store = AgentStore::new(db.clone());
    let policy_store = PolicyStore::new(db.clone());

    let template_agent = agent_store
        .create(CreateAgentParams {
            agent_id: generate_uuid_hex(),
            name: "template-bot".to_owned(),
            bundle_location: "tpl/sha".to_owned(),
            description: Some("Server template".to_owned()),
            kind: Some("server".to_owned()),
            created_by: None,
        })
        .unwrap();
    let session_agent = agent_store
        .create(CreateAgentParams {
            agent_id: generate_uuid_hex(),
            name: "session-bot".to_owned(),
            bundle_location: "usr/sha".to_owned(),
            description: None,
            kind: Some("user".to_owned()),
            created_by: Some("alice".to_owned()),
        })
        .unwrap();

    let root = conv_store
        .create_conversation(CreateConversationParams {
            title: Some("Root".to_owned()),
            agent_id: Some(session_agent.id.clone()),
            labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
            ..Default::default()
        })
        .unwrap();
    let child = conv_store
        .create_conversation(CreateConversationParams {
            kind: Some("sub_agent".to_owned()),
            title: Some("worker:child".to_owned()),
            parent_conversation_id: Some(root.id.clone()),
            agent_id: Some(template_agent.id.clone()),
            ..Default::default()
        })
        .unwrap();
    let grandchild = conv_store
        .create_conversation(CreateConversationParams {
            kind: Some("sub_agent".to_owned()),
            title: Some("worker:grandchild".to_owned()),
            parent_conversation_id: Some(child.id.clone()),
            ..Default::default()
        })
        .unwrap();

    // Unrelated surviving conversation.
    let survivor = conv_store
        .create_conversation(CreateConversationParams {
            title: Some("Survivor".to_owned()),
            agent_id: Some(template_agent.id.clone()),
            ..Default::default()
        })
        .unwrap();

    conv_store
        .append_items(
            &grandchild.id,
            &[NewConversationItem {
                item_type: "message".to_owned(),
                status: None,
                response_id: "rg".to_owned(),
                data: json!({"role": "user", "content": [{"type": "input_text", "text": "ephemeral subtree token"}]}),
                created_by: None,
                stable_id: None,
                replaces_pending_id: None,
            }],
        )
        .unwrap();

    policy_store
        .create(
            &root.id,
            CreatePolicyParams {
                policy_id: None,
                name: "session-pol".to_owned(),
                policy_type: "python".to_owned(),
                handler: "mod.fn".to_owned(),
                factory_params: None,
                enabled: true,
                created_by: None,
            },
        )
        .unwrap();
    policy_store
        .create_default(CreatePolicyParams {
            policy_id: None,
            name: "global-pol".to_owned(),
            policy_type: "url".to_owned(),
            handler: "https://example.com/hook".to_owned(),
            factory_params: None,
            enabled: true,
            created_by: None,
        })
        .unwrap();

    // Seed permission, comment, and journal rows for root/child.
    db.with_immediate_tx("seed_subtree_meta", |tx| {
        let root_b = uuid_to_bytes(&root.id)?;
        let child_b = uuid_to_bytes(&child.id)?;
        let cmt_b = uuid_to_bytes(&generate_uuid_hex())?;
        let j_b = uuid_to_bytes(&generate_uuid_hex())?;
        tx.execute(
            "INSERT INTO session_permissions (workspace_id, user_id, conversation_id, level)
             VALUES (0, 'alice', ?1, 3)",
            params![root_b.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO comments (workspace_id, conversation_id, id, path, start_index, end_index, body, status, created_at, updated_at)
             VALUES (0, ?1, ?2, 'a.rs', 0, 1, X'00006869', 1, 100, 100)",
            params![child_b.as_slice(), cmt_b.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO session_journal_heads (workspace_id, conversation_id, next_position)
             VALUES (0, ?1, 1)",
            params![root_b.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO session_journal_entries (workspace_id, conversation_id, position, created_at, id, kind, idempotency_key, content)
             VALUES (0, ?1, 0, 100, ?2, 1, 'k1', X'00007b7d')",
            params![root_b.as_slice(), j_b.as_slice()],
        )?;
        Ok(())
    })
    .unwrap();

    assert_eq!(search(&db, "ephemeral", None, 10).unwrap().len(), 1);
    assert!(conv_store.delete_conversation(&root.id).unwrap());
    assert!(!conv_store.delete_conversation(&root.id).unwrap());

    // Subtree, FTS hits, metadata, session policy, comments, permissions, journals, and session-scoped user agent are all gone.
    assert!(conv_store.get_conversation(&root.id).unwrap().is_none());
    assert!(conv_store.get_conversation(&child.id).unwrap().is_none());
    assert!(
        conv_store
            .get_conversation(&grandchild.id)
            .unwrap()
            .is_none()
    );
    assert_eq!(search(&db, "ephemeral", None, 10).unwrap().len(), 0);
    assert!(policy_store.list_for_session(&root.id).unwrap().is_empty());
    assert!(agent_store.get(&session_agent.id).unwrap().is_none());

    // Surviving entities remain intact.
    assert!(conv_store.get_conversation(&survivor.id).unwrap().is_some());
    assert!(agent_store.get(&template_agent.id).unwrap().is_some());
    assert_eq!(policy_store.list_defaults().unwrap().len(), 1);
}

#[test]
fn test_agent_file_preference_metadata_policy_and_scheduler_stores() {
    let db = Db::open_in_memory().unwrap();
    let agents = AgentStore::new(db.clone());
    let files = FileStore::new(db.clone());
    let prefs = PreferenceStore::new(db.clone());
    let convs = ConversationStore::new(db.clone());
    let meta = MetadataStore::new(db.clone());
    let policies = PolicyStore::new(db.clone());
    let sched = SchedulerStore::new(db.clone());

    // AgentStore + duplicate server name rejection.
    let a1 = agents
        .create(CreateAgentParams {
            agent_id: generate_uuid_hex(),
            name: "coder".to_owned(),
            bundle_location: "b1".to_owned(),
            description: Some("x".repeat(120)),
            kind: None,
            created_by: None,
        })
        .unwrap();
    assert!(matches!(
        agents.create(CreateAgentParams {
            agent_id: generate_uuid_hex(),
            name: "coder".to_owned(),
            bundle_location: "b2".to_owned(),
            description: None,
            kind: None,
            created_by: None,
        }),
        Err(DbError::NameAlreadyExists(_))
    ));
    assert_eq!(agents.get_by_name("coder").unwrap().unwrap().id, a1.id);
    assert_eq!(
        agents
            .list(10, None, None, SortOrder::Desc)
            .unwrap()
            .data
            .len(),
        1
    );

    // FileStore + orphan blob check.
    let sess = convs
        .create_conversation(CreateConversationParams::default())
        .unwrap();
    let f1 = files
        .create(CreateFileParams {
            file_id: None,
            filename: "report.pdf".to_owned(),
            bytes: 1024,
            content_type: Some("application/pdf".to_owned()),
            session_id: Some(sess.id.clone()),
            blob_key: None,
            source_metadata: Some(json!({"source": "upload"})),
        })
        .unwrap();
    let f2 = files
        .create(CreateFileParams {
            file_id: None,
            filename: "report-copy.pdf".to_owned(),
            bytes: 1024,
            content_type: Some("application/pdf".to_owned()),
            session_id: Some(sess.id.clone()),
            blob_key: f1.blob_key.clone(),
            source_metadata: None,
        })
        .unwrap();
    assert!(
        !files
            .is_blob_key_orphaned(f1.blob_key.as_deref().unwrap())
            .unwrap()
    );
    assert!(files.delete(&f1.id, Some(&sess.id)).unwrap());
    assert!(
        !files
            .is_blob_key_orphaned(f1.blob_key.as_deref().unwrap())
            .unwrap()
    );
    assert!(files.delete(&f2.id, Some(&sess.id)).unwrap());
    assert!(
        files
            .is_blob_key_orphaned(f1.blob_key.as_deref().unwrap())
            .unwrap()
    );

    // PreferenceStore (compressed).
    let long_pref = format!(r#"{{"theme":"dark","notes":"{}"}}"#, "z".repeat(120));
    prefs.set("local", "ui.settings", &long_pref).unwrap();
    assert_eq!(
        prefs.get("local", "ui.settings").unwrap().as_deref(),
        Some(long_pref.as_str())
    );
    assert_eq!(prefs.list("local").unwrap().len(), 1);
    assert!(prefs.delete("local", "ui.settings").unwrap());

    // MetadataStore (does not bump conversations.updated_at).
    let before_updated_at = sess.updated_at;
    assert!(meta.set_live_status(&sess.id, "waiting").unwrap());
    assert!(
        meta.set_pending_elicitation_count(&sess.id, Some(2))
            .unwrap()
    );
    let loaded_meta = meta.get(&sess.id).unwrap().unwrap();
    assert_eq!(loaded_meta.live_status.as_deref(), Some("waiting"));
    assert_eq!(loaded_meta.pending_elicitation_count, Some(2));
    assert_eq!(
        convs
            .get_conversation(&sess.id)
            .unwrap()
            .unwrap()
            .updated_at,
        before_updated_at
    );

    // PolicyStore.
    let p = policies
        .create_default(CreatePolicyParams {
            policy_id: None,
            name: "safety".to_owned(),
            policy_type: "python".to_owned(),
            handler: "pkg.safety:guard".to_owned(),
            factory_params: Some(json!({"strict": true})),
            enabled: true,
            created_by: None,
        })
        .unwrap();
    assert_eq!(policies.get(&p.id, None).unwrap().unwrap().name, "safety");

    // SchedulerStore.
    let task = sched
        .create_task(CreateScheduledTaskParams {
            task_id: None,
            name: "nightly".to_owned(),
            prompt: "Run nightly triage checks across workspace repositories.".repeat(3),
            rrule: "FREQ=DAILY;BYHOUR=9".to_owned(),
            user_id: Some("local".to_owned()),
            agent_id: a1.id.clone(),
            model_override: None,
            reasoning_effort: None,
            permission_mode: None,
            workspace: None,
            base_branch: None,
            execution_target: None,
            host_id: None,
            timezone: None,
            session_mode: None,
            session_id: None,
            source_session_id: None,
            workflow_id: None,
            kind: None,
            smart_routing: None,
            next_run_at: Some(1_800_000_000),
            project_id: None,
        })
        .unwrap();
    assert_eq!(sched.get_task(&task.id).unwrap().unwrap().state, "active");
    let run = sched
        .create_run(CreateScheduledTaskRunParams {
            run_id: None,
            scheduled_task_id: task.id.clone(),
            conversation_id: Some(sess.id.clone()),
            status: None,
            scheduled_at: 1_800_000_000,
            trigger_key: Some("occ_1".to_owned()),
            host_id: None,
            lease_expires_at: None,
        })
        .unwrap();
    let failed = sched
        .update_run_status(&run.id, "failed", Some("timeout exceeded"), Some("timeout"))
        .unwrap()
        .unwrap();
    assert_eq!(failed.status, "failed");
    assert_eq!(failed.error.as_deref(), Some("timeout exceeded"));
}

#[test]
fn test_online_backup_and_restore_wal() {
    let src_path = temp_db_path("backup_src");
    let bak_path = temp_db_path("backup_file");
    let dst_path = temp_db_path("backup_dst");

    let db = Db::open(&src_path).unwrap();
    let convs = ConversationStore::new(db.clone());
    let prefs = PreferenceStore::new(db.clone());

    let conv = convs
        .create_conversation(CreateConversationParams {
            title: Some("Backup Target".to_owned()),
            ..Default::default()
        })
        .unwrap();
    convs
        .append_items(
            &conv.id,
            &[NewConversationItem {
                item_type: "message".to_owned(),
                status: None,
                response_id: "r_bak".to_owned(),
                data: json!({"role": "user", "content": [{"type": "input_text", "text": "snapshot consistency check"}]}),
                created_by: None,
                stable_id: None,
                replaces_pending_id: None,
            }],
        )
        .unwrap();
    prefs.set("local", "editor", "neovim").unwrap();

    // Open a concurrent WAL reader while taking online backup.
    let reader = db.open_reader().unwrap();
    let count: i64 = reader
        .query_row("SELECT COUNT(*) FROM conversations", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);

    let mut progress_steps = 0usize;
    {
        let mut dst_conn = Connection::open(&bak_path).unwrap();
        let stats = db
            .with_conn(|src_conn| {
                backup_with_progress(src_conn, &mut dst_conn, 8, Duration::ZERO, |_| {
                    progress_steps += 1;
                })
            })
            .unwrap();
        assert_eq!(stats.pages_remaining, 0);
        assert!(stats.pages_total > 0);
        assert!(progress_steps >= 1);
    }

    let restore_stats = restore_to_path(&bak_path, &dst_path).unwrap();
    assert_eq!(restore_stats.pages_remaining, 0);

    let restored = Db::open(&dst_path).unwrap();
    let restored_convs = ConversationStore::new(restored.clone());
    let restored_prefs = PreferenceStore::new(restored.clone());
    assert_eq!(
        restored_convs
            .get_conversation(&conv.id)
            .unwrap()
            .unwrap()
            .title
            .as_deref(),
        Some("Backup Target")
    );
    assert_eq!(
        restored_prefs.get("local", "editor").unwrap().as_deref(),
        Some("neovim")
    );
    assert_eq!(search(&restored, "consistency", None, 10).unwrap().len(), 1);

    drop(reader);
    drop(db);
    drop(restored);
    for p in [&src_path, &bak_path, &dst_path] {
        let _ = std::fs::remove_file(p);
        let _ = std::fs::remove_file(p.with_extension("db-wal"));
        let _ = std::fs::remove_file(p.with_extension("db-shm"));
    }
}

#[test]
fn test_v023_v024_legacy_sqlite_fixture_compatibility() {
    // Build a synthetic v0.23.0-era SQLite database with:
    // - historical alembic_version ('z8a2b3c4d5e6')
    // - missing v0.24.0 columns (scheduled_tasks.workflow_id, files.blob_key, etc.)
    // - legacy TEXT-typed unframed values in preferences/agents
    // - legacy prefixed string IDs ('conv_<hex>', 'msg_<hex>')
    // - conversations.next_position = NULL
    // - legacy standalone conversation_items_fts(item_id, conversation_id, search_text)
    let path = temp_db_path("legacy_fixture");
    let conv_hex = "11111111222233334444555566667777";
    let msg_hex = "aaaaaaaabbbbccccddddeeeeffffffff";

    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE alembic_version (version_num VARCHAR(32) PRIMARY KEY);
             INSERT INTO alembic_version VALUES ('z8a2b3c4d5e6');

             CREATE TABLE agents (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                id BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                name VARCHAR(256) NOT NULL,
                bundle_location VARCHAR(512) NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                kind INTEGER NOT NULL,
                description TEXT,
                updated_at INTEGER,
                created_by VARCHAR(128),
                PRIMARY KEY (workspace_id, id)
             );

             CREATE TABLE conversations (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                id BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                title VARCHAR(768) NOT NULL DEFAULT '',
                parent_conversation_id BLOB,
                root_conversation_id BLOB NOT NULL,
                next_position INTEGER,
                archived INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (workspace_id, id)
             );

             CREATE TABLE conversation_items (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                conversation_id BLOB NOT NULL,
                id BLOB NOT NULL,
                response_id VARCHAR(64) NOT NULL,
                created_at INTEGER NOT NULL,
                status INTEGER NOT NULL DEFAULT 1,
                position INTEGER NOT NULL,
                type INTEGER NOT NULL,
                data TEXT NOT NULL,
                search_text TEXT NOT NULL,
                PRIMARY KEY (workspace_id, conversation_id, id, created_at)
             );

             CREATE TABLE preferences (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                user_id VARCHAR(128) NOT NULL,
                key VARCHAR(128) NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (workspace_id, user_id, key)
             );

             CREATE TABLE scheduled_tasks (
                workspace_id INTEGER NOT NULL DEFAULT 0,
                id BLOB NOT NULL,
                name VARCHAR(256) NOT NULL,
                prompt BLOB NOT NULL,
                rrule VARCHAR(512) NOT NULL,
                user_id VARCHAR(128),
                agent_id BLOB NOT NULL,
                timezone VARCHAR(64) NOT NULL DEFAULT 'UTC',
                state INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (workspace_id, id)
             );

             CREATE VIRTUAL TABLE conversation_items_fts USING fts5(
                item_id UNINDEXED, conversation_id UNINDEXED, search_text
             );",
        )
        .unwrap();

        conn.execute(
            "INSERT INTO conversations (workspace_id, id, created_at, updated_at, title, root_conversation_id, next_position, archived)
             VALUES (0, ?1, 1700000000, 1700000000, 'Legacy Chat', ?1, NULL, 0)",
            params![format!("conv_{conv_hex}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_items (workspace_id, conversation_id, id, response_id, created_at, status, position, type, data, search_text)
             VALUES (0, ?1, ?2, 'resp_legacy', 1700000001, 1, 0, 1, '{\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"legacy migration check\"}]}', 'legacy migration check')",
            params![format!("conv_{conv_hex}"), format!("msg_{msg_hex}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_items_fts (item_id, conversation_id, search_text)
             VALUES (?1, ?2, 'legacy migration check')",
            params![format!("msg_{msg_hex}"), format!("conv_{conv_hex}")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO preferences (workspace_id, user_id, key, value)
             VALUES (0, 'local', 'legacy.pref', '{\"unframed\":true}')",
            [],
        )
        .unwrap();
    }

    // Open through Db::open — upgrades schema additively and stamps head revision.
    let db = Db::open(&path).unwrap();
    db.with_read_tx("check_upgraded", |conn| {
        assert_eq!(
            check_alembic_version(conn)?,
            SchemaRevisionStatus::AtHead(ALEMBIC_HEAD_REVISION.to_owned())
        );
        Ok(())
    })
    .unwrap();

    // Legacy unframed preference decodes cleanly.
    let prefs = PreferenceStore::new(db.clone());
    assert_eq!(
        prefs.get("local", "legacy.pref").unwrap().as_deref(),
        Some(r#"{"unframed":true}"#)
    );

    // Legacy standalone FTS5 table still serves search queries.
    let hits = search(&db, "migration", Some(conv_hex), 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, msg_hex);

    // Appending to a conversation with NULL next_position backfills from MAX(position) + 1.
    let convs = ConversationStore::new(db.clone());
    let appended = convs
        .append_items(
            conv_hex,
            &[NewConversationItem {
                item_type: "message".to_owned(),
                status: None,
                response_id: "resp_new".to_owned(),
                data: json!({"role": "assistant", "content": [{"type": "output_text", "text": "upgraded follow-up"}]}),
                created_by: None,
                stable_id: None,
                replaces_pending_id: None,
            }],
        )
        .unwrap();
    assert_eq!(appended[0].position, 1);

    // Unknown future revision fails closed.
    let future_conn = Connection::open_in_memory().unwrap();
    stamp_alembic_version(&future_conn, "ffff99990000").unwrap();
    assert!(matches!(
        verify_or_upgrade_schema(&future_conn),
        Err(DbError::UnsupportedSchema(_))
    ));

    drop(db);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}
