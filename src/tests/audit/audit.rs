use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::audit::{
    AuditError, AuditEvent, AuditEventDraft, AuditEventReader, AuditLogEntry, AuditOperation,
    AuditOutcome, AuditSequencer, AuditSink, InMemoryAuditSink, JsonlFileAuditSink,
    QuarantineReason, RevokeAuditError, audited_revoke_with,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_audit_path(tag: &str) -> PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("kastron_audit_test_{tag}_{pid}_{id}.jsonl"))
}

struct TempFileCleanup(PathBuf);

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn read_all_valid_seqs(path: &std::path::Path) -> Vec<u64> {
    let mut reader = AuditEventReader::open(path).expect("open audit event reader");
    let mut seqs = Vec::new();
    while let Some(entry) = reader.next_entry().expect("read entry") {
        if let AuditLogEntry::Valid(event) = entry {
            seqs.push(event.seq);
        }
    }
    seqs
}

#[tokio::test]
async fn in_memory_audit_sink_enforces_monotonic_seq_and_fault_injection() {
    let sink = InMemoryAuditSink::new();
    sink.append(AuditEvent::new(
        1,
        AuditOperation::Publish,
        "snapshot:v1",
        AuditOutcome::Committed,
    ))
    .await
    .expect("seq 1 succeeds");

    let err = sink
        .append(AuditEvent::new(
            1,
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("non-monotonic seq must fail");
    assert!(matches!(
        err,
        AuditError::NonMonotonicSequence {
            last_seq: 1,
            attempted_seq: 1
        }
    ));

    sink.inject_next_failure("simulated disk full");
    let err = sink
        .append(AuditEvent::new(
            2,
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("injected failure must trigger");
    assert!(matches!(err, AuditError::InjectedFailure { .. }));
    assert_eq!(sink.len(), 1);

    // 瞬时故障已清除，下一次追加恢复正常。
    sink.append(AuditEvent::new(
        2,
        AuditOperation::Publish,
        "snapshot:v2",
        AuditOutcome::Committed,
    ))
    .await
    .expect("subsequent append succeeds");
    assert_eq!(sink.len(), 2);
}

#[tokio::test]
async fn jsonl_file_audit_sink_persists_recovers_and_detects_corrupted_tail() {
    let path = temp_audit_path("recover");
    let _cleanup = TempFileCleanup(path.clone());

    {
        let (sink, initial_report) = JsonlFileAuditSink::open_and_recover(&path)
            .await
            .expect("open new audit log");
        assert!(initial_report.is_clean());
        assert_eq!(initial_report.valid_event_count, 0);

        sink.append(
            AuditEvent::new(
                1,
                AuditOperation::Publish,
                "snapshot:v1",
                AuditOutcome::Committed,
            )
            .with_target_version(1),
        )
        .await
        .expect("append event 1");

        sink.append(
            AuditEvent::new(
                2,
                AuditOperation::Rollback,
                "snapshot:v2",
                AuditOutcome::Committed,
            )
            .with_target_version(2)
            .with_reason("rollback smoke"),
        )
        .await
        .expect("append event 2");
    }

    // 重启重新打开：完整恢复 2 条事件。
    {
        let (sink, report) = JsonlFileAuditSink::open_and_recover(&path)
            .await
            .expect("reopen clean audit log");
        assert!(report.is_clean());
        assert_eq!(report.valid_event_count, 2);
        assert_eq!(report.last_valid_seq, Some(2));
        assert_eq!(sink.last_seq(), 2);
    }

    // 模拟进程崩溃在末尾留下半写无换行的损坏尾行。
    {
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(br#"{"seq":3,"timestamp_utc":"2026-11-27T00:00:00.000Z","oper"#)
            .unwrap();
        f.sync_data().unwrap();
    }

    let (sink, report) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("reopen with corrupted tail must report instead of panic");
    assert!(!report.is_clean());
    assert!(report.has_corrupted_tail());
    assert!(report.corrupted_middle_lines.is_empty());
    assert_eq!(report.valid_event_count, 2);
    assert_eq!(report.last_valid_seq, Some(2));
    assert!(sink.is_quarantined());
    let tail = report.corrupted_tail.as_ref().unwrap();
    assert_eq!(tail.line_number, 3);
    assert!(tail.digest_fnv1a64.starts_with("fnv1a64:"));

    // 显式截断损坏尾行后恢复洁净状态并继续追加 seq=3。
    let cleaned = sink
        .truncate_corrupted_tail()
        .await
        .expect("truncate corrupted tail");
    assert!(cleaned.is_clean());
    assert_eq!(cleaned.valid_event_count, 2);
    assert!(!sink.is_quarantined());

    sink.append(
        AuditEvent::new(
            3,
            AuditOperation::Publish,
            "snapshot:v3",
            AuditOutcome::Committed,
        )
        .with_target_version(3),
    )
    .await
    .expect("append seq 3 after tail repair");

    let final_report = sink.recover_and_verify().await.expect("final verify");
    assert!(final_report.is_clean());
    assert_eq!(final_report.valid_event_count, 3);
    assert_eq!(final_report.last_valid_seq, Some(3));
    assert_eq!(read_all_valid_seqs(&path), vec![1, 2, 3]);
}

#[tokio::test]
async fn jsonl_file_audit_sink_detects_corrupted_middle_line_and_quarantines() {
    let path = temp_audit_path("middle");
    let _cleanup = TempFileCleanup(path.clone());

    let e1 = serde_json::to_string(&AuditEvent::new(
        1,
        AuditOperation::Publish,
        "snapshot:v1",
        AuditOutcome::Committed,
    ))
    .unwrap();
    let e3 = serde_json::to_string(&AuditEvent::new(
        3,
        AuditOperation::Publish,
        "snapshot:v3",
        AuditOutcome::Committed,
    ))
    .unwrap();
    std::fs::write(&path, format!("{e1}\n{{not-valid-json}}\n{e3}\n")).unwrap();

    let (sink, report) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("open middle corruption must report");
    assert!(!report.is_clean());
    assert!(!report.has_corrupted_tail());
    assert_eq!(report.corrupted_middle_lines.len(), 1);
    assert_eq!(report.corrupted_middle_lines[0].line_number, 2);
    assert_eq!(report.valid_event_count, 2);
    assert!(sink.is_quarantined());

    let err = sink
        .append(AuditEvent::new(
            4,
            AuditOperation::Publish,
            "snapshot:v4",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("middle corruption must block blind append");
    assert!(matches!(
        err,
        AuditError::Quarantined {
            reason: QuarantineReason::CorruptedMiddleLines,
            ..
        }
    ));
}

#[tokio::test]
async fn jsonl_file_audit_sink_truncates_tail_safely_and_keeps_middle_quarantined() {
    let path = temp_audit_path("middle_and_tail");
    let _cleanup = TempFileCleanup(path.clone());

    let e1 = serde_json::to_string(&AuditEvent::new(
        1,
        AuditOperation::Publish,
        "snapshot:v1",
        AuditOutcome::Committed,
    ))
    .unwrap();
    let e3 = serde_json::to_string(&AuditEvent::new(
        3,
        AuditOperation::Publish,
        "snapshot:v3",
        AuditOutcome::Committed,
    ))
    .unwrap();
    // 文件包含：合法第 1 行 + 损坏第 2 行 + 合法第 3 行 + 无换行截断尾行（第 4 行）。
    std::fs::write(
        &path,
        format!("{e1}\n{{corrupt-middle}}\n{e3}\n{{\"seq\":4,\"broken"),
    )
    .unwrap();

    let (sink, report) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("open with middle + tail corruption");
    assert!(sink.has_unresolved_corrupted_tail());
    assert!(sink.is_quarantined());
    assert!(report.has_corrupted_tail());
    assert_eq!(report.corrupted_middle_lines.len(), 1);
    assert_eq!(report.valid_event_count, 2);

    // 未修复前严禁继续 append。
    let err = sink
        .append(AuditEvent::new(
            4,
            AuditOperation::Publish,
            "snapshot:v4",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("append must fail while quarantined");
    assert!(matches!(
        err,
        AuditError::Quarantined {
            reason: QuarantineReason::CorruptedMiddleAndTail,
            ..
        }
    ));

    // 截断尾行严格按尾行 byte_offset 截断，绝不误删中间损坏之后的合法第 3 行；
    // 且因历史中段损坏仍未处置，sink 继续保持隔离态禁止盲目追加。
    let repaired = sink
        .truncate_corrupted_tail()
        .await
        .expect("truncate tail only");
    assert!(!sink.has_unresolved_corrupted_tail());
    assert!(!repaired.has_corrupted_tail());
    assert_eq!(repaired.corrupted_middle_lines.len(), 1);
    assert_eq!(repaired.valid_event_count, 2);
    assert_eq!(read_all_valid_seqs(&path), vec![1, 3]);
    assert!(sink.is_quarantined());

    let still_blocked = sink
        .append(AuditEvent::new(
            4,
            AuditOperation::Publish,
            "snapshot:v4",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("middle corruption must keep sink quarantined after tail truncation");
    assert!(matches!(
        still_blocked,
        AuditError::Quarantined {
            reason: QuarantineReason::CorruptedMiddleLines,
            ..
        }
    ));
}

#[tokio::test]
async fn jsonl_file_audit_sink_detects_external_modification_and_quarantines() {
    let path = temp_audit_path("ext_mod");
    let _cleanup = TempFileCleanup(path.clone());

    let (sink, _) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("open sink");
    sink.append(AuditEvent::new(
        1,
        AuditOperation::Publish,
        "snapshot:v1",
        AuditOutcome::Committed,
    ))
    .await
    .expect("append seq 1");

    // 外部绕过写者往文件追加半行垃圾数据，写前偏移核对必须立即隔离。
    {
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"corrupt-external-bytes").unwrap();
        f.sync_data().unwrap();
    }

    let err = sink
        .append(AuditEvent::new(
            2,
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("external file length drift must quarantine sink");
    assert!(matches!(
        err,
        AuditError::Quarantined {
            reason: QuarantineReason::ExternalModification,
            ..
        }
    ));
    assert!(sink.is_quarantined());

    let repaired = sink
        .truncate_corrupted_tail()
        .await
        .expect("truncate external garbage tail");
    assert!(repaired.is_clean());
    assert!(!sink.is_quarantined());
    assert_eq!(repaired.valid_event_count, 1);
}

#[tokio::test]
async fn audited_revoke_blocks_credential_and_retains_pending_on_audit_failure() {
    let sink = Arc::new(InMemoryAuditSink::new());
    sink.set_always_fail(Some("audit volume readonly".to_owned()));
    let sequencer = AuditSequencer::new(sink.clone(), 0);
    let credential_revoked = Arc::new(AtomicBool::new(false));

    let flag = Arc::clone(&credential_revoked);
    let err = audited_revoke_with(
        &sequencer,
        "token:compromised-1",
        Some("incident-42".to_owned()),
        move || async move {
            flag.store(true, Ordering::Release);
            Ok::<bool, std::io::Error>(true)
        },
    )
    .await
    .expect_err("audit failure must surface structured compensation error");

    // 核心安全不变量：即使审计失败，凭据吊销也必须已立即生效，且待补记录留在序列器中。
    assert!(
        credential_revoked.load(Ordering::Acquire),
        "credential revocation MUST take effect before/despite audit failure"
    );
    assert_eq!(sequencer.pending_count(), 1);
    let original_id = match err {
        RevokeAuditError::AuditAppendFailedAfterRevoke {
            revoked,
            pending_record,
            audit_error,
        } => {
            assert!(revoked);
            assert_eq!(pending_record.draft.operation, AuditOperation::Revoke);
            assert_eq!(pending_record.draft.target, "token:compromised-1");
            assert_eq!(pending_record.draft.reason.as_deref(), Some("incident-42"));
            assert!(matches!(audit_error, AuditError::InjectedFailure { .. }));
            pending_record.draft.event_id
        }
        other => panic!("expected AuditAppendFailedAfterRevoke, got {other:?}"),
    };

    // 审计存储恢复后，下一次 append_next 自动以新严格递增序号补偿落盘待补吊销记录。
    sink.set_always_fail(None);
    let next_pub_seq = sequencer
        .append_next(AuditEventDraft::new(
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await
        .expect("recovery append flushes pending revocation first");
    assert_eq!(sequencer.pending_count(), 0);
    let events = sink.events();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0].compensates_event_id.as_deref(),
        Some(original_id.as_str())
    );
    assert!(events[0].seq < next_pub_seq);
}

#[cfg(feature = "auth")]
#[tokio::test]
async fn audited_revoke_api_key_immediately_rejects_key_despite_audit_failure() {
    use crate::audit::audited_revoke_api_key;
    use crate::{
        ApiKeyRecord, ApiKeyVerifier, AuthVerifier, InMemoryApiKeyStore, RouteId, X_API_KEY_HEADER,
    };

    let store = InMemoryApiKeyStore::new();
    store
        .insert(ApiKeyRecord::from_secret(
            "k_live",
            "top-secret-random-token-12345",
        ))
        .expect("insert key");
    let verifier = ApiKeyVerifier::new("api_key", store.clone());

    let make_parts = || {
        let req = http::Request::builder()
            .uri("/protected")
            .header(X_API_KEY_HEADER, "k_live.top-secret-random-token-12345")
            .body(())
            .unwrap();
        req.into_parts().0
    };
    let route_id = RouteId::new("test.route");

    // 吊销前验签通过。
    verifier
        .verify(&make_parts(), &route_id)
        .await
        .expect("key valid before revoke");

    // 审计存储故障下执行吊销：必须返回结构化补录错误，且立即阻断该 key 并保留在序列器队列中！
    let sink = Arc::new(InMemoryAuditSink::new());
    sink.set_always_fail(Some("disk full".to_owned()));
    let sequencer = AuditSequencer::new(sink.clone(), 0);
    let err = audited_revoke_api_key(&store, &sequencer, "k_live", Some("key leaked".to_owned()))
        .await
        .expect_err("audit failure must be reported");
    assert!(matches!(
        err,
        RevokeAuditError::AuditAppendFailedAfterRevoke { revoked: true, .. }
    ));
    assert_eq!(sequencer.pending_count(), 1);

    // 吊销后立即拒绝，绝不因审计失败而放行！
    assert!(
        verifier.verify(&make_parts(), &route_id).await.is_err(),
        "revoked API key MUST be rejected even when audit sink failed"
    );

    // 存储恢复后 flush_pending 自动补录。
    sink.set_always_fail(None);
    let flushed = sequencer.flush_pending().await.expect("flush pending");
    assert_eq!(flushed.len(), 1);
    assert_eq!(sequencer.pending_count(), 0);
    assert_eq!(sink.events().len(), 1);
    assert_eq!(sink.events()[0].target, "api_key:k_live");
}
