use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use crate::audit::file_sink::TestWriterFault;
use crate::audit::{
    AuditError, AuditEvent, AuditEventDraft, AuditEventReader, AuditLogEntry, AuditOperation,
    AuditOutcome, AuditSequencer, AuditSink, DEFAULT_MAX_EVENT_BYTES, InMemoryAuditSink,
    JsonlFileAuditSink, QuarantineReason, RevokeAuditError, audited_revoke_with,
};

static UNIT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_path(tag: &str) -> PathBuf {
    let id = UNIT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    std::env::temp_dir().join(format!("kastron_audit_unit_{tag}_{pid}_{id}.jsonl"))
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn h6_duplicate_writer_rejected_and_released_on_drop() {
    let path = temp_path("dup_writer");
    let _cleanup = TempFileGuard(path.clone());

    let (sink1, report) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("first writer opens cleanly");
    assert!(report.is_clean());

    let dup_err = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect_err("second independent writer on same path must fail");
    assert!(matches!(dup_err, AuditError::DuplicateWriter { .. }));

    drop(sink1);

    let (sink2, report2) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("reopen after drop must succeed");
    assert!(report2.is_clean());
    drop(sink2);
}

#[tokio::test]
async fn h6_cancelling_append_future_preserves_atomic_order_and_sequence() {
    let path = temp_path("cancel_append");
    let _cleanup = TempFileGuard(path.clone());

    let (sink, _) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("open sink");
    sink.inject_fault_for_test(TestWriterFault::AppendDelay(Duration::from_millis(80)))
        .await
        .expect("set delay");

    // 发起 seq=1 写入并在写线程完成前取消等待回执。
    let cancelled = tokio::time::timeout(
        Duration::from_millis(15),
        sink.append(AuditEvent::new(
            1,
            AuditOperation::Publish,
            "snapshot:v1",
            AuditOutcome::Committed,
        )),
    )
    .await;
    assert!(
        cancelled.is_err(),
        "outer wait should time out and drop future"
    );

    // 取消后紧接着尝试重复写 seq=1 必须被单写者拒绝，且写 seq=2 必须严格有序。
    sink.inject_fault_for_test(TestWriterFault::None)
        .await
        .expect("clear delay");

    let dup_seq_err = sink
        .append(AuditEvent::new(
            1,
            AuditOperation::Publish,
            "snapshot:v1-dup",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("writer must have committed seq=1 despite cancelled caller");
    assert!(matches!(
        dup_seq_err,
        AuditError::NonMonotonicSequence {
            last_seq: 1,
            attempted_seq: 1
        }
    ));

    sink.append(AuditEvent::new(
        2,
        AuditOperation::Publish,
        "snapshot:v2",
        AuditOutcome::Committed,
    ))
    .await
    .expect("seq=2 must succeed strictly after committed seq=1");

    let report = sink.recover_and_verify().await.expect("verify");
    assert!(report.is_clean());
    assert_eq!(report.valid_event_count, 2);
    assert_eq!(report.last_valid_seq, Some(2));
    assert_eq!(sink.last_seq(), 2);
}

#[tokio::test]
async fn h6_cancelling_truncate_future_never_truncates_subsequent_commits() {
    let path = temp_path("cancel_truncate");
    let _cleanup = TempFileGuard(path.clone());

    let e1 = serde_json::to_string(&AuditEvent::new(
        1,
        AuditOperation::Publish,
        "snapshot:v1",
        AuditOutcome::Committed,
    ))
    .unwrap();
    std::fs::write(&path, format!("{e1}\n{{\"seq\":2,\"partial")).unwrap();

    let (sink, report) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("open with corrupted tail");
    assert!(report.has_corrupted_tail());
    assert!(sink.is_quarantined());

    sink.inject_fault_for_test(TestWriterFault::TruncateDelay(Duration::from_millis(80)))
        .await
        .expect("inject truncate delay");

    // 调用方取消尾截断回执，单一写者仍原子完成截断并解除隔离，随后追加 seq=2 绝不被过时截断覆盖。
    let cancelled =
        tokio::time::timeout(Duration::from_millis(15), sink.truncate_corrupted_tail()).await;
    assert!(
        cancelled.is_err(),
        "truncate future should be dropped early"
    );

    sink.inject_fault_for_test(TestWriterFault::None)
        .await
        .expect("clear delay");

    sink.append(AuditEvent::new(
        2,
        AuditOperation::Publish,
        "snapshot:v2",
        AuditOutcome::Committed,
    ))
    .await
    .expect("append seq=2 succeeds cleanly after atomic tail truncation");

    let final_report = sink.recover_and_verify().await.expect("verify final");
    assert!(final_report.is_clean());
    assert_eq!(final_report.valid_event_count, 2);
    assert_eq!(final_report.last_valid_seq, Some(2));
}

#[tokio::test]
async fn h7_event_size_limit_and_partial_write_rollback_and_quarantine() {
    let path = temp_path("h7_faults");
    let _cleanup = TempFileGuard(path.clone());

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
    let offset_after_1 = sink.committed_offset();

    // 1. 超过单条事件 64 KiB 硬上限必须返回结构化 EventTooLarge 且不污染文件。
    let huge_reason = "x".repeat(DEFAULT_MAX_EVENT_BYTES + 128);
    let too_large = sink
        .append(
            AuditEvent::new(
                2,
                AuditOperation::Publish,
                "snapshot:v2",
                AuditOutcome::Committed,
            )
            .with_reason(huge_reason),
        )
        .await
        .expect_err("oversized event must be rejected");
    assert!(matches!(too_large, AuditError::EventTooLarge { .. }));
    assert!(!sink.is_quarantined());
    assert_eq!(sink.committed_offset(), offset_after_1);

    // 2. 部分写失败但回滚成功：文件长度回到 offset_after_1，未隔离，后续 seq=2 可正常写入。
    sink.inject_fault_for_test(TestWriterFault::PartialWriteFail)
        .await
        .expect("inject partial write");
    let io_err = sink
        .append(AuditEvent::new(
            2,
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("partial write must error");
    assert!(matches!(io_err, AuditError::Io { .. }));
    assert!(!sink.is_quarantined());
    assert_eq!(sink.committed_offset(), offset_after_1);
    assert_eq!(std::fs::metadata(&path).unwrap().len(), offset_after_1);

    sink.append(AuditEvent::new(
        2,
        AuditOperation::Publish,
        "snapshot:v2",
        AuditOutcome::Committed,
    ))
    .await
    .expect("clean rollback allows seq=2 retry");
    assert_eq!(sink.last_seq(), 2);

    // 3. write_all 成功但 sync_data 失败：必须进入 SyncUncertain 隔离态并保留可核对状态。
    sink.inject_fault_for_test(TestWriterFault::SyncDataFail)
        .await
        .expect("inject sync_data fail");
    let sync_err = sink
        .append(AuditEvent::new(
            3,
            AuditOperation::Publish,
            "snapshot:v3",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("sync_data failure must return SyncUncertain");
    assert!(matches!(sync_err, AuditError::SyncUncertain { seq: 3, .. }));
    assert!(sink.is_quarantined());
    let q = sink.quarantine_state().expect("quarantine state present");
    assert_eq!(q.reason, QuarantineReason::SyncUncertain);
    assert_eq!(q.uncertain_commit.as_ref().map(|u| u.seq), Some(3));

    // 隔离期间拒绝后续任何写入。
    let blocked = sink
        .append(AuditEvent::new(
            4,
            AuditOperation::Publish,
            "snapshot:v4",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("quarantined sink must reject append");
    assert!(matches!(
        blocked,
        AuditError::Quarantined {
            reason: QuarantineReason::SyncUncertain,
            ..
        }
    ));

    // H7：SyncUncertain 隔离期间调用 truncate_corrupted_tail() 必须明确拒绝，绝不误清 SyncUncertain 隔离。
    let trunc_rejected = sink
        .truncate_corrupted_tail()
        .await
        .expect_err("truncate_corrupted_tail must refuse to clear SyncUncertain quarantine");
    assert!(matches!(
        trunc_rejected,
        AuditError::Quarantined {
            reason: QuarantineReason::SyncUncertain,
            ..
        }
    ));
    assert!(sink.is_quarantined());

    // 外部截断删掉最后一条完整合法行（无坏尾）触发 ExternalModification 后：
    // truncate_corrupted_tail() 必须拒绝静默清隔离，reconcile() 核对后解除隔离且 last_seq 不倒退。
    {
        let log2 = temp_path("ext_trunc_no_bad_tail");
        let _cleanup2 = TempFileGuard(log2.clone());
        let (s2, _) = JsonlFileAuditSink::open_and_recover(&log2)
            .await
            .expect("open s2");
        s2.append(AuditEvent::new(
            1,
            AuditOperation::Publish,
            "snapshot:v1",
            AuditOutcome::Committed,
        ))
        .await
        .expect("seq 1");
        let len_after_1 = s2.committed_offset();
        s2.append(AuditEvent::new(
            2,
            AuditOperation::Publish,
            "snapshot:v2",
            AuditOutcome::Committed,
        ))
        .await
        .expect("seq 2");

        // 外部截回 seq 1 末尾（无任何语法损坏尾行）。
        let f = OpenOptions::new().write(true).open(&log2).unwrap();
        f.set_len(len_after_1).unwrap();
        f.sync_data().unwrap();
        drop(f);

        let err = s2
            .append(AuditEvent::new(
                3,
                AuditOperation::Publish,
                "snapshot:v3",
                AuditOutcome::Committed,
            ))
            .await
            .expect_err("external truncation must quarantine");
        assert!(matches!(
            err,
            AuditError::Quarantined {
                reason: QuarantineReason::ExternalModification,
                ..
            }
        ));
        let trunc_err = s2.truncate_corrupted_tail().await.expect_err(
            "truncate_corrupted_tail must refuse ExternalModification without bad tail",
        );
        assert!(matches!(
            trunc_err,
            AuditError::Quarantined {
                reason: QuarantineReason::ExternalModification,
                ..
            }
        ));
        assert!(s2.is_quarantined());

        let rec = s2.reconcile().await.expect("reconcile clears quarantine");
        assert!(rec.is_clean());
        assert!(!s2.is_quarantined());
        assert_eq!(
            s2.last_seq(),
            2,
            "reconcile must keep monotonic high-water last_seq without rolling back"
        );
        drop(s2);
    }

    // 显式 reconcile 重新核实磁盘状态：seq=3 实际完整落盘，核对同步后恢复可用且 last_seq=3。
    let reconciled = sink.reconcile().await.expect("reconcile clean file");
    assert!(reconciled.is_clean());
    assert_eq!(reconciled.valid_event_count, 3);
    assert_eq!(reconciled.last_valid_seq, Some(3));
    assert!(!sink.is_quarantined());
    assert_eq!(sink.last_seq(), 3);

    // 4. 部分写且回滚也失败：必须进入 WriteRollbackFailed 隔离态并拒绝盲写，截尾修复后恢复。
    sink.inject_fault_for_test(TestWriterFault::PartialWriteAndRollbackFail)
        .await
        .expect("inject rollback failure");
    let rb_err = sink
        .append(AuditEvent::new(
            4,
            AuditOperation::Publish,
            "snapshot:v4",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("rollback failure must quarantine sink");
    assert!(matches!(
        rb_err,
        AuditError::Quarantined {
            reason: QuarantineReason::WriteRollbackFailed,
            ..
        }
    ));
    assert!(sink.is_quarantined());

    let repaired = sink
        .truncate_corrupted_tail()
        .await
        .expect("truncate partial tail");
    assert!(repaired.is_clean());
    assert!(!sink.is_quarantined());
    assert_eq!(repaired.valid_event_count, 3);
}

#[tokio::test]
async fn recovery_bounded_line_redacted_preview_and_middle_corruption_quarantine() {
    let path = temp_path("bounded_redacted");
    let _cleanup = TempFileGuard(path.clone());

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
    let secret_marker = "TOP_SECRET_LEAKED_TOKEN_998877";
    let huge_bad_line = format!(
        "{{\"secret\":\"{secret_marker}\",\"pad\":\"{}\"}}",
        "A".repeat(200_000)
    );
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .unwrap();
        writeln!(f, "{e1}").unwrap();
        writeln!(f, "{huge_bad_line}").unwrap();
        writeln!(f, "{e3}").unwrap();
        write!(f, "{{\"seq\":4,\"reason\":\"{secret_marker}").unwrap();
        f.sync_data().unwrap();
    }

    let (sink, report) = JsonlFileAuditSink::open_and_recover(&path)
        .await
        .expect("open must succeed without OOM");
    assert!(!report.is_clean());
    assert!(report.has_corrupted_middle());
    assert!(report.has_corrupted_tail());
    assert_eq!(report.valid_event_count, 2);
    assert_eq!(report.first_valid_seq, Some(1));
    assert_eq!(report.last_valid_seq, Some(3));
    assert!(sink.is_quarantined());

    // 确认损坏元信息完全脱敏，绝不泄露敏感明文。
    let mid = &report.corrupted_middle_lines[0];
    assert_eq!(mid.line_number, 2);
    assert!(mid.byte_len > 200_000);
    assert!(mid.digest_fnv1a64.starts_with("fnv1a64:"));
    assert!(!mid.reason.contains(secret_marker));

    let tail = report.corrupted_tail.as_ref().unwrap();
    assert_eq!(tail.line_number, 4);
    assert!(tail.digest_fnv1a64.starts_with("fnv1a64:"));
    assert!(!tail.reason.contains(secret_marker));

    // 截断损坏尾行后，中段损坏之后的合法第 3 行必须保留；但由于仍含中段损坏，sink 保持隔离态禁写！
    let after_trunc = sink
        .truncate_corrupted_tail()
        .await
        .expect("truncate tail only");
    assert!(!after_trunc.has_corrupted_tail());
    assert!(after_trunc.has_corrupted_middle());
    assert_eq!(after_trunc.valid_event_count, 2);
    assert!(sink.is_quarantined());

    let err = sink
        .append(AuditEvent::new(
            4,
            AuditOperation::Publish,
            "snapshot:v4",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("middle corruption must keep sink quarantined");
    assert!(matches!(
        err,
        AuditError::Quarantined {
            reason: QuarantineReason::CorruptedMiddleLines,
            ..
        }
    ));

    // 通过按需流式读取器验证保留的合法事件为 [1, 3]。
    let mut reader = AuditEventReader::open(&path).expect("open reader");
    let mut seqs = Vec::new();
    while let Some(entry) = reader.next_entry().expect("read entry") {
        if let AuditLogEntry::Valid(ev) = entry {
            seqs.push(ev.seq);
        }
    }
    assert_eq!(seqs, vec![1, 3]);
}

#[tokio::test]
async fn h8_sequencer_cancel_safe_pending_compensation_and_seq_exhaustion() {
    let sink = Arc::new(InMemoryAuditSink::new());
    let sequencer = AuditSequencer::new(sink.clone(), 0);

    // 1. 审计故障下执行吊销：吊销立即生效，待补记录留在队列中；故障恢复后下一次 append_next 自动补偿落盘。
    sink.inject_next_failure("disk offline");
    let revoked_flag = Arc::new(AtomicBool::new(false));
    let flag_clone = Arc::clone(&revoked_flag);
    let err = audited_revoke_with(
        &sequencer,
        "api_key:k1",
        Some("leaked".to_owned()),
        move || async move {
            flag_clone.store(true, Ordering::Release);
            Ok::<bool, std::io::Error>(true)
        },
    )
    .await
    .expect_err("must report audit failure while retaining pending record");

    assert!(revoked_flag.load(Ordering::Acquire));
    assert_eq!(sequencer.pending_count(), 1);
    let original_event_id = match err {
        RevokeAuditError::AuditAppendFailedAfterRevoke {
            revoked: true,
            pending_record,
            ..
        } => {
            assert_eq!(pending_record.last_attempted_seq, Some(1));
            pending_record.draft.event_id
        }
        other => panic!("unexpected error: {other:?}"),
    };

    // 模拟底层 sink 序号已被外部提前推进到 5，验证序列器自动用新严格递增序号 + compensates_event_id 补偿，绝不被拒收！
    sink.append(AuditEvent::new(
        5,
        AuditOperation::Publish,
        "snapshot:v5",
        AuditOutcome::Committed,
    ))
    .await
    .expect("advance underlying sink seq to 5");

    let pub_seq = sequencer
        .append_next(AuditEventDraft::new(
            AuditOperation::Publish,
            "snapshot:v6",
            AuditOutcome::Committed,
        ))
        .await
        .expect("append_next must flush compensated revocation then append v6");
    assert_eq!(sequencer.pending_count(), 0);
    assert!(pub_seq > 6);

    let events = sink.events();
    let comp = events
        .iter()
        .find(|e| e.compensates_event_id.as_deref() == Some(original_event_id.as_str()))
        .expect("compensation event must reference original_event_id");
    assert_eq!(comp.operation, AuditOperation::Revoke);
    assert_eq!(comp.target, "api_key:k1");
    assert!(comp.seq > 5 && comp.seq < pub_seq);

    // 2. 取消等待吊销落盘：吊销已生效且待补记录留在队列，后续 flush_pending 完整补录。
    sink.set_write_delay(Some(Duration::from_millis(80)));
    let cancel_res = tokio::time::timeout(
        Duration::from_millis(15),
        audited_revoke_with(&sequencer, "api_key:k2", None, || async {
            Ok::<bool, std::io::Error>(true)
        }),
    )
    .await;
    assert!(cancel_res.is_err(), "revoke wait should be cancelled");
    assert_eq!(sequencer.pending_count(), 1);

    sink.set_write_delay(None);
    let flushed = sequencer.flush_pending().await.expect("flush pending k2");
    assert_eq!(flushed.len(), 1);
    assert_eq!(sequencer.pending_count(), 0);
    assert!(sink.events().iter().any(|e| e.target == "api_key:k2"));

    // 3. Low：序号耗尽（u64::MAX）必须返回 SequenceExhausted，且吊销仍先阻断并保底留在队列中。
    let exhausted_sink = Arc::new(InMemoryAuditSink::new());
    let exhausted_seq = AuditSequencer::new(exhausted_sink, u64::MAX);
    let next_err = exhausted_seq
        .append_next(AuditEventDraft::new(
            AuditOperation::Publish,
            "snapshot:overflow",
            AuditOutcome::Committed,
        ))
        .await
        .expect_err("u64::MAX must return SequenceExhausted");
    assert_eq!(
        next_err,
        AuditError::SequenceExhausted { last_seq: u64::MAX }
    );

    let exhausted_revoked = Arc::new(AtomicBool::new(false));
    let flag2 = Arc::clone(&exhausted_revoked);
    let revoke_err = audited_revoke_with(
        &exhausted_seq,
        "api_key:overflow",
        Some("urgent".to_owned()),
        move || async move {
            flag2.store(true, Ordering::Release);
            Ok::<bool, std::io::Error>(true)
        },
    )
    .await
    .expect_err("exhausted sequence must still fail audit after revoke");
    assert!(exhausted_revoked.load(Ordering::Acquire));
    assert_eq!(exhausted_seq.pending_count(), 1);
    assert!(matches!(
        revoke_err,
        RevokeAuditError::AuditAppendFailedAfterRevoke {
            revoked: true,
            audit_error: AuditError::SequenceExhausted { last_seq: u64::MAX },
            ..
        }
    ));
    assert_eq!(
        revoke_err.pending_record().map(|r| r.draft.target.as_str()),
        Some("api_key:overflow")
    );
}

#[test]
fn revoke_audit_error_stays_compact_for_clippy_result_large_err() {
    assert!(std::mem::size_of::<RevokeAuditError<std::convert::Infallible>>() <= 96);
    assert!(std::mem::size_of::<RevokeAuditError<std::io::Error>>() <= 96);
    #[cfg(feature = "auth")]
    assert!(std::mem::size_of::<RevokeAuditError<crate::auth::api_key::ApiKeyStoreError>>() <= 96);
}
