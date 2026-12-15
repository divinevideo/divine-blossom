// ABOUTME: Pure helpers for the reset-stuck-transcodes admin sweep
// ABOUTME: Exposed via lib.rs so classification + timestamp logic can be
// ABOUTME: unit-tested natively (the binary crate can't link Fastly SDK on host)

/// Fastly Compute allows at most 32 backend HTTP requests per execution.
pub const FASTLY_MAX_BACKEND_REQUESTS: usize = 32;
/// Worst-case backend requests for a dry-run HLS probe (B2 miss + GCS fallback).
pub const DRY_RUN_CANDIDATE_RESERVE: usize = 2;
/// Exact worst-case backend requests for a single apply candidate:
/// 2 (HLS B2 miss + GCS fallback) + 4 (lock acquire origin retries) +
/// 1 (overlay origin probe) + 3 (base origin + 2 lag retries) +
/// 8 (overlay CAS loop origin reads) + 2 (fallback confirm + base exists) = 20.
pub const APPLY_CANDIDATE_RESERVE: usize = 20;

/// Tracks remaining Fastly backend-request budget during `/admin/api/reset-stuck-transcodes`
/// so a single sweep execution pauses cleanly mid-user before exceeding 32 backend requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepBudget {
    limit: usize,
    used: usize,
    reserve_per_candidate: usize,
}

impl SweepBudget {
    pub fn new(dry_run: bool) -> Self {
        Self::with_limits(
            FASTLY_MAX_BACKEND_REQUESTS,
            if dry_run {
                DRY_RUN_CANDIDATE_RESERVE
            } else {
                APPLY_CANDIDATE_RESERVE
            },
        )
    }

    pub fn with_limits(limit: usize, reserve_per_candidate: usize) -> Self {
        Self {
            limit,
            used: 0,
            reserve_per_candidate,
        }
    }

    pub fn remaining(&self) -> usize {
        self.limit.saturating_sub(self.used)
    }

    #[cfg(test)]
    pub fn used(&self) -> usize {
        self.used
    }

    pub fn can_start_candidate(&self) -> bool {
        self.remaining() >= self.reserve_per_candidate
    }

    pub fn record(&mut self, requests: usize) {
        self.used = self.used.saturating_add(requests);
    }
}

/// Resumable cursor for `/admin/api/reset-stuck-transcodes` across users and within
/// a single user's blob list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweepResumeCursor {
    pub next_user_offset: Option<usize>,
    pub next_blob_offset: Option<usize>,
    pub budget_exhausted: bool,
}

/// Compute the final resume cursor after a sweep stops early on budget or reaches
/// the end of the current user slice (`end` out of `total_users`).
pub fn finalize_sweep_cursor(
    paused_at: Option<(usize, usize)>,
    end: usize,
    total_users: usize,
) -> SweepResumeCursor {
    match paused_at {
        Some((user_idx, blob_idx)) => SweepResumeCursor {
            next_user_offset: Some(user_idx),
            next_blob_offset: Some(blob_idx),
            budget_exhausted: true,
        },
        None => SweepResumeCursor {
            next_user_offset: (end < total_users).then_some(end),
            next_blob_offset: None,
            budget_exhausted: false,
        },
    }
}

/// Action to take on a single candidate during the stuck-transcode sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StuckAction {
    /// Blob's `transcode_status` is not `Processing`; skip without action.
    SkipNotStuck,
    /// Blob was uploaded too recently; leave it alone (might still be transcoding).
    SkipTooRecent,
    /// A readable master needs worker verification before completion.
    VerifyOutputs,
    /// HLS absent — reset to `Pending` so the next client request re-triggers.
    ResetPending,
}

/// Pure classification of a stuck transcode record.
///
/// Kept decoupled from `BlobMetadata` so this module can live in `lib.rs`
/// without dragging the rest of the crate into the library build. The caller
/// (`src/admin.rs` handler) extracts these four primitives from a
/// `BlobMetadata` before invoking the classifier.
///
/// * `is_processing` — `meta.transcode_status == Some(TranscodeStatus::Processing)`
/// * `uploaded_iso` — `meta.uploaded` (ISO 8601, e.g. `2026-04-04T22:00:00Z`)
/// * `threshold_iso` — cutoff ISO 8601 timestamp; blobs with
///   `uploaded_iso >= threshold_iso` are considered "too recent" and left alone.
/// * `hls_present` — whether `{hash}/hls/master.m3u8` exists in GCS.
pub fn classify_stuck_record(
    is_processing: bool,
    uploaded_iso: &str,
    threshold_iso: &str,
    hls_present: bool,
) -> StuckAction {
    if !is_processing {
        return StuckAction::SkipNotStuck;
    }

    // ISO 8601 strings in the same format compare lexicographically. If the
    // blob was uploaded more recently than the threshold, leave it alone.
    if uploaded_iso >= threshold_iso {
        return StuckAction::SkipTooRecent;
    }

    if hls_present {
        StuckAction::VerifyOutputs
    } else {
        StuckAction::ResetPending
    }
}

/// Format a unix timestamp (seconds) as `"YYYY-MM-DDTHH:MM:SSZ"`.
///
/// Mirrors `crate::storage::current_timestamp` exactly so lexicographic
/// comparisons against `BlobMetadata.uploaded` work.
pub fn format_unix_seconds_iso(secs: u64) -> String {
    let days_since_epoch = secs / 86400;
    let time_of_day = secs % 86400;
    let hours = time_of_day / 3600;
    let minutes = (time_of_day % 3600) / 60;
    let seconds = time_of_day % 60;

    let mut remaining_days = days_since_epoch as i64;
    let mut year = 1970i64;
    loop {
        let days_in_year = if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
            366
        } else {
            365
        };
        if remaining_days < days_in_year {
            break;
        }
        remaining_days -= days_in_year;
        year += 1;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = [
        31,
        if is_leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut month = 1u64;
    for (i, d) in days_in_month.iter().enumerate() {
        if remaining_days < *d {
            month = (i + 1) as u64;
            break;
        }
        remaining_days -= *d;
    }
    let day = (remaining_days + 1) as u64;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

/// Compute an ISO 8601 timestamp N seconds in the past from "now".
pub fn iso_timestamp_seconds_ago(secs: u64) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let target = now.saturating_sub(secs);
    format_unix_seconds_iso(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skip_not_stuck_when_status_is_not_processing() {
        assert_eq!(
            classify_stuck_record(false, "2026-01-01T00:00:00Z", "2026-04-04T00:00:00Z", false),
            StuckAction::SkipNotStuck
        );
        // Also true when HLS happens to be present
        assert_eq!(
            classify_stuck_record(false, "2026-01-01T00:00:00Z", "2026-04-04T00:00:00Z", true),
            StuckAction::SkipNotStuck
        );
    }

    #[test]
    fn skip_too_recent_when_uploaded_after_threshold() {
        assert_eq!(
            classify_stuck_record(true, "2026-04-04T23:30:00Z", "2026-04-04T22:00:00Z", false),
            StuckAction::SkipTooRecent
        );
    }

    #[test]
    fn skip_too_recent_boundary_equal_is_too_recent() {
        // >= threshold means the exact threshold counts as "too recent".
        assert_eq!(
            classify_stuck_record(true, "2026-04-04T22:00:00Z", "2026-04-04T22:00:00Z", false),
            StuckAction::SkipTooRecent
        );
    }

    #[test]
    fn a_master_without_completion_requires_worker_verification() {
        assert_eq!(
            classify_stuck_record(true, "2026-03-29T10:00:00Z", "2026-04-04T22:00:00Z", true),
            StuckAction::VerifyOutputs
        );
    }

    #[test]
    fn reset_pending_when_hls_absent_and_stale() {
        assert_eq!(
            classify_stuck_record(true, "2026-03-29T10:00:00Z", "2026-04-04T22:00:00Z", false),
            StuckAction::ResetPending
        );
    }

    #[test]
    fn format_unix_seconds_iso_spot_check() {
        // Unix epoch
        assert_eq!(format_unix_seconds_iso(0), "1970-01-01T00:00:00Z");
        // 2026-01-01T00:00:00Z = 1767225600
        assert_eq!(format_unix_seconds_iso(1767225600), "2026-01-01T00:00:00Z");
        // 2026-04-04T20:00:00Z = 1775332800 (verified against this fn's own output)
        assert_eq!(format_unix_seconds_iso(1775332800), "2026-04-04T20:00:00Z");
        // 2026-04-04T22:00:00Z = 1775340000
        assert_eq!(format_unix_seconds_iso(1775340000), "2026-04-04T22:00:00Z");
        // Two timestamps exactly 1 hour apart produce different outputs on
        // the same date (this is a weak check; the above asserts are stronger).
        let a = format_unix_seconds_iso(1775332800);
        let b = format_unix_seconds_iso(1775332800 + 3600);
        assert_ne!(a, b);
        assert_eq!(&a[..10], &b[..10]); // same YYYY-MM-DD
    }

    #[test]
    fn iso_timestamp_seconds_ago_has_correct_format() {
        let s = iso_timestamp_seconds_ago(0);
        assert_eq!(s.len(), 20);
        assert!(s.ends_with('Z'));
        assert_eq!(&s[4..5], "-");
        assert_eq!(&s[7..8], "-");
        assert_eq!(&s[10..11], "T");
        assert_eq!(&s[13..14], ":");
        assert_eq!(&s[16..17], ":");
    }

    #[test]
    fn sweep_budget_bounds_multi_candidate_migrated_resets_and_resumes_mid_user() {
        // Simulate one user with 12 migrated Processing candidates, including a worst-case
        // 20-request candidate (2 HLS probes + 4 lock origin retries + 1 overlay probe +
        // 3 base lag retries + 8 CAS origin reads + 2 fallback checks) admitted right at
        // remaining == 20, alongside ordinary 4-request migrated resets. Every execution
        // must stay strictly <= 32 backend requests and resume mid-user without skipping.
        let users: Vec<Vec<usize>> = vec![
            vec![4, 4, 4, 20, 4, 4, 4, 4, 4, 4, 4, 4], // 12 candidates in user 0
            vec![4, 4],                                 // 2 candidates in user 1
        ];
        let mut processed = Vec::new();
        let mut user_offset = 0usize;
        let mut blob_offset = 0usize;
        let mut executions = 0usize;
        let mut peak_used = 0usize;

        loop {
            executions += 1;
            let mut budget = SweepBudget::new(false);
            let mut paused_at = None;
            let end = users.len();
            'outer: for (rel_u, blobs) in users[user_offset..end].iter().enumerate() {
                let abs_u = user_offset + rel_u;
                let start_b = if rel_u == 0 { blob_offset } else { 0 };
                for (b_idx, &cost) in blobs.iter().enumerate().skip(start_b) {
                    if !budget.can_start_candidate() {
                        paused_at = Some((abs_u, b_idx));
                        break 'outer;
                    }
                    budget.record(cost);
                    processed.push((abs_u, b_idx));
                }
            }
            peak_used = peak_used.max(budget.used());
            assert!(
                budget.used() <= FASTLY_MAX_BACKEND_REQUESTS,
                "execution {executions} exceeded 32 backend requests: {}",
                budget.used()
            );
            let cursor = finalize_sweep_cursor(paused_at, end, users.len());
            match cursor.next_user_offset {
                Some(next_u) => {
                    assert!(cursor.budget_exhausted);
                    user_offset = next_u;
                    blob_offset = cursor.next_blob_offset.unwrap_or(0);
                }
                None => {
                    assert!(!cursor.budget_exhausted);
                    assert_eq!(cursor.next_blob_offset, None);
                    break;
                }
            }
        }

        assert_eq!(peak_used, FASTLY_MAX_BACKEND_REQUESTS);
        assert!(executions >= 4, "12+ migrated candidates must paginate across runs");
        let expected: Vec<(usize, usize)> = (0..12)
            .map(|b| (0, b))
            .chain((0..2).map(|b| (1, b)))
            .collect();
        assert_eq!(processed, expected);
    }

    #[test]
    fn dry_run_budget_respects_two_request_probe_reserve() {
        let mut budget = SweepBudget::new(true);
        let mut started = 0usize;
        while budget.can_start_candidate() {
            budget.record(DRY_RUN_CANDIDATE_RESERVE);
            started += 1;
        }
        assert_eq!(started, 16);
        assert_eq!(budget.used(), FASTLY_MAX_BACKEND_REQUESTS);
    }
}
