use serde::de::DeserializeOwned;
use serde::Serialize;
use std::time::Duration;

pub enum ConditionalJsonMutation<T, R> {
    Complete(R),
    Write {
        value: T,
        result: R,
        time_to_live: Option<Duration>,
    },
}

/// Why a conditional write kept losing, judged from the generations re-read after each loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CasRetryPattern {
    /// Every re-read returned the generation the failed write had used.
    StaleRead,
    /// At least one re-read observed a different generation.
    Contended,
}

/// Records each lost write and the generation read on the following attempt.
#[derive(Debug, Default)]
pub struct CasConflictTracker {
    lost_with: Option<Option<u64>>,
    stale_rereads: u32,
    changed_rereads: u32,
}

impl CasConflictTracker {
    /// Call with the generation observed by each read (`None` when the key is absent).
    pub fn read(&mut self, generation: Option<u64>) {
        if let Some(lost) = self.lost_with.take() {
            if lost == generation {
                self.stale_rereads += 1;
            } else {
                self.changed_rereads += 1;
            }
        }
    }

    /// Call when a write conditioned on `generation` lost its precondition.
    pub fn conflict(&mut self, generation: Option<u64>) {
        self.lost_with = Some(generation);
    }

    pub fn pattern(&self) -> Option<CasRetryPattern> {
        if self.changed_rereads > 0 {
            Some(CasRetryPattern::Contended)
        } else if self.stale_rereads > 0 {
            Some(CasRetryPattern::StaleRead)
        } else {
            None
        }
    }
}

/// Run a JSON read-modify-write loop against generation-aware storage.
///
/// `write` returns `false` for a precondition failure, which causes the whole
/// mutation to re-read current state and retry.
pub fn update_json_conditionally_with_io<T, R, F, L, W>(
    max_attempts: usize,
    operation: &str,
    mutate: F,
    lookup: L,
    write: W,
) -> Result<R, String>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> Result<ConditionalJsonMutation<T, R>, String>,
    L: FnMut() -> Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> Result<bool, String>,
{
    update_json_conditionally_or_redirect(max_attempts, operation, mutate, lookup, write, |_| {
        Err(exhausted(operation))
    })
}

/// Only an existing key stuck on one rejected generation can redirect. The caller
/// must confirm it at origin and use a separate conditional write, never replace it.
pub fn update_json_conditionally_or_redirect<T, R, F, L, W>(
    max_attempts: usize,
    operation: &str,
    mut mutate: F,
    mut lookup: L,
    mut write: W,
    redirect: impl FnOnce(u64) -> Result<R, String>,
) -> Result<R, String>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> Result<ConditionalJsonMutation<T, R>, String>,
    L: FnMut() -> Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> Result<bool, String>,
{
    match run_conditional_attempts(
        max_attempts,
        operation,
        &mut mutate,
        &mut lookup,
        &mut write,
    )? {
        Attempts::Done(result) => Ok(result),
        Attempts::Exhausted {
            lost_generation: Some(generation),
            stale_only: true,
        } if max_attempts > 1 => redirect(generation),
        Attempts::Exhausted { .. } => Err(exhausted(operation)),
    }
}

/// How the stale-generation fallback ended once conditional retries were exhausted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaleFallbackOutcome {
    /// The confirming read matched the rejected generation and the value was overwritten.
    Written,
    /// The confirming read matched, and the mutation found nothing left to write.
    AlreadyApplied,
    /// The confirming read returned a different generation, or the key was gone.
    GenerationChanged,
    /// No confirming read was available, so nothing was written.
    Unconfirmed,
    /// The caller's last check before the overwrite declined it, so nothing was written.
    Refused,
    /// The overwrite itself failed.
    OverwriteFailed,
}

/// Escape hatch for generation-conditional writes the store keeps rejecting even though
/// every re-read returns the generation the write used.
///
/// TODO(#427): remove once the Fastly support case on generation-conditional write
/// failures for existing KV items (opened 2026-11-23) is resolved.
pub struct StaleGenerationFallback<C, O> {
    /// Fresh authoritative read (the KV origin); `None` when it cannot confirm.
    pub confirm: C,
    /// Unconditional write of the serialized value with its time-to-live. Returns
    /// `Ok(false)` when a caller-specific check declines the write instead.
    pub overwrite: O,
    /// Set when the fallback ran, so the caller can count each outcome.
    pub outcome: Option<StaleFallbackOutcome>,
}

/// Like [`update_json_conditionally_with_io`], but allows one unconditional write when
/// retries are exhausted, every re-read after a lost write returned that same
/// generation, and `confirm` still returns it. Contention (any changed generation)
/// and lost add-only creates never fall back.
pub fn update_json_conditionally_with_stale_fallback<T, R, F, L, W, C, O>(
    max_attempts: usize,
    operation: &str,
    mut mutate: F,
    mut lookup: L,
    mut write: W,
    fallback: &mut StaleGenerationFallback<C, O>,
) -> Result<R, String>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> Result<ConditionalJsonMutation<T, R>, String>,
    L: FnMut() -> Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> Result<bool, String>,
    C: FnMut() -> Option<Option<(String, u64)>>,
    O: FnMut(String, Option<Duration>) -> Result<bool, String>,
{
    let rejected = match run_conditional_attempts(
        max_attempts,
        operation,
        &mut mutate,
        &mut lookup,
        &mut write,
    )? {
        Attempts::Done(result) => return Ok(result),
        Attempts::Exhausted {
            lost_generation: Some(generation),
            stale_only: true,
        } => generation,
        Attempts::Exhausted { .. } => return Err(exhausted(operation)),
    };
    let confirmed = match (fallback.confirm)() {
        None => {
            fallback.outcome = Some(StaleFallbackOutcome::Unconfirmed);
            return Err(exhausted(operation));
        }
        Some(Some((value, generation))) if generation == rejected => value,
        Some(_) => {
            fallback.outcome = Some(StaleFallbackOutcome::GenerationChanged);
            return Err(exhausted(operation));
        }
    };
    let current = serde_json::from_str(&confirmed)
        .map_err(|error| format!("Failed to parse {operation}: {error}"))?;
    match mutate(Some(current))? {
        ConditionalJsonMutation::Complete(result) => {
            fallback.outcome = Some(StaleFallbackOutcome::AlreadyApplied);
            Ok(result)
        }
        ConditionalJsonMutation::Write {
            value,
            result,
            time_to_live,
        } => {
            let value = serde_json::to_string(&value)
                .map_err(|error| format!("Failed to serialize {operation}: {error}"))?;
            match (fallback.overwrite)(value, time_to_live) {
                Ok(true) => {
                    fallback.outcome = Some(StaleFallbackOutcome::Written);
                    Ok(result)
                }
                Ok(false) => {
                    fallback.outcome = Some(StaleFallbackOutcome::Refused);
                    Err(exhausted(operation))
                }
                Err(error) => {
                    fallback.outcome = Some(StaleFallbackOutcome::OverwriteFailed);
                    Err(error)
                }
            }
        }
    }
}

enum Attempts<R> {
    Done(R),
    Exhausted {
        /// Generation the final lost write was conditioned on (`None` for an add-only create).
        lost_generation: Option<u64>,
        /// Every read after a lost write returned the generation that write had used.
        stale_only: bool,
    },
}

fn exhausted(operation: &str) -> String {
    format!("{operation} changed too many times")
}

fn run_conditional_attempts<T, R, F, L, W>(
    max_attempts: usize,
    operation: &str,
    mutate: &mut F,
    lookup: &mut L,
    write: &mut W,
) -> Result<Attempts<R>, String>
where
    T: DeserializeOwned + Serialize,
    F: FnMut(Option<T>) -> Result<ConditionalJsonMutation<T, R>, String>,
    L: FnMut() -> Result<Option<(String, u64)>, String>,
    W: FnMut(String, Option<u64>, Option<Duration>) -> Result<bool, String>,
{
    let mut lost: Option<Option<u64>> = None;
    let mut stale_only = true;
    for _ in 0..max_attempts {
        let current = lookup()?
            .map(|(value, generation)| {
                serde_json::from_str(&value)
                    .map(|value| (value, generation))
                    .map_err(|error| format!("Failed to parse {operation}: {error}"))
            })
            .transpose()?;
        let generation = current.as_ref().map(|(_, generation)| *generation);
        if lost.is_some_and(|lost| lost != generation) {
            stale_only = false;
        }
        match mutate(current.map(|(value, _)| value))? {
            ConditionalJsonMutation::Complete(result) => return Ok(Attempts::Done(result)),
            ConditionalJsonMutation::Write {
                value,
                result,
                time_to_live,
            } => {
                let value = serde_json::to_string(&value)
                    .map_err(|error| format!("Failed to serialize {operation}: {error}"))?;
                if write(value, generation, time_to_live)? {
                    return Ok(Attempts::Done(result));
                }
                lost = Some(generation);
            }
        }
    }

    Ok(Attempts::Exhausted {
        lost_generation: lost.flatten(),
        stale_only: lost.is_some() && stale_only,
    })
}

#[cfg(test)]
mod tests {
    use super::{update_json_conditionally_with_io, ConditionalJsonMutation};
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    #[test]
    fn retries_precondition_failures_and_preserves_ttl() {
        let ttl = Duration::from_secs(1);
        let lookups = Cell::new(0);
        let writes = Cell::new(0);
        let observed_ttls = RefCell::new(Vec::new());

        let result = update_json_conditionally_with_io(
            3,
            "test list update",
            |current: Option<Vec<String>>| {
                let mut hashes = current.expect("test value should exist");
                hashes.clear();
                Ok(ConditionalJsonMutation::Write {
                    value: hashes,
                    result: true,
                    time_to_live: Some(ttl),
                })
            },
            || {
                let generation = lookups.get() as u64 + 1;
                lookups.set(lookups.get() + 1);
                Ok(Some((r#"["hash"]"#.to_string(), generation)))
            },
            |_, _, observed_ttl| {
                observed_ttls.borrow_mut().push(observed_ttl);
                writes.set(writes.get() + 1);
                Ok(writes.get() > 1)
            },
        )
        .expect("second generation-matched write should commit");

        assert!(result);
        assert_eq!(lookups.get(), 2);
        assert_eq!(writes.get(), 2);
        assert_eq!(*observed_ttls.borrow(), vec![Some(ttl), Some(ttl)]);
    }

    #[test]
    fn conflict_tracker_separates_stale_rereads_from_contention() {
        use super::{CasConflictTracker, CasRetryPattern};
        let mut untouched = CasConflictTracker::default();
        untouched.read(Some(4));
        assert_eq!(untouched.pattern(), None);

        // A lost write followed by re-reading the same generation means the read lagged.
        let mut stale = CasConflictTracker::default();
        for _ in 0..3 {
            stale.read(Some(7));
            stale.conflict(Some(7));
        }
        assert_eq!(stale.pattern(), Some(CasRetryPattern::StaleRead));

        // Any re-read that observes a new generation means another writer is active.
        let mut contended = CasConflictTracker::default();
        contended.read(Some(7));
        contended.conflict(Some(7));
        contended.read(Some(7));
        contended.conflict(Some(7));
        contended.read(Some(8));
        assert_eq!(contended.pattern(), Some(CasRetryPattern::Contended));

        // An add that lost to a concurrent create sees the key appear on re-read.
        let mut created = CasConflictTracker::default();
        created.read(None);
        created.conflict(None);
        created.read(Some(1));
        assert_eq!(created.pattern(), Some(CasRetryPattern::Contended));
    }

    fn stale_fallback<C, O>(confirm: C, overwrite: O) -> super::StaleGenerationFallback<C, O> {
        super::StaleGenerationFallback {
            confirm,
            overwrite,
            outcome: None,
        }
    }

    fn append_hash(
        current: Option<Vec<String>>,
    ) -> Result<ConditionalJsonMutation<Vec<String>, usize>, String> {
        let mut hashes = current.unwrap_or_default();
        if hashes.iter().any(|hash| hash == "new") {
            return Ok(ConditionalJsonMutation::Complete(hashes.len()));
        }
        hashes.push("new".to_string());
        Ok(ConditionalJsonMutation::Write {
            result: hashes.len(),
            value: hashes,
            time_to_live: Some(Duration::from_secs(9)),
        })
    }

    #[test]
    fn stale_fallback_overwrites_once_when_origin_confirms_unchanged_generation() {
        use super::{update_json_conditionally_with_stale_fallback, StaleFallbackOutcome};
        let writes = RefCell::new(Vec::new());
        let overwrites = RefCell::new(Vec::new());
        let mut fallback = stale_fallback(
            || Some(Some((r#"["old"]"#.to_string(), 7))),
            |value: String, ttl| {
                overwrites.borrow_mut().push((value, ttl));
                Ok(true)
            },
        );

        let result = update_json_conditionally_with_stale_fallback(
            3,
            "test list",
            append_hash,
            || Ok(Some((r#"["old"]"#.to_string(), 7))),
            |_, generation, _| {
                writes.borrow_mut().push(generation);
                Ok(false)
            },
            &mut fallback,
        )
        .expect("confirmed unchanged generation should fall back");

        assert_eq!(result, 2);
        assert_eq!(*writes.borrow(), vec![Some(7); 3]);
        assert_eq!(
            *overwrites.borrow(),
            vec![(r#"["old","new"]"#.to_string(), Some(Duration::from_secs(9)))]
        );
        assert_eq!(fallback.outcome, Some(StaleFallbackOutcome::Written));
    }

    #[test]
    fn stale_fallback_never_runs_under_contention_or_lost_creates() {
        use super::update_json_conditionally_with_stale_fallback;
        let confirms = Cell::new(0);
        let generation = Cell::new(0u64);
        let mut fallback = stale_fallback(
            || {
                confirms.set(confirms.get() + 1);
                Some(Some((r#"["old"]"#.to_string(), generation.get())))
            },
            |_: String, _| -> Result<bool, String> { panic!("contention must not overwrite") },
        );
        // Another writer advances the generation between attempts.
        let error = update_json_conditionally_with_stale_fallback(
            3,
            "test list",
            append_hash,
            || {
                generation.set(generation.get() + 1);
                Ok(Some((r#"["old"]"#.to_string(), generation.get())))
            },
            |_, _, _| Ok(false),
            &mut fallback,
        )
        .expect_err("contended retries must stay exhausted");
        assert!(error.contains("test list changed too many times"));

        // An add-only create keeps losing to a key that never becomes readable.
        let error = update_json_conditionally_with_stale_fallback(
            3,
            "test list",
            append_hash,
            || Ok(None),
            |_, _, _| Ok(false),
            &mut fallback,
        )
        .expect_err("a lost create must not become an unconditional write");
        assert!(error.contains("changed too many times"));
        assert_eq!(confirms.get(), 0);
        assert_eq!(fallback.outcome, None);
    }

    #[test]
    fn stale_fallback_declines_without_matching_confirmation() {
        use super::{update_json_conditionally_with_stale_fallback, StaleFallbackOutcome};
        let cases: [(Option<Option<(String, u64)>>, StaleFallbackOutcome); 3] = [
            (
                Some(Some((r#"["old"]"#.to_string(), 8))),
                StaleFallbackOutcome::GenerationChanged,
            ),
            (Some(None), StaleFallbackOutcome::GenerationChanged),
            (None, StaleFallbackOutcome::Unconfirmed),
        ];
        for (confirmation, expected) in cases {
            let mut fallback = stale_fallback(
                || confirmation.clone(),
                |_: String, _| -> Result<bool, String> {
                    panic!("unconfirmed fallback must not write")
                },
            );
            let error = update_json_conditionally_with_stale_fallback(
                2,
                "test list",
                append_hash,
                || Ok(Some((r#"["old"]"#.to_string(), 7))),
                |_, _, _| Ok(false),
                &mut fallback,
            )
            .expect_err("fallback should decline");
            assert!(error.contains("changed too many times"));
            assert_eq!(fallback.outcome, Some(expected));
        }
    }

    #[test]
    fn stale_fallback_counts_refused_and_failed_overwrites() {
        use super::{update_json_conditionally_with_stale_fallback, StaleFallbackOutcome};
        for (overwrite_result, expected) in [
            (Ok(false), StaleFallbackOutcome::Refused),
            (
                Err("store down".to_string()),
                StaleFallbackOutcome::OverwriteFailed,
            ),
        ] {
            let mut fallback = stale_fallback(
                || Some(Some((r#"["old"]"#.to_string(), 7))),
                |_: String, _| overwrite_result.clone(),
            );
            let result = update_json_conditionally_with_stale_fallback(
                2,
                "test list",
                append_hash,
                || Ok(Some((r#"["old"]"#.to_string(), 7))),
                |_, _, _| Ok(false),
                &mut fallback,
            );
            assert!(result.is_err());
            assert_eq!(fallback.outcome, Some(expected));
        }
    }

    #[test]
    fn stale_fallback_skips_write_when_confirmed_value_already_has_the_change() {
        use super::{update_json_conditionally_with_stale_fallback, StaleFallbackOutcome};
        let mut fallback = stale_fallback(
            || Some(Some((r#"["old","new"]"#.to_string(), 7))),
            |_: String, _| -> Result<bool, String> { panic!("nothing left to write") },
        );
        let result = update_json_conditionally_with_stale_fallback(
            2,
            "test list",
            append_hash,
            || Ok(Some((r#"["old"]"#.to_string(), 7))),
            |_, _, _| Ok(false),
            &mut fallback,
        )
        .expect("an already-applied change completes");
        assert_eq!(result, 2);
        assert_eq!(fallback.outcome, Some(StaleFallbackOutcome::AlreadyApplied));
    }

    #[test]
    fn reports_retry_exhaustion() {
        let error = update_json_conditionally_with_io(
            2,
            "test update",
            |current: Option<Vec<String>>| {
                Ok(ConditionalJsonMutation::Write {
                    value: current.unwrap_or_default(),
                    result: (),
                    time_to_live: None,
                })
            },
            || Ok(Some(("[]".to_string(), 1))),
            |_, _, _| Ok(false),
        )
        .expect_err("repeated precondition failures should exhaust retries");

        assert!(error.contains("test update changed too many times"));
    }
}
