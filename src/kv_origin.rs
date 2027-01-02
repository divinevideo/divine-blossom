// ABOUTME: Reads Blossom metadata KV entries from the Fastly KV origin API when edge reads are stale.
// ABOUTME: Read-only, and disabled unless a read token and the metadata store id are configured.
use crate::error::{BlossomError, Result};
use blossom_core::kv_origin::{interpret, key_path, OriginEntry};
use fastly::backend::{Backend, BackendCreationError};
use fastly::Request;
use std::cell::Cell;
use std::time::Duration;

/// Maximum KV origin HTTP lookups allowed within a scoped duplicate-upload
/// execution so independent CAS retry loops never exhaust Fastly's
/// 32-backend-request ceiling (leaving headroom for up to 4 non-KV backend
/// requests such as upload proxy and eager transcription). Unscoped callers
/// such as `parent_gate` retain Fastly's native request ceiling.
pub(crate) const DUPLICATE_UPLOAD_MAX_ORIGIN_REQUESTS: usize = 28;

/// Maximum KV origin HTTP lookups allowed within one archive-control batch
/// invocation. Keeps KV-only archive control batches (`admit`, `register`,
/// `settle`, and `settle-copy`) below Fastly's 32-backend-request ceiling while
/// preserving `settle-copy`'s 30-request worst-case budget. (`process-*` routes
/// issue one downstream service request per item and do not use KV origin lookups.)
pub(crate) const ARCHIVE_IMPORT_MAX_ORIGIN_REQUESTS: usize = 30;

thread_local! {
    static ORIGIN_REQUEST_COUNT: Cell<usize> = const { Cell::new(0) };
    static SCOPED_REQUEST_CAP: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    static BUDGET_EXHAUSTION_COUNT: Cell<usize> = const { Cell::new(0) };
}

/// Number of KV origin HTTP requests issued in this Compute execution so far.
pub(crate) fn request_count() -> usize {
    ORIGIN_REQUEST_COUNT.with(Cell::get)
}

/// Number of KV origin lookups refused because the active scoped request cap
/// reached zero during this Compute execution.
pub(crate) fn budget_exhaustion_count() -> usize {
    BUDGET_EXHAUSTION_COUNT.with(Cell::get)
}

pub(crate) fn reset_request_count() {
    ORIGIN_REQUEST_COUNT.with(|count| count.set(0));
    SCOPED_REQUEST_CAP.with(|cap| cap.set(None));
    BUDGET_EXHAUSTION_COUNT.with(|count| count.set(0));
}

pub(crate) struct OriginRequestCapGuard {
    previous: Option<(usize, usize)>,
}

impl Drop for OriginRequestCapGuard {
    fn drop(&mut self) {
        SCOPED_REQUEST_CAP.with(|cap| cap.set(self.previous));
    }
}

/// Cap KV origin HTTP lookups for the lifetime of the returned guard.
/// Nested scopes keep the tighter remaining bound so an inner guard can never
/// widen an outer cap.
pub(crate) fn scope_request_cap(limit: usize) -> OriginRequestCapGuard {
    let now = request_count();
    let previous = SCOPED_REQUEST_CAP.with(|cap| {
        let prev = cap.get();
        let effective_limit = match prev {
            Some((prev_start, prev_limit)) => {
                let prev_remaining = prev_limit.saturating_sub(now.saturating_sub(prev_start));
                limit.min(prev_remaining)
            }
            None => limit,
        };
        cap.set(Some((now, effective_limit)));
        prev
    });
    OriginRequestCapGuard { previous }
}

/// Remaining KV origin HTTP requests permitted by the active scoped cap, or
/// `None` when no scoped cap is active.
pub(crate) fn remaining_scoped_request_budget() -> Option<usize> {
    SCOPED_REQUEST_CAP.with(|cap| {
        cap.get()
            .map(|(start, limit)| limit.saturating_sub(request_count().saturating_sub(start)))
    })
}

fn note_origin_request() {
    ORIGIN_REQUEST_COUNT.with(|count| count.set(count.get().saturating_add(1)));
}

const HOST: &str = "api.fastly.com";
const BACKEND_NAME: &str = "kv-origin-api";
/// Secret holding a Fastly API token that can read the metadata KV store.
const TOKEN_SECRET: &str = "kv_origin_read_token";
/// Config key naming the metadata KV store on the API.
const STORE_ID_CONFIG: &str = "metadata_kv_store_id";

struct Settings {
    token: String,
    store_id: String,
}

fn settings() -> Result<Option<Settings>> {
    let Some(store_id) = crate::storage::optional_config(STORE_ID_CONFIG)?
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    if !crate::request_bindings::can_read_secret(TOKEN_SECRET) {
        return Err(BlossomError::MetadataError(
            "KV origin read token budget unavailable".into(),
        ));
    }
    let Some(token) = crate::request_bindings::secret(TOKEN_SECRET)?
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    else {
        return Ok(None);
    };
    Ok(Some(Settings { token, store_id }))
}

fn backend() -> Result<Backend> {
    match Backend::builder(BACKEND_NAME, HOST)
        .max_connections(0)
        .override_host(HOST)
        .enable_ssl()
        .check_certificate(HOST)
        .sni_hostname(HOST)
        .connect_timeout(Duration::from_secs(2))
        .first_byte_timeout(Duration::from_secs(3))
        .finish()
    {
        Ok(backend) => Ok(backend),
        Err(BackendCreationError::NameInUse) => Backend::from_name(BACKEND_NAME)
            .map_err(|_| BlossomError::MetadataError("KV origin backend unavailable".into())),
        Err(_) => Err(BlossomError::MetadataError("KV origin backend unavailable".into())),
    }
}

/// Whether a metadata KV store id is configured for KV origin reads.
pub(crate) fn is_configured() -> bool {
    crate::storage::optional_config(STORE_ID_CONFIG)
        .ok()
        .flatten()
        .is_some_and(|value| !value.trim().is_empty())
}

/// Whether origin reads are configured for this service.
pub(crate) fn enabled() -> bool {
    matches!(settings(), Ok(Some(_)))
}

/// Whether the current request can perform a KV origin read without exceeding the
/// Fastly secret-store budget (returns `true` when KV origin is not configured,
/// since no secret read is required).
pub(crate) fn can_read_origin() -> bool {
    can_read_origin_for_store(is_configured())
}

/// Whether KV origin reads are BOTH fully configured (non-empty store id AND
/// non-empty read token) and within the current request's Fastly secret-store budget.
pub(crate) fn origin_readable() -> bool {
    enabled()
}

pub(crate) fn can_read_origin_for_store(store_configured: bool) -> bool {
    !store_configured || crate::request_bindings::can_read_secret(TOKEN_SECRET)
}

#[cfg(test)]
pub(crate) fn origin_readable_for_config(store_configured: bool, token_present: bool) -> bool {
    store_configured && token_present && crate::request_bindings::can_read_secret(TOKEN_SECRET)
}

/// Error message returned when the active scoped KV origin request cap reaches zero.
const BUDGET_EXHAUSTED_ERROR: &str = "KV origin backend request budget exhausted";

/// Whether `error` was produced because this invocation's scoped KV origin request
/// budget reached zero (distinguishing budget exhaustion from transport failures).
pub(crate) fn is_budget_exhausted_error(error: &BlossomError) -> bool {
    matches!(error, BlossomError::MetadataError(msg) if msg == BUDGET_EXHAUSTED_ERROR)
}

/// Read `key` from the KV origin. `Ok(None)` means origin reads are not configured;
/// `Ok(Some(None))` means the key does not exist at the origin.
pub(crate) fn lookup(key: &str) -> Result<Option<Option<OriginEntry>>> {
    if remaining_scoped_request_budget() == Some(0) {
        BUDGET_EXHAUSTION_COUNT.with(|count| count.set(count.get().saturating_add(1)));
        return Err(BlossomError::MetadataError(BUDGET_EXHAUSTED_ERROR.into()));
    }
    #[cfg(test)]
    if let Some(result) = test_origin::lookup(key) {
        note_origin_request();
        return result.map(Some);
    }
    let Some(settings) = settings()? else {
        return Ok(None);
    };
    let mut request = Request::get(format!("https://{HOST}{}", key_path(&settings.store_id, key)))
        .with_header("Fastly-Key", settings.token);
    request.set_pass(true);
    note_origin_request();
    let mut response = request.send(backend()?)
        .map_err(|_| BlossomError::MetadataError("KV origin read failed".into()))?;
    let status = response.get_status().as_u16();
    let generation = response.get_header_str("generation").map(str::to_owned);
    let body = response.take_body_bytes();
    interpret(status, generation.as_deref(), body)
        .map(Some)
        .map_err(BlossomError::MetadataError)
}

/// Distinguish a missing key from missing origin configuration.
pub(crate) fn required_lookup(key: &str) -> Result<Option<OriginEntry>> {
    lookup(key)?.ok_or_else(|| BlossomError::MetadataError("KV origin unavailable".into()))
}

#[cfg(test)]
pub(crate) mod test_origin {
    use super::{OriginEntry, Result};
    use std::cell::RefCell;

    type Lookup = Box<dyn FnMut(&str) -> Result<Option<OriginEntry>>>;

    thread_local! {
        static LOOKUP: RefCell<Option<Lookup>> = const { RefCell::new(None) };
    }

    pub(crate) fn is_installed() -> bool {
        LOOKUP.with_borrow(|slot| slot.is_some())
    }

    pub(super) fn lookup(key: &str) -> Option<Result<Option<OriginEntry>>> {
        LOOKUP.with_borrow_mut(|lookup| lookup.as_mut().map(|lookup| lookup(key)))
    }

    pub(crate) fn with_lookup<T>(lookup: Lookup, run: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                LOOKUP.with_borrow_mut(|lookup| *lookup = None);
            }
        }

        LOOKUP.with_borrow_mut(|slot| {
            assert!(slot.is_none());
            *slot = Some(lookup);
        });
        let _reset = Reset;
        run()
    }
}
