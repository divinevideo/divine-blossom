//! Asks the transcoder to check the camera proof of a stored upload.
//!
//! Log-only: nothing here can change an upload's answer. The upload handlers
//! note what they stored, and the request goes out after the client has been
//! answered. A check that cannot be sent is reported in the log and dropped;
//! it can be sent again for any hash. See `docs/runbooks/camera-proof-log.md`.

use crate::request_bindings;
use fastly::http::{HeaderValue, Method, StatusCode};
use fastly::{Request, Response};
use std::cell::RefCell;

/// `log` turns the check on. Any other value, or none, leaves it off.
const MODE_KEY: &str = "camera_proof_check";
const SECRET_KEY: &str = "camera_proof_secret";
const SECRET_HEADER: &str = "x-divine-camera-proof-secret";
/// The second attempt covers a transcoder instance that was still starting.
const ATTEMPTS: usize = 2;

/// The proof headers the app can send with an upload, by their name in the log.
const PROOF_HEADERS: [(&str, &str); 5] = [
    ("c2pa", "x-proofmode-c2pa"),
    ("signature", "x-proofmode-signature"),
    ("public_key", "x-proofmode-publickey"),
    ("attestation", "x-proofmode-attestation"),
    ("manifest", "x-proofmode-manifest"),
];

/// Which of `PROOF_HEADERS` a request carried. Yes or no only: the values can
/// identify a device or a person, and nobody has verified them.
pub(crate) type ClaimedProof = [bool; PROOF_HEADERS.len()];

#[derive(Clone, Copy)]
pub(crate) enum Route {
    DirectPut,
    ResumableComplete,
    Mirror,
}

impl Route {
    fn as_str(self) -> &'static str {
        match self {
            Route::DirectPut => "direct_put",
            Route::ResumableComplete => "resumable_complete",
            Route::Mirror => "mirror",
        }
    }
}

struct StoredUpload {
    hash: String,
    declared_type: String,
    route: Route,
    claimed_proof: Option<ClaimedProof>,
    secret_readable: bool,
}

thread_local! {
    // A guest handles one downstream request, which stores at most one upload.
    static STORED: RefCell<Option<StoredUpload>> = const { RefCell::new(None) };
}

/// Note the original an upload handler has stored. Every type is noted: the
/// transcoder decides by content whether it is a video.
pub(crate) fn note(hash: &str, declared_type: &str, route: Route) {
    STORED.set(Some(StoredUpload {
        hash: hash.to_owned(),
        declared_type: declared_type.to_owned(),
        route,
        claimed_proof: None,
        secret_readable: false,
    }));
}

/// Look at the proof headers before a handler consumes the request. `None` for
/// methods that cannot upload.
pub(crate) fn claimed_proof(request: &Request) -> Option<ClaimedProof> {
    matches!(*request.get_method(), Method::PUT | Method::POST)
        .then(|| PROOF_HEADERS.map(|(_, header)| request.contains_header(header)))
}

/// Keep the noted upload only if its request succeeded. Runs before the client
/// is answered, so it only looks at what the request already knows.
pub(crate) fn settle(response: &Response, claimed_proof: Option<ClaimedProof>) {
    let stored = STORED.take().filter(|_| response.get_status().is_success());
    STORED.set(stored.map(|upload| StoredUpload {
        claimed_proof,
        // Compute limits the secrets one request may read.
        secret_readable: request_bindings::can_read_secret(SECRET_KEY),
        ..upload
    }));
}

/// Send the check for the noted upload. Call only after the client has been
/// answered: this waits for the transcoder to accept the job, because leaving
/// earlier can cancel the request.
pub(crate) fn finish() {
    let Some(upload) = STORED.take() else {
        return;
    };
    match request_bindings::config(MODE_KEY) {
        Ok(Some(mode)) if mode.trim() == "log" => {}
        _ => return,
    }
    if !upload.secret_readable {
        report(&upload, "no secret read left in this request");
        return;
    }
    let secret = request_bindings::secret(SECRET_KEY)
        .ok()
        .flatten()
        .filter(|secret| !secret.trim().is_empty())
        .and_then(|secret| secret.trim().parse::<HeaderValue>().ok());
    let Some(secret) = secret else {
        report(&upload, "camera_proof_secret is not configured");
        return;
    };
    let (host, backend) = crate::transcoder_origin();
    let mut outcome = String::new();
    for _ in 0..ATTEMPTS {
        outcome = match request_for_host(&upload, &secret, host).send(backend) {
            Ok(response) if response.get_status() == StatusCode::ACCEPTED => return,
            Ok(response) if !response.get_status().is_server_error() => {
                report(&upload, &format!("HTTP {}", response.get_status()));
                return;
            }
            Ok(response) => format!("HTTP {}", response.get_status()),
            Err(error) => error.to_string(),
        };
    }
    report(&upload, &outcome);
}

/// Carries no uploader identity, so none can reach the log.
fn request_for_host(upload: &StoredUpload, secret: &HeaderValue, host: &str) -> Request {
    let claimed_proof = upload.claimed_proof.map(|claimed| {
        PROOF_HEADERS
            .iter()
            .zip(claimed)
            .map(|((name, _), present)| (name.to_string(), present.into()))
            .collect::<serde_json::Map<_, _>>()
    });
    Request::post(format!("https://{host}/camera-proof"))
        .with_header("Host", host)
        .with_header("Content-Type", "application/json")
        .with_header(SECRET_HEADER, secret)
        .with_body(
            serde_json::json!({
                "hash": upload.hash,
                "declared_type": upload.declared_type,
                "upload_route": upload.route.as_str(),
                "claimed_unverified_proof_headers": claimed_proof,
            })
            .to_string(),
        )
}

fn report(upload: &StoredUpload, reason: &str) {
    eprintln!(
        "[CAMERA-PROOF] Check not sent for {}: {reason}",
        upload.hash
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_for_host_targets_selected_transcoder_host() {
        let upload = StoredUpload {
            hash: "a".repeat(64),
            declared_type: "video/mp4".to_string(),
            route: Route::DirectPut,
            claimed_proof: Some([true, false, false, false, false]),
            secret_readable: true,
        };
        let secret = HeaderValue::from_static("test-secret");
        let req = request_for_host(&upload, &secret, crate::HETZNER_TRANSCODE_ADMISSION_HOST);
        assert_eq!(
            req.get_url_str(),
            "https://transcoder-worker.divine.video/camera-proof"
        );
        assert_eq!(
            req.get_header_str("Host"),
            Some(crate::HETZNER_TRANSCODE_ADMISSION_HOST)
        );
        assert_eq!(req.get_header_str(SECRET_HEADER), Some("test-secret"));
    }
}
