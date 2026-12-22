//! Decides what a C2PA reader report says about where a video came from.
//!
//! These are the rules the Divine app applies to a shared clip
//! (`ClipProvenanceVerifier` in divine-mobile, described in its
//! `docs/DM_CLIP_SHARING.md`), and the outcomes carry the same names. Change
//! them there first and mirror the change here, so one video never gets two
//! different answers.

use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;

const CREATED: &str = "c2pa.created";
const OPENED: &str = "c2pa.opened";
const UNTRUSTED: &str = "signingCredential.untrusted";
const TRUSTED: &str = "signingCredential.trusted";
const DIGITAL_CAPTURE: &str = "newscodes/digitalsourcetype/digitalCapture";
const COMPOSITE_CAPTURE: &str = "newscodes/digitalsourcetype/compositeCapture";
/// How many edits deep a history is followed.
const MAX_CHAIN_DEPTH: usize = 16;
const MAX_SIGNER_CHARS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    /// Signed by ProofSign and leading back to Divine camera captures.
    Verified,
    /// Signed by ProofSign, but the history does not lead back to captures.
    NotCameraCapture,
    /// The video, or footage in its history, was signed by someone else.
    UntrustedSigner,
    /// A manifest is there but fails validation.
    Invalid,
    /// The file carries no manifest.
    NoCredentials,
    /// The check could not run. Says nothing about the video.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Verdict {
    pub(crate) outcome: Outcome,
    /// The name in the signing certificate. Anyone can put any name in a
    /// certificate, so it identifies nobody unless `signer_trusted` is set.
    pub(crate) signer: Option<String>,
    pub(crate) signer_trusted: bool,
}

/// Judges a reader report, or returns `None` when it names no active manifest.
/// The reader reports a missing manifest as an error of its own, so a report
/// without one is unreadable rather than evidence of an unsigned file.
pub(crate) fn evaluate(report: &Value) -> Option<Verdict> {
    let active_label = report.get("active_manifest")?.as_str()?;
    let active = report.get("manifests")?.get(active_label)?;
    let trusted = trusted_labels(report);
    Some(Verdict {
        outcome: outcome(report, active_label, &trusted),
        signer: signer_name(active),
        signer_trusted: trusted.contains(active_label),
    })
}

fn outcome(report: &Value, active_label: &str, trusted: &HashSet<&str>) -> Outcome {
    let failures = failure_codes(report);
    let state = report["validation_state"].as_str();
    if state != Some("Trusted") || !failures.is_empty() {
        let only_untrusted = !failures.is_empty() && failures.iter().all(|c| *c == UNTRUSTED);
        let valid_but_untrusted = state == Some("Valid") && failures.is_empty();
        return if only_untrusted || valid_but_untrusted {
            Outcome::UntrustedSigner
        } else {
            Outcome::Invalid
        };
    }

    let manifests = &report["manifests"];
    let every_source_is_capture = manifests.as_object().is_some_and(|all| {
        all.values().flat_map(actions).all(|action| {
            action.get("digitalSourceType").is_none_or(Value::is_null)
                || has_source_type(action, DIGITAL_CAPTURE)
                || has_source_type(action, COMPOSITE_CAPTURE)
        })
    });
    let mut walk = HistoryWalk {
        manifests,
        trusted,
        visiting: HashSet::new(),
        proven: HashSet::new(),
        problems: HashSet::new(),
    };
    if every_source_is_capture && walk.leads_to_captures(active_label, 0) {
        return Outcome::Verified;
    }
    // The source-type check can fail before the walk has looked at anyone's
    // signature, which matches the app: it then reports no other problem.
    [Outcome::Invalid, Outcome::UntrustedSigner]
        .into_iter()
        .find(|problem| walk.problems.contains(problem))
        .unwrap_or(Outcome::NotCameraCapture)
}

/// One walk from the active manifest back to the recordings it was made from.
struct HistoryWalk<'a> {
    manifests: &'a Value,
    trusted: &'a HashSet<&'a str>,
    /// Manifests on the path being followed, so a cycle is refused.
    visiting: HashSet<&'a str>,
    /// Manifests already shown to lead back to captures. A refusal is not
    /// remembered: it can come from the depth limit on a longer path.
    proven: HashSet<&'a str>,
    /// Why footage was refused, when that is more than its history.
    problems: HashSet<Outcome>,
}

impl<'a> HistoryWalk<'a> {
    fn leads_to_captures(&mut self, label: &str, depth: usize) -> bool {
        let Some((label, manifest)) = self
            .manifests
            .as_object()
            .and_then(|all| all.get_key_value(label))
        else {
            return false;
        };
        if self.proven.contains(label.as_str()) {
            return true;
        }
        if depth > MAX_CHAIN_DEPTH || !self.visiting.insert(label) {
            return false;
        }
        let leads = self.manifest_leads_to_captures(manifest, depth);
        self.visiting.remove(label.as_str());
        if leads {
            self.proven.insert(label);
        }
        leads
    }

    fn manifest_leads_to_captures(&mut self, manifest: &'a Value, depth: usize) -> bool {
        let Some(first) = actions(manifest).next() else {
            return false;
        };
        let ingredients: Vec<&Value> = manifest["ingredients"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|ingredient| ingredient.is_object())
            .collect();
        match first["action"].as_str() {
            Some(CREATED) if has_source_type(first, DIGITAL_CAPTURE) => true,
            Some(CREATED) if has_source_type(first, COMPOSITE_CAPTURE) => {
                ingredients.iter().any(|i| has_format(i, "video/"))
                    && ingredients.iter().all(|ingredient| {
                        !is_parent(ingredient)
                            && self.ingredient_leads_to_captures(ingredient, depth)
                    })
            }
            Some(OPENED) => {
                let parents: Vec<_> = ingredients.iter().filter(|i| is_parent(i)).collect();
                parents.len() == 1
                    && is_footage(parents[0])
                    && ingredients
                        .iter()
                        .all(|ingredient| self.ingredient_leads_to_captures(ingredient, depth))
            }
            _ => false,
        }
    }

    fn ingredient_leads_to_captures(&mut self, ingredient: &'a Value, depth: usize) -> bool {
        if ingredient["relationship"] == "inputTo" {
            return false;
        }
        if !is_footage(ingredient) {
            return true;
        }
        let Some(label) = ingredient["active_manifest"].as_str() else {
            return false;
        };
        // An ingredient keeps the validation recorded when it was added. The
        // app signs without trust anchors, so `untrusted` is expected there.
        if failure_codes(ingredient).iter().any(|c| *c != UNTRUSTED) {
            self.problems.insert(Outcome::Invalid);
            return false;
        }
        if !self.trusted.contains(label) {
            self.problems.insert(Outcome::UntrustedSigner);
            return false;
        }
        self.leads_to_captures(label, depth + 1)
    }
}

/// Footage must lead back to captures itself: a video, or the photo an edit
/// was made from. Other images and sounds are declared components.
fn is_footage(ingredient: &Value) -> bool {
    has_format(ingredient, "video/") || (is_parent(ingredient) && has_format(ingredient, "image/"))
}

fn is_parent(ingredient: &Value) -> bool {
    ingredient["relationship"] == "parentOf"
}

fn has_format(ingredient: &Value, prefix: &str) -> bool {
    ingredient["format"]
        .as_str()
        .is_some_and(|format| format.starts_with(prefix))
}

fn has_source_type(action: &Value, suffix: &str) -> bool {
    action["digitalSourceType"]
        .as_str()
        .is_some_and(|source| source.ends_with(suffix))
}

/// Every action in a manifest's `c2pa.actions` assertions, v1 or v2.
fn actions(manifest: &Value) -> impl Iterator<Item = &Value> {
    manifest["assertions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|assertion| {
            assertion["label"]
                .as_str()
                .is_some_and(|label| label.starts_with("c2pa.actions"))
        })
        .filter_map(|assertion| assertion["data"]["actions"].as_array())
        .flatten()
        .filter(|action| action.is_object())
}

/// Validation entries for the active manifest and for each ingredient delta.
fn validation_entries<'a>(
    report: &'a Value,
    kind: &'static str,
) -> impl Iterator<Item = &'a Value> {
    let results = &report["validation_results"];
    let deltas = results["ingredientDeltas"].as_array().into_iter().flatten();
    std::iter::once(&results["activeManifest"][kind])
        .chain(deltas.map(move |delta| &delta["validationDeltas"][kind]))
        .filter_map(Value::as_array)
        .flatten()
}

/// Every failure code a report, or an ingredient in it, lists.
fn failure_codes(report: &Value) -> Vec<&str> {
    report["validation_status"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(validation_entries(report, "failure"))
        .filter_map(|entry| entry["code"].as_str())
        .collect()
}

/// Labels of the manifests whose signer the reader found among the trusted
/// anchors. An untrusted ingredient may leave no trace at all, so only the
/// explicit trusted code counts.
fn trusted_labels(report: &Value) -> HashSet<&str> {
    validation_entries(report, "success")
        .filter(|entry| entry["code"] == TRUSTED)
        .filter_map(|entry| signature_label(entry["url"].as_str()?))
        .collect()
}

/// The manifest label in a status URL `…/c2pa/<label>/c2pa.signature`.
fn signature_label(url: &str) -> Option<&str> {
    url.match_indices("/c2pa/").find_map(|(at, marker)| {
        let (label, rest) = url[at + marker.len()..].split_once('/')?;
        (!label.is_empty() && rest.starts_with("c2pa.signature")).then_some(label)
    })
}

fn signer_name(manifest: &Value) -> Option<String> {
    let signature = &manifest["signature_info"];
    ["issuer", "common_name"]
        .iter()
        .filter_map(|field| signature[*field].as_str())
        .map(str::trim)
        .find(|name| !name.is_empty())
        .map(|name| name.chars().take(MAX_SIGNER_CHARS).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CAPTURE: &str = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture";
    const COMPOSITE: &str = "http://cv.iptc.org/newscodes/digitalsourcetype/compositeCapture";
    const SYNTHETIC: &str =
        "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia";

    fn manifest(action: &str, source: Option<&str>, ingredients: Value) -> Value {
        let mut first = json!({"action": action});
        if let Some(source) = source {
            first["digitalSourceType"] = json!(source);
        }
        json!({
            "assertions": [{"label": "c2pa.actions.v2", "data": {"actions": [first]}}],
            "ingredients": ingredients,
            "signature_info": {"issuer": "Synthetic Signer", "common_name": "Synthetic Leaf"},
        })
    }

    fn footage(label: &str, relationship: &str) -> Value {
        json!({
            "format": "video/mp4", "relationship": relationship, "active_manifest": label,
            "validation_status": [{"code": UNTRUSTED}],
        })
    }

    fn trust(label: &str) -> Value {
        json!({"code": TRUSTED, "url": format!("self#jumbf=/c2pa/{label}/c2pa.signature")})
    }

    /// A report whose active manifest is `active`, with every label in
    /// `trusted` signed by a trusted signer.
    fn report(manifests: Value, trusted: &[&str]) -> Value {
        let deltas: Vec<_> = trusted
            .iter()
            .filter(|label| **label != "active")
            .map(|label| json!({"validationDeltas": {"success": [trust(label)], "failure": []}}))
            .collect();
        json!({
            "active_manifest": "active",
            "validation_state": "Trusted",
            "manifests": manifests,
            "validation_results": {
                "activeManifest": {"success": [trust("active")], "failure": []},
                "ingredientDeltas": deltas,
            },
        })
    }

    fn judged(report: Value) -> Outcome {
        evaluate(&report).unwrap().outcome
    }

    #[test]
    fn a_trusted_camera_recording_is_verified() {
        let verdict = evaluate(&report(
            json!({"active": manifest(CREATED, Some(CAPTURE), json!([]))}),
            &["active"],
        ))
        .unwrap();
        assert_eq!(verdict.outcome, Outcome::Verified);
        assert_eq!(verdict.signer.as_deref(), Some("Synthetic Signer"));
        assert!(verdict.signer_trusted);
    }

    #[test]
    fn an_edit_and_a_merge_lead_back_through_their_ingredients() {
        let edit = json!({
            "active": manifest(OPENED, None, json!([
                footage("clip", "parentOf"),
                {"format": "audio/mp4", "relationship": "componentOf"},
            ])),
            "clip": manifest(CREATED, Some(CAPTURE), json!([])),
        });
        assert_eq!(judged(report(edit, &["active", "clip"])), Outcome::Verified);
        let merge = json!({
            "active": manifest(CREATED, Some(COMPOSITE), json!([
                footage("clip", "componentOf"), footage("edit", "componentOf"),
            ])),
            "edit": manifest(OPENED, None, json!([footage("clip", "parentOf")])),
            "clip": manifest(CREATED, Some(CAPTURE), json!([])),
        });
        assert_eq!(
            judged(report(merge, &["active", "edit", "clip"])),
            Outcome::Verified
        );
    }

    #[test]
    fn a_trusted_signature_alone_does_not_make_a_capture() {
        for manifests in [
            json!({"active": manifest(CREATED, Some(SYNTHETIC), json!([]))}),
            json!({"active": manifest(CREATED, None, json!([]))}),
            json!({"active": manifest("c2pa.published", Some(CAPTURE), json!([]))}),
            json!({"active": {"signature_info": {}}}),
            // Footage without a manifest of its own.
            json!({"active": manifest(OPENED, None, json!([
                {"format": "video/mp4", "relationship": "parentOf"}
            ]))}),
            // A merge that names a parent, and one without any video.
            json!({"active": manifest(CREATED, Some(COMPOSITE), json!([
                footage("clip", "parentOf")
            ])), "clip": manifest(CREATED, Some(CAPTURE), json!([]))}),
            json!({"active": manifest(CREATED, Some(COMPOSITE), json!([]))}),
            // Two parents, and an input that is not footage.
            json!({"active": manifest(OPENED, None, json!([
                footage("clip", "parentOf"), footage("clip", "parentOf")
            ])), "clip": manifest(CREATED, Some(CAPTURE), json!([]))}),
            json!({"active": manifest(OPENED, None, json!([
                footage("clip", "parentOf"),
                {"format": "image/png", "relationship": "inputTo"},
            ])), "clip": manifest(CREATED, Some(CAPTURE), json!([]))}),
            // A synthetic source anywhere in the store fails the video.
            json!({"active": manifest(CREATED, Some(CAPTURE), json!([])),
                   "overlay": manifest(CREATED, Some(SYNTHETIC), json!([]))}),
            // A history that refers back to itself.
            json!({"active": manifest(OPENED, None, json!([footage("active", "parentOf")]))}),
        ] {
            let shown = manifests.to_string();
            assert_eq!(
                judged(report(manifests, &["active", "clip", "overlay"])),
                Outcome::NotCameraCapture,
                "{shown}"
            );
        }
    }

    #[test]
    fn footage_signed_by_someone_else_is_an_untrusted_signer() {
        let manifests = json!({
            "active": manifest(OPENED, None, json!([footage("clip", "parentOf")])),
            "clip": manifest(CREATED, Some(CAPTURE), json!([])),
        });
        let verdict = evaluate(&report(manifests, &["active"])).unwrap();
        assert_eq!(verdict.outcome, Outcome::UntrustedSigner);
        // The final signer is ours; only the footage is not.
        assert!(verdict.signer_trusted);
    }

    #[test]
    fn footage_that_had_failed_validation_is_invalid() {
        let mut clip = footage("clip", "parentOf");
        clip["validation_results"] =
            json!({"activeManifest": {"failure": [{"code": "assertion.bmffHash.mismatch"}]}});
        let manifests = json!({
            "active": manifest(OPENED, None, json!([clip])),
            "clip": manifest(CREATED, Some(CAPTURE), json!([])),
        });
        assert_eq!(
            judged(report(manifests, &["active", "clip"])),
            Outcome::Invalid
        );
    }

    #[test]
    fn another_signer_and_a_failed_validation_stay_apart() {
        let capture = json!({"active": manifest(CREATED, Some(CAPTURE), json!([]))});
        for (state, codes, expected) in [
            ("Valid", vec![], Outcome::UntrustedSigner),
            ("Valid", vec![UNTRUSTED], Outcome::UntrustedSigner),
            ("Invalid", vec![UNTRUSTED], Outcome::UntrustedSigner),
            ("Invalid", vec![], Outcome::Invalid),
            (
                "Invalid",
                vec![UNTRUSTED, "assertion.bmffHash.mismatch"],
                Outcome::Invalid,
            ),
            ("Trusted", vec!["claimSignature.mismatch"], Outcome::Invalid),
        ] {
            let failures: Vec<_> = codes.iter().map(|code| json!({"code": code})).collect();
            let verdict = evaluate(&json!({
                "active_manifest": "active",
                "validation_state": state,
                "validation_status": failures,
                "manifests": capture,
            }))
            .unwrap();
            assert_eq!(verdict.outcome, expected, "{state} {codes:?}");
            assert!(!verdict.signer_trusted);
            assert_eq!(verdict.signer.as_deref(), Some("Synthetic Signer"));
        }
    }

    #[test]
    fn a_history_deeper_than_the_limit_is_refused() {
        let chain = |edits: usize| {
            let mut manifests = serde_json::Map::new();
            for index in 0..edits {
                let label = if index == 0 {
                    "active".to_string()
                } else {
                    format!("m{index}")
                };
                let parent = format!("m{}", index + 1);
                manifests.insert(
                    label,
                    manifest(OPENED, None, json!([footage(&parent, "parentOf")])),
                );
            }
            manifests.insert(
                format!("m{edits}"),
                manifest(CREATED, Some(CAPTURE), json!([])),
            );
            let labels: Vec<String> = (1..=edits).map(|index| format!("m{index}")).collect();
            let mut trusted: Vec<&str> = labels.iter().map(String::as_str).collect();
            trusted.push("active");
            judged(report(Value::Object(manifests), &trusted))
        };
        assert_eq!(chain(MAX_CHAIN_DEPTH), Outcome::Verified);
        assert_eq!(chain(MAX_CHAIN_DEPTH + 1), Outcome::NotCameraCapture);
    }

    #[test]
    fn a_report_without_an_active_manifest_is_no_verdict() {
        for report in [
            json!({}),
            json!([]),
            json!({"active_manifest": "active"}),
            json!({"active_manifest": "active", "manifests": {}}),
            json!({"manifests": {"active": {}}}),
        ] {
            assert_eq!(evaluate(&report), None, "{report}");
        }
    }

    #[test]
    fn signer_names_are_bounded_and_fall_back_to_the_common_name() {
        let name = |info: Value| signer_name(&json!({ "signature_info": info }));
        assert_eq!(
            name(json!({"issuer": " ", "common_name": "Leaf"})).as_deref(),
            Some("Leaf")
        );
        assert_eq!(name(json!({})), None);
        let long = name(json!({"issuer": "é".repeat(500)})).unwrap();
        assert_eq!(long.chars().count(), MAX_SIGNER_CHARS);
    }

    #[test]
    fn only_a_signature_url_names_a_trusted_manifest() {
        assert_eq!(
            signature_label("self#jumbf=/c2pa/urn:c2pa:one/c2pa.signature"),
            Some("urn:c2pa:one")
        );
        assert_eq!(
            signature_label("self#jumbf=/c2pa/urn:c2pa:one/c2pa.assertions/x"),
            None
        );
        assert_eq!(signature_label("Cose_Sign1"), None);
    }
}
