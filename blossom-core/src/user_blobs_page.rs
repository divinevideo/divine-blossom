//! Keyset pagination helpers for `GET /admin/api/user/{pubkey}`.
//!
//! Callers walking a large uploader's blob list pass `limit` and/or `after=<sha256>`
//! so each request only fetches metadata for one bounded slice of hashes in stable
//! ascending `sha256` order.

/// Default number of blobs per page when pagination is requested without an explicit `limit`.
pub const DEFAULT_USER_BLOBS_PAGE_LIMIT: usize = 100;

/// Maximum number of blobs per page to stay safely inside the Fastly Compute request budget.
pub const MAX_USER_BLOBS_PAGE_LIMIT: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserBlobsPageQuery {
    pub after: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserBlobsHashPage {
    pub hashes: Vec<String>,
    pub after: Option<String>,
    pub next_after: Option<String>,
    pub limit: usize,
    pub total: usize,
    pub has_more: bool,
}

/// Parse optional keyset pagination parameters (`after`, `limit`) from query pairs.
///
/// Returns `Ok(None)` when neither parameter is present so legacy callers that
/// omit pagination keep receiving the unpaginated JSON array response.
pub fn parse_user_blobs_page_query<'a, I>(pairs: I) -> Result<Option<UserBlobsPageQuery>, String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut saw_pagination = false;
    let mut raw_after: Option<&'a str> = None;
    let mut raw_limit: Option<&'a str> = None;

    for (key, value) in pairs {
        match key {
            "after" => {
                saw_pagination = true;
                raw_after = Some(value);
            }
            "limit" => {
                saw_pagination = true;
                raw_limit = Some(value);
            }
            _ => {}
        }
    }

    if !saw_pagination {
        return Ok(None);
    }

    let after = match raw_after.map(str::trim) {
        None | Some("") => None,
        Some(cursor) => {
            if cursor.len() != 64 || !cursor.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("Invalid 'after' cursor: expected 64-character hex sha256".to_string());
            }
            Some(cursor.to_ascii_lowercase())
        }
    };

    let limit = match raw_limit.map(str::trim) {
        None | Some("") => DEFAULT_USER_BLOBS_PAGE_LIMIT,
        Some(raw) => {
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| "Invalid 'limit': expected a positive integer".to_string())?;
            if parsed == 0 {
                return Err("Invalid 'limit': expected a positive integer".to_string());
            }
            parsed.min(MAX_USER_BLOBS_PAGE_LIMIT)
        }
    };

    Ok(Some(UserBlobsPageQuery { after, limit }))
}

/// Sort, deduplicate, and slice a user's blob hashes in ascending `sha256` order.
///
/// `next_after` is always derived from the last hash in the selected slice
/// whenever `has_more` is true, so callers still advance cleanly even if a
/// trailing hash in the index has no corresponding metadata record.
pub fn slice_user_blobs_page(hashes: &[String], query: &UserBlobsPageQuery) -> UserBlobsHashPage {
    let mut sorted: Vec<String> = hashes
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    sorted.sort();
    sorted.dedup();

    let total = sorted.len();
    let start = match query.after.as_deref() {
        Some(cursor) => sorted.partition_point(|h| h.as_str() <= cursor),
        None => 0,
    };

    let remaining = &sorted[start..];
    let page_len = remaining.len().min(query.limit);
    let page_hashes = remaining[..page_len].to_vec();
    let has_more = remaining.len() > page_len;
    let next_after = if has_more {
        page_hashes.last().cloned()
    } else {
        None
    };

    UserBlobsHashPage {
        hashes: page_hashes,
        after: query.after.clone(),
        next_after,
        limit: query.limit,
        total,
        has_more,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_hash(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    #[test]
    fn parse_returns_none_when_no_pagination_params_present() {
        let query = parse_user_blobs_page_query([("foo", "bar")]).unwrap();
        assert_eq!(query, None);
    }

    #[test]
    fn parse_defaults_limit_when_only_after_is_present() {
        let cursor = hex_hash(0x0a).to_ascii_uppercase();
        let query = parse_user_blobs_page_query([("after", cursor.as_str())])
            .unwrap()
            .expect("pagination should be enabled");
        assert_eq!(query.after.as_deref(), Some(hex_hash(0x0a).as_str()));
        assert_eq!(query.limit, DEFAULT_USER_BLOBS_PAGE_LIMIT);
    }

    #[test]
    fn parse_clamps_limit_and_accepts_empty_after_for_first_page() {
        let query = parse_user_blobs_page_query([("after", ""), ("limit", "9999")])
            .unwrap()
            .expect("pagination should be enabled");
        assert_eq!(query.after, None);
        assert_eq!(query.limit, MAX_USER_BLOBS_PAGE_LIMIT);
    }

    #[test]
    fn parse_rejects_invalid_after_and_limit() {
        assert!(parse_user_blobs_page_query([("after", "not-a-sha256")]).is_err());
        assert!(parse_user_blobs_page_query([("limit", "0")]).is_err());
        assert!(parse_user_blobs_page_query([("limit", "-5")]).is_err());
        assert!(parse_user_blobs_page_query([("limit", "abc")]).is_err());
    }

    #[test]
    fn slice_walks_all_hashes_in_stable_sorted_order() {
        let h1 = hex_hash(0x01);
        let h2 = hex_hash(0x02);
        let h3 = hex_hash(0x03);
        let h4 = hex_hash(0x04);
        let h5 = hex_hash(0x05);
        // Intentionally unsorted with a duplicate and uppercase variant.
        let raw = vec![
            h4.clone(),
            h2.to_ascii_uppercase(),
            h5.clone(),
            h1.clone(),
            h2.clone(),
            h3.clone(),
        ];

        let p1 = slice_user_blobs_page(
            &raw,
            &UserBlobsPageQuery {
                after: None,
                limit: 2,
            },
        );
        assert_eq!(p1.hashes, vec![h1.clone(), h2.clone()]);
        assert_eq!(p1.total, 5);
        assert!(p1.has_more);
        assert_eq!(p1.next_after.as_deref(), Some(h2.as_str()));

        // Adding a new hash smaller than the cursor between pages must not repeat h1/h2.
        let mut raw_with_new = raw.clone();
        raw_with_new.push(hex_hash(0x00));
        let p2 = slice_user_blobs_page(
            &raw_with_new,
            &UserBlobsPageQuery {
                after: p1.next_after.clone(),
                limit: 2,
            },
        );
        assert_eq!(p2.hashes, vec![h3.clone(), h4.clone()]);
        assert_eq!(p2.total, 6);
        assert!(p2.has_more);
        assert_eq!(p2.next_after.as_deref(), Some(h4.as_str()));

        let p3 = slice_user_blobs_page(
            &raw_with_new,
            &UserBlobsPageQuery {
                after: p2.next_after.clone(),
                limit: 2,
            },
        );
        assert_eq!(p3.hashes, vec![h5.clone()]);
        assert!(!p3.has_more);
        assert_eq!(p3.next_after, None);
    }

    #[test]
    fn slice_handles_cursor_past_end_and_exact_page_boundary() {
        let h1 = hex_hash(0x10);
        let h2 = hex_hash(0x20);
        let raw = vec![h1.clone(), h2.clone()];

        let exact = slice_user_blobs_page(
            &raw,
            &UserBlobsPageQuery {
                after: None,
                limit: 2,
            },
        );
        assert_eq!(exact.hashes, vec![h1, h2]);
        assert!(!exact.has_more);
        assert_eq!(exact.next_after, None);

        let past_end = slice_user_blobs_page(
            &raw,
            &UserBlobsPageQuery {
                after: Some(hex_hash(0xff)),
                limit: 2,
            },
        );
        assert!(past_end.hashes.is_empty());
        assert!(!past_end.has_more);
        assert_eq!(past_end.next_after, None);
        assert_eq!(past_end.total, 2);
    }
}
