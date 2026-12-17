use std::cmp::Ordering;

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::bunny;
use crate::config::Config;

/// Characters left unencoded in a path segment: RFC 3986 unreserved.
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Percent-encode every `/`-separated segment of `path`, keeping the slashes.
pub fn encode_path(path: &str) -> String {
    path.split('/')
        .map(|s| utf8_percent_encode(s, SEGMENT).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

/// Case-insensitive "natural" ordering: runs of digits compare by numeric
/// value, so `file2` sorts before `file10`. Names that only differ in case or
/// leading zeros fall back to plain byte order, so the result is deterministic.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut x, mut y) = (a, b);
    loop {
        match (x.chars().next(), y.chars().next()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(cx), Some(cy)) if cx.is_ascii_digit() && cy.is_ascii_digit() => {
                let (nx, rx) = split_digits(x);
                let (ny, ry) = split_digits(y);
                // Compare numerically without parsing (numbers may be huge):
                // ignore leading zeros, then a longer number is bigger.
                let (tx, ty) = (nx.trim_start_matches('0'), ny.trim_start_matches('0'));
                let ord = tx.len().cmp(&ty.len()).then_with(|| tx.cmp(ty));
                if ord != Ordering::Equal {
                    return ord;
                }
                (x, y) = (rx, ry);
            }
            (Some(cx), Some(cy)) => {
                let ord = cx.to_lowercase().cmp(cy.to_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
                (x, y) = (&x[cx.len_utf8()..], &y[cy.len_utf8()..]);
            }
        }
    }
}

fn split_digits(s: &str) -> (&str, &str) {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    s.split_at(end)
}

#[derive(Debug)]
pub struct SignError(String);

impl std::fmt::Display for SignError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "signing download URL failed: {}", self.0)
    }
}

impl std::error::Error for SignError {}

pub struct Entry {
    /// Name relative to the listed prefix.
    pub name: String,
    pub size: u64,
    pub last_modified: Option<String>,
}

#[derive(Default)]
pub struct Listing {
    /// Sub-directory names relative to the listed prefix, without trailing `/`.
    pub dirs: Vec<String>,
    pub files: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Name,
    Size,
    Modified,
}

impl SortKey {
    pub const ALL: [SortKey; 3] = [SortKey::Name, SortKey::Size, SortKey::Modified];

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SortKey::Name => "name",
            SortKey::Size => "size",
            SortKey::Modified => "modified",
        }
    }

    /// The order a column starts in when first clicked: names A→Z,
    /// sizes and dates biggest/newest first.
    pub fn default_order(self) -> Order {
        match self {
            SortKey::Name => Order::Asc,
            SortKey::Size | SortKey::Modified => Order::Desc,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    Asc,
    Desc,
}

impl Order {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "asc" => Some(Order::Asc),
            "desc" => Some(Order::Desc),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Order::Asc => "asc",
            Order::Desc => "desc",
        }
    }

    pub fn reverse(self) -> Self {
        match self {
            Order::Asc => Order::Desc,
            Order::Desc => Order::Asc,
        }
    }

    fn apply(self, ord: Ordering) -> Ordering {
        match self {
            Order::Asc => ord,
            Order::Desc => ord.reverse(),
        }
    }
}

impl Listing {
    pub fn is_empty(&self) -> bool {
        self.dirs.is_empty() && self.files.is_empty()
    }

    /// Re-sort the files by `key`, ties broken by name. Folders stay on top;
    /// they have no size or date, so they follow `order` only when sorting by
    /// name and otherwise stay A→Z.
    pub fn sort(&mut self, key: SortKey, order: Order) {
        let dir_order = if key == SortKey::Name {
            order
        } else {
            Order::Asc
        };
        self.dirs.sort_by(|a, b| dir_order.apply(natural_cmp(a, b)));
        self.files.sort_by(|a, b| {
            let by_name = || natural_cmp(&a.name, &b.name);
            match key {
                SortKey::Name => order.apply(by_name()),
                SortKey::Size => order.apply(a.size.cmp(&b.size)).then_with(by_name),
                // S3 timestamps are ISO 8601 in UTC, so they sort as strings.
                SortKey::Modified => order
                    .apply(a.last_modified.cmp(&b.last_modified))
                    .then_with(by_name),
            }
        });
    }
}

/// Shared, per-process access to the storage zone and the signing key.
pub struct Store {
    client: s3::Client,
    bucket: String,
    cdn_base: String,
    token_key: String,
    link_ttl: i64,
}

impl Store {
    pub fn new(config: &Config) -> Result<Self, s3::Error> {
        let creds = s3::Credentials::new(&config.storage, &config.key)?;
        let client = s3::Client::builder(&config.s3_endpoint)?
            .auth(s3::Auth::Static(creds))
            .region(&config.region)
            .build()?;
        Ok(Self {
            client,
            bucket: config.storage.clone(),
            cdn_base: config.cdn_base(),
            token_key: config.token_key.clone(),
            link_ttl: config.link_ttl,
        })
    }

    /// List the direct children of `prefix` (empty, or ending in `/`),
    /// following continuation tokens until the listing is complete.
    pub async fn list(&self, prefix: &str) -> Result<Listing, s3::Error> {
        let mut listing = Listing::default();
        let mut token: Option<String> = None;
        loop {
            let mut req = self
                .client
                .objects()
                .list_v2(&self.bucket)
                .delimiter("/")
                .prefix(prefix);
            if let Some(t) = token.take() {
                req = req.continuation_token(t)?;
            }
            let page = req.send().await?;

            listing
                .dirs
                .extend(page.common_prefixes.iter().filter_map(|p| {
                    let name = p.strip_prefix(prefix)?.trim_end_matches('/');
                    (!name.is_empty()).then(|| name.to_string())
                }));
            listing
                .files
                .extend(page.contents.into_iter().filter_map(|o| {
                    let name = o.key.strip_prefix(prefix)?;
                    // Skip the "directory marker" object some tools create.
                    (!name.is_empty()).then(|| Entry {
                        name: name.to_string(),
                        size: o.size,
                        last_modified: o.last_modified,
                    })
                }));

            match page.next_continuation_token {
                Some(t) if page.is_truncated => token = Some(t),
                _ => break,
            }
        }
        listing.sort(SortKey::Name, Order::Asc);
        Ok(listing)
    }

    /// A signed pull zone URL for the object `key`.
    pub fn signed_url(&self, key: &str) -> Result<String, SignError> {
        let url = format!("{}/{}", self.cdn_base, encode_path(key));
        bunny::sign_url(
            &url,
            &self.token_key,
            self.link_ttl,
            "",    // user_ip
            false, // is_directory
            "",    // path_allowed
            "",    // countries_allowed
            "",    // countries_blocked
            false, // ignore_params
            None,  // expires_at
            0,     // speed_limit
        )
        .map_err(SignError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_segments_but_not_slashes() {
        assert_eq!(encode_path("a b/c#d?.txt"), "a%20b/c%23d%3F.txt");
        assert_eq!(encode_path("plain/file-1_2.~x"), "plain/file-1_2.~x");
        assert_eq!(encode_path("ü"), "%C3%BC");
    }

    fn sample() -> Listing {
        let file = |name: &str, size, modified: &str| Entry {
            name: name.into(),
            size,
            last_modified: Some(modified.into()),
        };
        Listing {
            dirs: vec!["b".into(), "A".into()],
            files: vec![
                file("small", 1, "2025-01-01T00:00:00.000Z"),
                file("big", 100, "2024-01-01T00:00:00.000Z"),
                file("also-big", 100, "2026-01-01T00:00:00.000Z"),
            ],
        }
    }

    fn names(l: &Listing) -> Vec<&str> {
        l.files.iter().map(|f| f.name.as_str()).collect()
    }

    #[test]
    fn sort_listing() {
        let mut l = sample();
        l.sort(SortKey::Name, Order::Desc);
        assert_eq!(l.dirs, ["b", "A"]);
        assert_eq!(names(&l), ["small", "big", "also-big"]);

        // Size desc: ties stay A→Z, folders stay A→Z.
        l.sort(SortKey::Size, Order::Desc);
        assert_eq!(l.dirs, ["A", "b"]);
        assert_eq!(names(&l), ["also-big", "big", "small"]);

        l.sort(SortKey::Size, Order::Asc);
        assert_eq!(names(&l), ["small", "also-big", "big"]);

        l.sort(SortKey::Modified, Order::Desc);
        assert_eq!(names(&l), ["also-big", "small", "big"]);
    }

    #[test]
    fn natural_order() {
        let mut names = vec![
            "file10.txt",
            "Zebra",
            "file2.txt",
            "apple",
            "File1.txt",
            "file02.txt",
            "img-9",
            "img-10",
            "a",
            "A",
            "v1.10",
            "v1.9",
            "99999999999999999999999",
            "5",
        ];
        names.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(
            names,
            vec![
                "5",
                "99999999999999999999999",
                "A",
                "a",
                "apple",
                "File1.txt",
                "file02.txt",
                "file2.txt",
                "file10.txt",
                "img-9",
                "img-10",
                "v1.9",
                "v1.10",
                "Zebra",
            ]
        );
    }
}
