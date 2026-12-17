use topcoat::{
    Result,
    context::{Cx, context, try_context},
    cookie::{CookieLayer, Key},
    router::{
        Router, Slot,
        error::{SeeOther, not_found, see_other},
        layout, page, path_param, query_params, route,
    },
    view::{View, component, view},
};

use crate::auth::{self, AuthSettings, Realms};
use crate::store::{Order, SortKey, Store, encode_path};

path_param!(*dir_path);
path_param!(*key);

const STYLE: &str = "
body { font-family: system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; color: #222; }
nav { margin-bottom: 1rem; }
nav a { text-decoration: none; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .35rem .6rem; border-bottom: 1px solid #eee; }
td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
td.muted { color: #777; }
a { color: #0b5cad; }
th a.sort { color: inherit; text-decoration: none; }
th a.sort:hover { text-decoration: underline; }
header.user { display: flex; justify-content: flex-end; align-items: center; gap: .6rem; color: #555; font-size: .9rem; margin-bottom: 1rem; }
header.user form { margin: 0; }
header.warning { background: #fff3cd; border: 1px solid #e0b100; color: #6b4e00; padding: .4rem .7rem; border-radius: 4px; margin-bottom: 1rem; font-size: .9rem; }
ul.realms { list-style: none; padding: 0; }
ul.realms li { margin: .5rem 0; }
";

/// `auth` is `None` only with the explicit `--no-auth` option: the login
/// layer and routes are then not registered at all.
pub fn router(store: Store, auth: Option<(Realms, AuthSettings)>, cookie_key: Key) -> Router {
    let mut builder = Router::builder()
        .with(store)
        .with(cookie_key)
        .layer(CookieLayer::new())
        .layout(root_layout)
        .page(home)
        .page(browse)
        .route(download);
    if let Some((realms, settings)) = auth {
        builder = builder
            .with(realms)
            .with(settings)
            .layer(auth::require_login)
            .page(auth::login)
            .route(auth::login_realm)
            .page(auth::callback)
            .route(auth::logout);
    }
    builder.build()
}

#[layout("/")]
async fn root_layout(cx: &Cx, slot: Slot<'_>) -> Result<impl View> {
    let session = auth::current_session(cx);
    let auth_disabled = try_context::<Realms>(cx).is_none();
    Ok(view! {
        <!DOCTYPE html>
        <html lang="en">
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>"Files"</title>
                <style>(STYLE)</style>
            </head>
            <body>
                if auth_disabled {
                    <header class="warning">"Authentication disabled (--no-auth): local testing only"</header>
                }
                if let Some(session) = session {
                    let realm = context::<Realms>(cx)
                        .get(&session.realm)
                        .map(|r| r.label.clone())
                        .unwrap_or_default();
                    <header class="user">
                        <span>"Signed in as " <strong>(session.display_name().to_string())</strong> " (" (realm) ")"</span>
                        <form method="post" action="/logout"><button type="submit">"Sign out"</button></form>
                    </header>
                }
                (slot)
            </body>
        </html>
    })
}

#[page("/(app)")]
async fn home(cx: &Cx) -> Result<impl View> {
    Ok(view! { listing(segments: Vec::new()) })
}

#[page("/(app)/browse/{*dir_path}")]
async fn browse(cx: &Cx) -> Result<impl View> {
    let segments: Vec<String> = dir_path(cx)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(view! { listing(segments: segments) })
}

/// Redirect to a freshly signed CDN URL for the object.
#[route(GET "/(app)/download/{*key}")]
async fn download(cx: &Cx) -> Result<SeeOther> {
    let key = key(cx).collect::<Vec<_>>().join("/");
    let url = context::<Store>(cx)
        .signed_url(&key)
        .inspect_err(|e| tracing::error!(key, "{e}"))?;
    Ok(see_other(url))
}

#[query_params]
struct SortQuery {
    sort: Option<String>,
    order: Option<String>,
}

/// The listing order chosen with `?sort=…&order=…`.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Sort {
    key: SortKey,
    order: Order,
}

impl Sort {
    const DEFAULT: Sort = Sort {
        key: SortKey::Name,
        order: Order::Asc,
    };

    /// Unknown or missing values fall back to the defaults rather than
    /// failing the request.
    fn from_query(cx: &Cx) -> Self {
        let Ok(q) = query_params::<SortQuery>(cx) else {
            return Self::DEFAULT;
        };
        let key = q
            .sort
            .as_deref()
            .and_then(SortKey::parse)
            .unwrap_or(SortKey::Name);
        let order = q
            .order
            .as_deref()
            .and_then(Order::parse)
            .unwrap_or(key.default_order());
        Sort { key, order }
    }

    /// The query string for this order, empty for the default so plain
    /// links stay plain.
    fn query(self) -> String {
        if self == Self::DEFAULT {
            String::new()
        } else {
            format!("?sort={}&order={}", self.key.as_str(), self.order.as_str())
        }
    }

    /// Where clicking the `key` column header leads: the same column flips
    /// direction, another column starts in its natural direction.
    fn toggled(self, key: SortKey) -> Sort {
        let order = if key == self.key {
            self.order.reverse()
        } else {
            key.default_order()
        };
        Sort { key, order }
    }
}

/// A column header (label, href, arrow, numeric?) for each column.
fn headers(current: Sort, path: &str) -> Vec<(&'static str, String, &'static str, bool)> {
    SortKey::ALL
        .into_iter()
        .map(|key| {
            let label = match key {
                SortKey::Name => "Name",
                SortKey::Size => "Size",
                SortKey::Modified => "Modified",
            };
            let arrow = match (key == current.key, current.order) {
                (false, _) => "",
                (true, Order::Asc) => " ▲",
                (true, Order::Desc) => " ▼",
            };
            let next = current.toggled(key);
            // Spell out the default order too, otherwise its link would be
            // the bare path.
            let href = format!(
                "{path}?sort={}&order={}",
                next.key.as_str(),
                next.order.as_str()
            );
            (label, href, arrow, key == SortKey::Size)
        })
        .collect()
}

/// Directory listing for the prefix made of `segments`.
#[component]
async fn listing(cx: &Cx, segments: Vec<String>) -> Result<impl View> {
    let prefix: String = segments.iter().map(|s| format!("{s}/")).collect();
    let mut listing = context::<Store>(cx)
        .list(&prefix)
        .await
        .inspect_err(|e| tracing::error!(prefix, "listing failed: {e}"))?;
    if !segments.is_empty() && listing.is_empty() {
        return Err(not_found().into());
    }

    let sort = Sort::from_query(cx);
    listing.sort(sort.key, sort.order);
    // Carried along on folder links so the order sticks while browsing.
    let q = sort.query();

    let here = if segments.is_empty() {
        "/".to_string()
    } else {
        browse_href(&segments.join("/"))
    };
    let headers = headers(sort, &here);

    // (label, href) for each breadcrumb after the root.
    let crumbs: Vec<(String, String)> = segments
        .iter()
        .enumerate()
        .map(|(i, s)| {
            (
                s.clone(),
                format!("{}{q}", browse_href(&segments[..=i].join("/"))),
            )
        })
        .collect();
    let parent = match segments.len() {
        0 => None,
        1 => Some(format!("/{q}")),
        n => Some(format!("{}{q}", browse_href(&segments[..n - 1].join("/")))),
    };

    Ok(view! {
        <nav>
            <a href=(format!("/{q}"))>"root"</a>
            for (label, href) in crumbs {
                " / " <a href=(href)>(label)</a>
            }
        </nav>
        <table>
            <thead>
                <tr>
                    for (label, href, arrow, numeric) in headers {
                        <th class=(if numeric { "num" } else { "" })>
                            <a class="sort" href=(href)>(label) (arrow)</a>
                        </th>
                    }
                </tr>
            </thead>
            <tbody>
                if let Some(parent) = parent {
                    <tr><td><a href=(parent)>"../"</a></td><td></td><td></td></tr>
                }
                for dir in listing.dirs {
                    <tr>
                        <td><a href=(format!("{}{q}", browse_href(&format!("{prefix}{dir}"))))>(dir) "/"</a></td>
                        <td class="num muted">"—"</td>
                        <td></td>
                    </tr>
                }
                for file in listing.files {
                    <tr>
                        <td><a href=(format!("/download/{}", encode_path(&format!("{prefix}{}", file.name))))>(file.name)</a></td>
                        <td class="num">(human_size(file.size))</td>
                        <td class="muted">(file.last_modified.unwrap_or_default())</td>
                    </tr>
                }
            </tbody>
        </table>
    })
}

fn browse_href(path: &str) -> String {
    format!("/browse/{}", encode_path(path.trim_end_matches('/')))
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(5 * 1024 * 1024 * 1024), "5.0 GiB");
    }

    #[test]
    fn header_links_toggle() {
        let hrefs = |s: Sort| -> Vec<(String, &str)> {
            headers(s, "/browse/x")
                .into_iter()
                .map(|(_, h, a, _)| (h, a))
                .collect()
        };
        assert_eq!(
            hrefs(Sort::DEFAULT),
            [
                ("/browse/x?sort=name&order=desc".to_string(), " ▲"),
                ("/browse/x?sort=size&order=desc".to_string(), ""),
                ("/browse/x?sort=modified&order=desc".to_string(), ""),
            ]
        );
        let by_size = Sort {
            key: SortKey::Size,
            order: Order::Desc,
        };
        assert_eq!(by_size.query(), "?sort=size&order=desc");
        assert_eq!(
            hrefs(by_size),
            [
                ("/browse/x?sort=name&order=asc".to_string(), ""),
                ("/browse/x?sort=size&order=asc".to_string(), " ▼"),
                ("/browse/x?sort=modified&order=desc".to_string(), ""),
            ]
        );
        assert_eq!(Sort::DEFAULT.query(), "");
    }

    #[test]
    fn browse_links_are_encoded() {
        assert_eq!(browse_href("a b/c/"), "/browse/a%20b/c");
    }
}
