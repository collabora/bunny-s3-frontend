//! Keycloak (OpenID Connect) login against one or more realms.
//!
//! The protected pages sit in the `/(app)` route group, which [`require_login`]
//! wraps. The session is a small JSON value in an encrypted cookie, so there is
//! no server-side session store.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use openidconnect::core::{CoreAuthenticationFlow, CoreClient};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndSessionUrl, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, IssuerUrl, LogoutRequest, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, PostLogoutRedirectUrl, ProviderMetadataWithLogout, RedirectUrl, Scope,
    TokenResponse,
};
use serde::{Deserialize, Serialize};
use topcoat::{
    Result,
    context::{Cx, context, try_context},
    cookie::{Cookies, SameSite, cookie_store, private_cookies, time::Duration},
    router::{
        Body, Next,
        error::{SeeOther, not_found, see_other, unauthorized},
        layer, page, path_param, query_params,
        request::{method, uri},
        response::Response,
        route,
    },
    view::{View, view},
};
use url::Url;

use crate::config::RealmConfig;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

const SESSION_COOKIE: &str = "session";
const FLOW_COOKIE: &str = "oidc_flow";
const CALLBACK_PATH: &str = "/auth/callback";
/// How long a user may take on the Keycloak login page.
const FLOW_TTL_SECS: i64 = 600;

pub struct Realm {
    pub id: String,
    pub label: String,
    client_id: ClientId,
    client: Client,
    end_session: Option<EndSessionUrl>,
}

/// All configured realms plus the HTTP client used to talk to them.
pub struct Realms {
    realms: Vec<Realm>,
    http: reqwest::Client,
}

impl Realms {
    /// Run OIDC discovery for every realm. Fails if any realm is unreachable
    /// or misconfigured, so typos show up at startup.
    pub async fn discover(configs: Vec<RealmConfig>, public_url: &Url) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            // Following redirects opens the client up to SSRF.
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let redirect = RedirectUrl::new(public_url.join(CALLBACK_PATH)?.to_string())?;

        let mut realms = Vec::new();
        for c in configs {
            let issuer = IssuerUrl::new(c.issuer.clone())?;
            let metadata = ProviderMetadataWithLogout::discover_async(issuer, &http)
                .await
                .with_context(|| format!("OIDC discovery for realm {:?} at {}", c.id, c.issuer))?;
            let end_session = metadata.additional_metadata().end_session_endpoint.clone();
            let client_id = ClientId::new(c.client_id);
            let client = CoreClient::from_provider_metadata(
                metadata,
                client_id.clone(),
                c.client_secret.map(ClientSecret::new),
            )
            .set_redirect_uri(redirect.clone());
            tracing::info!(realm = c.id, issuer = c.issuer, "realm ready");
            realms.push(Realm {
                id: c.id,
                label: c.label,
                client_id,
                client,
                end_session,
            });
        }
        Ok(Self { realms, http })
    }

    pub fn get(&self, id: &str) -> Option<&Realm> {
        self.realms.iter().find(|r| r.id == id)
    }

    pub fn all(&self) -> &[Realm] {
        &self.realms
    }
}

/// Settings shared by the auth handlers.
pub struct AuthSettings {
    pub public_url: Url,
    pub session_ttl: i64,
}

impl AuthSettings {
    fn secure(&self) -> bool {
        self.public_url.scheme() == "https"
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    pub realm: String,
    pub sub: String,
    pub name: Option<String>,
    pub email: Option<String>,
    pub expires_at: i64,
}

impl Session {
    /// What to call the user in the UI.
    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .or(self.email.as_deref())
            .unwrap_or(&self.sub)
    }

    fn is_valid(&self, now: i64) -> bool {
        now < self.expires_at
    }
}

/// State kept between sending the user to Keycloak and the callback.
#[derive(Clone, Serialize, Deserialize)]
struct Flow {
    realm: String,
    state: String,
    nonce: String,
    pkce_verifier: String,
    return_to: String,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The encrypted cookie jar with our attribute defaults, for cookies under `path`.
fn jar<'a>(cx: &'a Cx, path: &'static str, max_age: i64) -> impl Cookies + 'a {
    let secure = context::<AuthSettings>(cx).secure();
    private_cookies(cx)
        .default_http_only(true)
        // Lax, not Strict: the callback is a top-level redirect from Keycloak's
        // site and must still see the flow cookie.
        .default_same_site(SameSite::Lax)
        .default_secure(secure)
        .default_path(path)
        .default_max_age(Duration::seconds(max_age))
}

fn session_jar(cx: &Cx) -> impl Cookies + '_ {
    let ttl = context::<AuthSettings>(cx).session_ttl;
    jar(cx, "/", ttl)
}

fn flow_jar(cx: &Cx) -> impl Cookies + '_ {
    jar(cx, "/auth", FLOW_TTL_SECS)
}

/// The logged-in user, if the session cookie is present, intact, unexpired
/// and for a realm that is still configured.
///
/// Always `None` when authentication is disabled (no [`Realms`] configured).
pub fn current_session(cx: &Cx) -> Option<Session> {
    let realms = try_context::<Realms>(cx)?;
    let session = cookie_store::<Session, _>(session_jar(cx), SESSION_COOKIE)
        .parse()
        .ok()
        .flatten()?
        .get();
    (session.is_valid(now()) && realms.get(&session.realm).is_some()).then_some(session)
}

/// Only accept local paths as post-login targets, so the login flow can't be
/// used as an open redirect.
fn sanitize_return_to(target: Option<&str>) -> String {
    match target {
        Some(t)
            if t.starts_with('/')
                && !t.starts_with("//")
                && !t.starts_with("/\\")
                && !t.chars().any(|c| c.is_control()) =>
        {
            t.to_string()
        }
        _ => "/".to_string(),
    }
}

fn login_href(realm: Option<&str>, return_to: &str) -> String {
    let base = match realm {
        Some(id) => format!("/login/{id}"),
        None => "/login".to_string(),
    };
    if return_to == "/" {
        base
    } else {
        let q: String = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("return_to", return_to)
            .finish();
        format!("{base}?{q}")
    }
}

/// Wraps every protected page: without a valid session, browsers are sent to
/// the login page and anything else gets a 401.
#[layer("/(app)")]
pub async fn require_login(cx: &Cx, body: Body, next: Next<'_>) -> Result<Response> {
    if current_session(cx).is_some() {
        return next.run(cx, body).await;
    }
    let m = method(cx);
    if m == "GET" || m == "HEAD" {
        let here = uri(cx).path_and_query().map(|p| p.as_str()).unwrap_or("/");
        return Err(see_other(login_href(None, &sanitize_return_to(Some(here)))).into());
    }
    Err(unauthorized().into())
}

#[query_params]
struct LoginQuery {
    return_to: Option<String>,
}

fn return_to_param(cx: &Cx) -> String {
    let q = query_params::<LoginQuery>(cx).ok();
    sanitize_return_to(q.and_then(|q| q.return_to.as_deref()))
}

/// Realm picker. Skipped when only one realm is configured.
#[page("/login")]
pub async fn login(cx: &Cx) -> Result<impl View> {
    let realms = context::<Realms>(cx).all();
    let return_to = return_to_param(cx);
    if let [only] = realms {
        return Err(see_other(login_href(Some(&only.id), &return_to)).into());
    }
    let links: Vec<(String, &str)> = realms
        .iter()
        .map(|r| (login_href(Some(&r.id), &return_to), r.label.as_str()))
        .collect();
    Ok(view! {
        <h1>"Sign in"</h1>
        <ul class="realms">
            for (href, label) in links {
                <li><a href=(href)>"Sign in with " (label)</a></li>
            }
        </ul>
    })
}

path_param!(realm);

/// Start the authorization code flow for one realm.
#[route(GET "/login/{realm}")]
pub async fn login_realm(cx: &Cx) -> Result<SeeOther> {
    let realm = context::<Realms>(cx).get(realm(cx)).ok_or_else(not_found)?;
    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let (auth_url, state, nonce) = realm
        .client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .add_scope(Scope::new("profile".into()))
        .add_scope(Scope::new("email".into()))
        .set_pkce_challenge(pkce_challenge)
        .url();

    cookie_store::<Flow, _>(flow_jar(cx), FLOW_COOKIE)
        .set(Flow {
            realm: realm.id.clone(),
            state: state.secret().clone(),
            nonce: nonce.secret().clone(),
            pkce_verifier: pkce_verifier.secret().clone(),
            return_to: return_to_param(cx),
        })
        .commit()?;
    Ok(see_other(auth_url.as_str()))
}

#[query_params]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Keycloak redirects here after login, for every realm.
#[page("/auth/callback")]
pub async fn callback(cx: &Cx) -> Result<impl View> {
    let flow = cookie_store::<Flow, _>(flow_jar(cx), FLOW_COOKIE)
        .parse()
        .ok()
        .flatten();
    // The flow cookie is single use, whatever happens next.
    cookie_store::<Flow, _>(flow_jar(cx), FLOW_COOKIE).remove();

    let return_to = flow.as_ref().map(|f| f.read().return_to.clone());
    let realm_id = flow.as_ref().map(|f| f.read().realm.clone());
    match finish_login(cx, flow.map(|f| f.get())).await {
        Ok(session) => {
            tracing::info!(realm = session.realm, sub = session.sub, "login");
            cookie_store::<Session, _>(session_jar(cx), SESSION_COOKIE)
                .set(session)
                .commit()?;
            Err(see_other(return_to.unwrap_or_else(|| "/".into())).into())
        }
        Err(e) => {
            tracing::warn!(realm = realm_id, "login failed: {e:#}");
            let retry = login_href(None, return_to.as_deref().unwrap_or("/"));
            Ok(view! {
                (topcoat::router::StatusCode::BAD_REQUEST)
                <h1>"Sign-in failed"</h1>
                <p>"Something went wrong while signing you in."</p>
                <p><a href=(retry)>"Try again"</a></p>
            })
        }
    }
}

async fn finish_login(cx: &Cx, flow: Option<Flow>) -> anyhow::Result<Session> {
    let flow =
        flow.context("missing or unreadable login state cookie (expired or cookies blocked?)")?;
    let q = query_params::<CallbackQuery>(cx).map_err(|e| anyhow::anyhow!("bad query: {e}"))?;
    if let Some(err) = &q.error {
        anyhow::bail!(
            "provider returned {err}: {}",
            q.error_description.as_deref().unwrap_or("")
        );
    }
    anyhow::ensure!(
        q.state.as_deref() == Some(flow.state.as_str()),
        "state mismatch"
    );
    let code = q.code.clone().context("no code in callback")?;

    let realms = context::<Realms>(cx);
    let realm = realms
        .get(&flow.realm)
        .context("realm no longer configured")?;
    let token = realm
        .client
        .exchange_code(AuthorizationCode::new(code))?
        .set_pkce_verifier(PkceCodeVerifier::new(flow.pkce_verifier))
        .request_async(&realms.http)
        .await
        .context("exchanging code for tokens")?;
    let id_token = token.id_token().context("no ID token in token response")?;
    let claims = id_token
        .claims(&realm.client.id_token_verifier(), &Nonce::new(flow.nonce))
        .context("verifying ID token")?;

    let ttl = context::<AuthSettings>(cx).session_ttl;
    Ok(Session {
        realm: realm.id.clone(),
        sub: claims.subject().to_string(),
        name: claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.to_string())
            .or_else(|| claims.preferred_username().map(|u| u.to_string())),
        email: claims.email().map(|e| e.to_string()),
        expires_at: now() + ttl,
    })
}

/// End the local session and, where the realm supports it, the Keycloak one.
#[route(POST "/logout")]
pub async fn logout(cx: &Cx) -> Result<SeeOther> {
    let session = current_session(cx);
    cookie_store::<Session, _>(session_jar(cx), SESSION_COOKIE).remove();

    let settings = context::<AuthSettings>(cx);
    let login_url = settings.public_url.join("/login")?;
    let realm = session.and_then(|s| context::<Realms>(cx).get(&s.realm));
    let target = match realm.and_then(|r| Some((r, r.end_session.clone()?))) {
        Some((realm, end_session)) => LogoutRequest::from(end_session)
            .set_client_id(realm.client_id.clone())
            .set_post_logout_redirect_uri(PostLogoutRedirectUrl::from_url(login_url))
            .http_get_url()
            .to_string(),
        None => "/login".to_string(),
    };
    Ok(see_other(target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_only_allows_local_paths() {
        assert_eq!(
            sanitize_return_to(Some("/browse/a?sort=size")),
            "/browse/a?sort=size"
        );
        assert_eq!(sanitize_return_to(None), "/");
        assert_eq!(sanitize_return_to(Some("")), "/");
        assert_eq!(sanitize_return_to(Some("https://evil.example/")), "/");
        assert_eq!(sanitize_return_to(Some("//evil.example/")), "/");
        assert_eq!(sanitize_return_to(Some("/\\evil.example/")), "/");
        assert_eq!(sanitize_return_to(Some("/a\nb")), "/");
    }

    #[test]
    fn login_links() {
        assert_eq!(login_href(None, "/"), "/login");
        assert_eq!(login_href(Some("staff"), "/"), "/login/staff");
        assert_eq!(
            login_href(None, "/browse/a b?sort=size&order=desc"),
            "/login?return_to=%2Fbrowse%2Fa+b%3Fsort%3Dsize%26order%3Ddesc"
        );
    }

    #[test]
    fn session_expiry() {
        let s = Session {
            realm: "r".into(),
            sub: "u".into(),
            name: None,
            email: Some("u@example".into()),
            expires_at: 100,
        };
        assert!(s.is_valid(99));
        assert!(!s.is_valid(100));
        assert_eq!(s.display_name(), "u@example");
    }
}
