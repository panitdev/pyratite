use axum::http::{
    HeaderMap, HeaderName,
    header::{COOKIE, SET_COOKIE},
};
use axum::response::AppendHeaders;
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use pyratite_engine::{FLOW_TTL_MINUTES, FlowToken};

/// Sets `Domain` to `domain`, or leaves the cookie host-only when `domain` is
/// empty (as in development on `localhost`; see `crate::dev`).
fn scoped(mut cookie: Cookie<'static>, domain: &str) -> Cookie<'static> {
    if !domain.is_empty() {
        cookie.set_domain(domain.to_string());
    }
    cookie
}

pub(crate) fn session_cookie(token: &str, domain: &str, max_age_secs: i64) -> Cookie<'static> {
    let cookie = Cookie::build(("pyratite_session", token.to_string()))
        .path("/")
        .max_age(time::Duration::seconds(max_age_secs))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Lax)
        .build();
    scoped(cookie, domain)
}

pub(crate) fn removal_cookie(domain: &str) -> Cookie<'static> {
    let cookie = Cookie::build(("pyratite_session", ""))
        .path("/")
        .max_age(time::Duration::ZERO)
        .http_only(true)
        .secure(true)
        .build();
    scoped(cookie, domain)
}

pub(crate) fn browser_removal_cookie(domain: &str) -> Cookie<'static> {
    let mut cookie = removal_cookie(domain);
    cookie.set_name(crate::extract::BROWSER_COOKIE);
    cookie
}

/// Leave room for other cookies: 16 flows use about 1.2 KiB. Keep completed
/// flows readable until expiry unless we need space for another login.
const MAX_FLOW_COOKIES: usize = 16;

pub(crate) fn add_flow_cookie(
    mut jar: CookieJar,
    headers: &HeaderMap,
    flow_id: &str,
    token: &FlowToken,
    domain: &str,
) -> CookieJar {
    // Browsers normally send cookies of equal path length oldest first.
    // CookieJar loses this order. Only echo names matching our flow IDs.
    let names = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| {
            let (name, _) = pair.trim().split_once('=')?;
            let suffix = name
                .strip_prefix(crate::extract::FLOW_COOKIE_PREFIX)?
                .strip_prefix("aeg_f_")?;
            (suffix.len() == 22 && suffix.bytes().all(|b| b.is_ascii_alphanumeric()))
                .then_some(name)
        })
        .collect::<Vec<_>>();
    let excess = names.len().saturating_sub(MAX_FLOW_COOKIES - 1);
    for name in names.into_iter().take(excess) {
        let mut expired = removal_cookie(domain);
        expired.set_name(name.to_owned());
        jar = jar.add(expired);
    }
    let mut cookie = session_cookie(token.expose_secret(), domain, FLOW_TTL_MINUTES * 60);
    cookie.set_name(format!("{}{flow_id}", crate::extract::FLOW_COOKIE_PREFIX));
    jar.add(cookie)
}

/// A request does not tell us whether even a lone browser cookie is host-only.
/// Expire that scope before writing the domain cookie. A proxy can collapse
/// both scopes to one, so the replacement must come last. CookieJar itself
/// holds only one cookie per name.
pub(crate) fn clear_host_browser_cookie(
    domain: &str,
    jar: &axum_extra::extract::CookieJar,
    had_browser_cookie: bool,
) -> AppendHeaders<Option<(HeaderName, String)>> {
    let clear = !domain.is_empty()
        && had_browser_cookie
        && jar.get(crate::extract::BROWSER_COOKIE).is_some();
    AppendHeaders(clear.then(|| (SET_COOKIE, browser_removal_cookie("").to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_domain_makes_host_only_cookies() {
        let cookie = session_cookie("t", "", 60).to_string();
        assert!(!cookie.contains("Domain"), "{cookie}");
        let removal = removal_cookie("").to_string();
        assert!(!removal.contains("Domain"), "{removal}");
    }

    #[test]
    fn a_domain_is_set_when_configured() {
        let cookie = session_cookie("t", ".example.com", 60).to_string();
        assert!(cookie.contains("Domain=example.com"), "{cookie}");
    }
}
