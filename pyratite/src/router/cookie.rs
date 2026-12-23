use axum::http::{HeaderMap, HeaderName, header::SET_COOKIE};
use axum::response::AppendHeaders;
use axum_extra::extract::cookie::{Cookie, SameSite};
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

/// The cookie of one login flow. Each flow has its own, so several can be open
/// in one browser. It lapses with the flow's lifetime and is not cleared
/// sooner: a sign-in page opened again reads that its flow is completed.
pub(crate) fn flow_cookie(flow_id: &str, token: &FlowToken, domain: &str) -> Cookie<'static> {
    let mut cookie = session_cookie(token.expose_secret(), domain, FLOW_TTL_MINUTES * 60);
    cookie.set_name(format!("{}{flow_id}", crate::extract::FLOW_COOKIE_PREFIX));
    cookie
}

/// Clears a host-only browser cookie when the request carries more than one.
/// Setting the cookie for `domain` leaves it in place, for example after a
/// deployment gained a cookie domain, and two together are refused. Not a
/// `CookieJar`, which holds one cookie per name. Put it before the jar.
pub(crate) fn clear_duplicate_browser_cookie(
    headers: &HeaderMap,
    domain: &str,
) -> AppendHeaders<Option<(HeaderName, String)>> {
    let duplicate = !domain.is_empty() && crate::extract::browser_cookie_count(headers) > 1;
    AppendHeaders(duplicate.then(|| (SET_COOKIE, browser_removal_cookie("").to_string())))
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
