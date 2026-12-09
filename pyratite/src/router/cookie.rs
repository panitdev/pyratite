use axum_extra::extract::cookie::{Cookie, SameSite};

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
