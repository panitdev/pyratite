//! Compatibility with peers that still use Pyratite's former name, Surge.
//!
//! Clients, proxies and services built against Surge send `X-Surge-*`
//! headers and know the session cookies as `surge_session` and
//! `surge_browser`. Everything that accepts or produces those names is here,
//! so the rest of the crate deals only in the current ones:
//!
//! - requests are rewritten to the current names before anything reads them
//!   ([`canonical_headers`]);
//! - responses repeat the session cookies and the account header under the
//!   old names ([`compat`]). An old proxy forwards only the cookies it knows,
//!   so accepting the old names alone would not be enough.

use std::borrow::Cow;

use http::header::{COOKIE, HeaderMap, HeaderName, HeaderValue};

/// `(current, old)` request headers.
const HEADERS: &[(&str, &str)] = &[
    ("x-pyratite-csrf", "x-surge-csrf"),
    (crate::extract::ACCOUNT_HEADER, "x-surge-account"),
    ("x-pyratite-client-ip", "x-surge-client-ip"),
    ("x-pyratite-service-token", "x-surge-service-token"),
];

/// `(current, old)` cookies.
const COOKIES: &[(&str, &str)] = &[
    ("pyratite_session", "surge_session"),
    (crate::extract::BROWSER_COOKIE, "surge_browser"),
];

/// The current name for an old cookie name.
fn current_cookie(old: &[u8]) -> Option<&'static str> {
    COOKIES
        .iter()
        .find(|(_, name)| name.as_bytes() == old)
        .map(|(current, _)| *current)
}

fn cookie_name(pair: &[u8]) -> &[u8] {
    pair.split(|byte| *byte == b'=')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

/// `headers` with the old names replaced by the current ones. Borrowed when
/// there is nothing to replace.
///
/// A current name always wins over its old one. For cookies that holds for
/// the jar as a whole: if any current cookie is present the old ones are
/// ignored, so a `surge_browser` left from before the rename cannot override
/// a newer `pyratite_session`.
///
/// Repeated and malformed values are carried over as they are, for the
/// readers of the current names to reject as usual.
pub(crate) fn canonical_headers(headers: &HeaderMap) -> Cow<'_, HeaderMap> {
    let mut result = Cow::Borrowed(headers);

    for (current, old) in HEADERS {
        if !headers.contains_key(*old) {
            continue;
        }
        let map = result.to_mut();
        map.remove(*old);
        if !headers.contains_key(*current) {
            for value in headers.get_all(*old) {
                map.append(HeaderName::from_static(current), value.clone());
            }
        }
    }

    let names = || {
        headers
            .get_all(COOKIE)
            .iter()
            .flat_map(|header| header.as_bytes().split(|byte| *byte == b';'))
            .map(cookie_name)
    };
    let has_current = names().any(|name| COOKIES.iter().any(|(c, _)| c.as_bytes() == name));
    if !has_current && names().any(|name| current_cookie(name).is_some()) {
        let map = result.to_mut();
        map.remove(COOKIE);
        for header in headers.get_all(COOKIE) {
            map.append(COOKIE, rename_cookies(header));
        }
    }
    result
}

/// Works on bytes: a cookie that is not UTF-8 must still reach the readers.
fn rename_cookies(header: &HeaderValue) -> HeaderValue {
    let mut renamed = Vec::with_capacity(header.len() + 16);
    for (i, pair) in header.as_bytes().split(|byte| *byte == b';').enumerate() {
        if i > 0 {
            renamed.push(b';');
        }
        match current_cookie(cookie_name(pair)) {
            Some(current) => {
                let value = pair.iter().position(|byte| *byte == b'=');
                if i > 0 {
                    renamed.push(b' ');
                }
                renamed.extend_from_slice(current.as_bytes());
                renamed.extend_from_slice(value.map_or(&[][..], |at| &pair[at..]));
            }
            None => renamed.extend_from_slice(pair),
        }
    }
    HeaderValue::from_bytes(&renamed).unwrap_or_else(|_| header.clone())
}

#[cfg(feature = "router")]
mod router {
    use axum::extract::Request;
    use axum::middleware::Next;
    use axum::response::Response;
    use http::header::SET_COOKIE;

    use super::*;

    /// The old name of `X-Pyratite-CSRF`, for CORS.
    pub(crate) const CSRF_HEADER: &str = "x-surge-csrf";
    /// The old name of `X-Pyratite-Account`, for CORS.
    pub(crate) const ACCOUNT_HEADER: &str = "x-surge-account";

    /// Fragments that ask a login callback for the selected account. The
    /// answer uses the name the caller asked with.
    pub(crate) const ACCOUNT_FRAGMENTS: &[&str] = &["pyratite_account", "surge_account"];

    /// Outermost layer of a browser router: old names in, both names out.
    pub(crate) async fn compat(mut request: Request, next: Next) -> Response {
        if let Cow::Owned(headers) = canonical_headers(request.headers()) {
            *request.headers_mut() = headers;
        }
        let mut response = next.run(request).await;
        add_old_names(response.headers_mut());
        response
    }

    /// Skips names already there, which a proxied upstream may have added.
    fn add_old_names(headers: &mut HeaderMap) {
        if !headers.contains_key(ACCOUNT_HEADER)
            && let Some(account) = headers.get(crate::extract::ACCOUNT_HEADER).cloned()
        {
            headers.insert(ACCOUNT_HEADER, account);
        }

        let set: Vec<HeaderValue> = headers.get_all(SET_COOKIE).iter().cloned().collect();
        for (current, old) in COOKIES {
            if set.iter().any(|c| cookie_name(c.as_bytes()) == old.as_bytes()) {
                continue;
            }
            for cookie in &set {
                if cookie_name(cookie.as_bytes()) != current.as_bytes() {
                    continue;
                }
                let rest = &cookie.as_bytes()[current.len()..];
                if let Ok(value) = HeaderValue::from_bytes(&[old.as_bytes(), rest].concat()) {
                    headers.append(SET_COOKIE, value);
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn set_cookies(headers: &HeaderMap) -> Vec<&str> {
            headers
                .get_all(SET_COOKIE)
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect()
        }

        #[test]
        fn responses_repeat_session_cookies_and_the_account_header() {
            let mut headers = HeaderMap::new();
            headers.append(SET_COOKIE, "pyratite_session=; Max-Age=0".parse().unwrap());
            headers.append(SET_COOKIE, "pyratite_browser=b; Path=/".parse().unwrap());
            headers.append(SET_COOKIE, "other=1".parse().unwrap());
            headers.insert(crate::extract::ACCOUNT_HEADER, "work".parse().unwrap());
            let expected = [
                "pyratite_session=; Max-Age=0",
                "pyratite_browser=b; Path=/",
                "other=1",
                "surge_session=; Max-Age=0",
                "surge_browser=b; Path=/",
            ];
            add_old_names(&mut headers);
            assert_eq!(set_cookies(&headers), expected);
            assert_eq!(headers[ACCOUNT_HEADER], "work");
            // A second hop adds nothing.
            add_old_names(&mut headers);
            assert_eq!(set_cookies(&headers), expected);
            assert_eq!(headers.get_all(ACCOUNT_HEADER).iter().count(), 1);
        }
    }
}

#[cfg(feature = "router")]
pub(crate) use router::{ACCOUNT_FRAGMENTS, ACCOUNT_HEADER, CSRF_HEADER, compat};

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&'static str, &[u8])]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, HeaderValue::from_bytes(value).unwrap());
        }
        headers
    }

    #[test]
    fn current_names_are_left_alone() {
        let headers = map(&[
            ("x-pyratite-csrf", b"1"),
            ("cookie", b"app=1; pyratite_session=a"),
        ]);
        assert!(matches!(canonical_headers(&headers), Cow::Borrowed(_)));
    }

    #[test]
    fn old_headers_take_the_current_names() {
        for (current, old) in HEADERS {
            let mut headers = HeaderMap::new();
            headers.append(*old, "a".parse().unwrap());
            headers.append(*old, "b".parse().unwrap());
            let result = canonical_headers(&headers);
            let values: Vec<_> = result.get_all(*current).iter().collect();
            assert_eq!(values, ["a", "b"], "repeats survive to be rejected");
            assert!(!result.contains_key(*old));

            headers.insert(*current, "new".parse().unwrap());
            let result = canonical_headers(&headers);
            let values: Vec<_> = result.get_all(*current).iter().collect();
            assert_eq!(values, ["new"]);
            assert!(!result.contains_key(*old));
        }
    }

    #[test]
    fn old_cookies_take_the_current_names() {
        let headers = map(&[
            ("cookie", b"app=1; surge_session=a=b; my_surge_session=x"),
            ("cookie", b"surge_browser=\xff"),
        ]);
        let result = canonical_headers(&headers);
        let cookies: Vec<_> = result.get_all(COOKIE).iter().map(|v| v.as_bytes()).collect();
        assert_eq!(
            cookies,
            [
                b"app=1; pyratite_session=a=b; my_surge_session=x".as_slice(),
                b"pyratite_browser=\xff",
            ]
        );
    }

    #[test]
    fn any_current_cookie_disables_the_old_ones() {
        let headers = map(&[
            ("cookie", b"surge_browser=stale"),
            ("cookie", b"pyratite_session=live"),
        ]);
        assert!(matches!(canonical_headers(&headers), Cow::Borrowed(_)));
    }
}
