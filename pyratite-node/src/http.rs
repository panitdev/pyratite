//! One HTTP exchange with the browser router, in memory.
//!
//! The JS side hands over a request as plain values, the router answers it
//! through `tower::ServiceExt::oneshot`, and the response comes back the same
//! way. Headers travel as `[name, value]` pairs so repeated ones, such as
//! several `Set-Cookie`s, survive.

use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use napi::bindgen_prelude::Buffer;
use napi_derive::napi;
use tower::ServiceExt;

use crate::error::NodeError;

#[napi(object)]
pub struct HttpRequest {
    pub method: String,
    /// An absolute URL (`http://localhost:3000/v1/whoami`) or a path with
    /// its query (`/v1/whoami`).
    pub url: String,
    pub headers: Vec<Vec<String>>,
    pub body: Option<Buffer>,
    /// The client's IP address, when the app knows it. Rate limiting keys on
    /// it; without it, requests share one bucket per route.
    #[napi(js_name = "remoteAddress")]
    pub remote_address: Option<String>,
}

#[napi(object)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<Vec<String>>,
    pub body: Buffer,
}

/// The response before its body becomes a JS `Buffer`, which only the JS
/// thread can make.
#[derive(Debug)]
pub struct HandledResponse {
    pub status: u16,
    pub headers: Vec<Vec<String>>,
    pub body: Vec<u8>,
}

/// The JS request as an `http::Request`. Runs on the JS thread: the body is
/// copied out of the `Buffer` here.
pub fn into_http(request: HttpRequest) -> Result<http::Request<Body>, NodeError> {
    let body = request.body.as_ref().map(|b| b.to_vec()).unwrap_or_default();
    build_request(
        &request.method,
        &request.url,
        &request.headers,
        body,
        request.remote_address.as_deref(),
    )
}

/// The request from its parts, checked.
pub fn build_request(
    method: &str,
    url: &str,
    headers: &[Vec<String>],
    body: Vec<u8>,
    remote_address: Option<&str>,
) -> Result<http::Request<Body>, NodeError> {
    let invalid = |what: &str| NodeError::new("invalid_request", what.to_string());

    let method = http::Method::from_bytes(method.as_bytes())
        .map_err(|_| invalid("method is not an HTTP method"))?;
    let uri: http::Uri = url.parse().map_err(|_| invalid("url is not a URL"))?;
    let mut builder = http::Request::builder().method(method).uri(uri);
    for pair in headers {
        let [name, value] = pair.as_slice() else {
            return Err(invalid("each header is a [name, value] pair"));
        };
        let name = http::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid("header name is not valid"))?;
        let value = http::HeaderValue::from_str(value)
            .map_err(|_| invalid("header value is not valid"))?;
        builder = builder.header(name, value);
    }
    if let Some(ip) = remote_address {
        let ip: IpAddr = ip
            .trim_start_matches("::ffff:")
            .parse()
            .map_err(|_| invalid("remoteAddress is not an IP address"))?;
        builder = builder.extension(ConnectInfo(SocketAddr::new(ip, 0)));
    }
    builder
        .body(Body::from(body))
        .map_err(|_| invalid("request is not valid"))
}

/// Answers `request` with `router`, buffering the response body.
pub async fn handle(router: axum::Router, request: http::Request<Body>) -> HandledResponse {
    let response = match router.oneshot(request).await {
        Ok(response) => response,
        Err(infallible) => match infallible {},
    };
    let (parts, body) = response.into_parts();
    let body = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(bytes) => bytes.to_vec(),
        Err(_) => {
            return HandledResponse {
                status: 500,
                headers: vec![vec!["content-type".into(), "application/json".into()]],
                body: br#"{"error":"internal_error"}"#.to_vec(),
            };
        }
    };
    let headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            Some(vec![name.as_str().to_string(), value.to_str().ok()?.to_string()])
        })
        .collect();
    HandledResponse {
        status: parts.status.as_u16(),
        headers,
        body,
    }
}
