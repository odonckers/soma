//! Shared HTTP/HTTPS client built on `hyper` + `tokio-rustls`.
//!
//! Uses explicit `rustls::ClientConfig::builder_with_provider(aws_lc_rs::default_provider())`
//! so workspace feature unification (`somad` enables `aws_lc_rs`, `soma-client` enables `ring`)
//! never panics at runtime on a missing process-level `CryptoProvider`.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

use http::header::{
    CONTENT_TYPE, ETAG, HeaderMap, HeaderName, HeaderValue, IF_NONE_MATCH, RETRY_AFTER, USER_AGENT,
};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use synapse::error::ErrorCode;
use synapse::tracker::RateLimitSnapshot;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::error::TrackerError;
use crate::redact_tracker_secrets;

/// Maximum response body accepted from an upstream tracker (16 MiB).
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default request timeout for `write_through` mutations.
pub const MUTATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Default request timeout for delta pulls.
pub const PULL_TIMEOUT: Duration = Duration::from_secs(30);

/// Normalized HTTP response returned by [`TrackerHttpClient::send`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub etag: Option<String>,
    pub rate_limit: RateLimitSnapshot,
}

impl HttpResponse {
    /// Parses the response body as JSON, returning a redacted error on malformed JSON.
    pub fn json<T: serde::de::DeserializeOwned>(
        &self,
        secrets: &[String],
    ) -> Result<T, TrackerError> {
        serde_json::from_slice(&self.body).map_err(|e| {
            TrackerError::malformed(format!(
                "invalid upstream JSON response: {}",
                redact_tracker_secrets(&e.to_string(), secrets)
            ))
        })
    }
}

/// Shared async HTTP/1.1 + TLS client for external tracker adapters.
#[derive(Clone)]
pub struct TrackerHttpClient {
    base_url: Url,
    allow_http: bool,
    tls_connector: TlsConnector,
}

impl TrackerHttpClient {
    /// Constructs a new client scoped to `base_url`.
    ///
    /// Permits plain `http://` **only** when `base_url` explicitly specifies `http://`.
    pub fn new(base_url: &str) -> Result<Self, TrackerError> {
        let parsed = Url::parse(base_url.trim())
            .map_err(|e| TrackerError::malformed(format!("invalid tracker base_url: {e}")))?;
        let allow_http = match parsed.scheme() {
            "https" => false,
            "http" => true,
            other => {
                return Err(TrackerError::malformed(format!(
                    "unsupported tracker base_url scheme: {other}"
                )));
            }
        };
        if parsed.host_str().is_none() {
            return Err(TrackerError::malformed(
                "tracker base_url must include a host",
            ));
        }

        let mut root_store = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| TrackerError::new(ErrorCode::Internal, format!("TLS init failed: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        Ok(Self {
            base_url: parsed,
            allow_http,
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
        })
    }

    /// Returns whether plain `http://` was explicitly permitted by `base_url`.
    pub const fn allows_http(&self) -> bool {
        self.allow_http
    }

    /// Returns the parsed base URL.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// Sends an HTTP/1.1 request relative to `base_url` (or an explicit URL matching the scheme policy).
    #[allow(clippy::too_many_arguments)]
    pub async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        extra_headers: &BTreeMap<String, String>,
        if_none_match: Option<&str>,
        json_body: Option<&serde_json::Value>,
        req_timeout: Duration,
        secrets: &[String],
    ) -> Result<HttpResponse, TrackerError> {
        let url = self
            .base_url
            .join(path_and_query)
            .map_err(|e| TrackerError::malformed(format!("invalid request path: {e}")))?;

        match url.scheme() {
            "https" => {}
            "http" if self.allow_http => {}
            other => {
                return Err(TrackerError::malformed(format!(
                    "refusing disallowed request scheme: {other}"
                )));
            }
        }

        let host = url
            .host_str()
            .ok_or_else(|| TrackerError::malformed("request URL missing host"))?
            .to_owned();
        let is_tls = url.scheme() == "https";
        let port = url
            .port_or_known_default()
            .ok_or_else(|| TrackerError::malformed("request URL missing port"))?;
        let authority = if (is_tls && port == 443) || (!is_tls && port == 80) {
            host.clone()
        } else {
            format!("{host}:{port}")
        };

        let target = if let Some(query) = url.query() {
            format!("{}?{query}", url.path())
        } else {
            url.path().to_owned()
        };
        let uri: Uri = target
            .parse()
            .map_err(|e| TrackerError::malformed(format!("invalid HTTP URI target: {e}")))?;

        let body_bytes = match json_body {
            Some(v) => Bytes::from(serde_json::to_vec(v).map_err(|e| {
                TrackerError::malformed(format!("failed to serialize request body: {e}"))
            })?),
            None => Bytes::new(),
        };

        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(http::header::HOST, authority.as_str())
            .header(USER_AGENT, "soma-trackers/0.1.0");
        if json_body.is_some() {
            builder = builder.header(CONTENT_TYPE, "application/json");
        }
        if let Some(etag) = if_none_match {
            builder = builder.header(IF_NONE_MATCH, etag);
        }
        for (name, val) in extra_headers {
            let hn = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                TrackerError::malformed(format!("invalid header name '{name}': {e}"))
            })?;
            let hv = HeaderValue::from_str(val).map_err(|_| {
                TrackerError::malformed(format!("invalid value for header '{name}'"))
            })?;
            builder = builder.header(hn, hv);
        }
        let req = builder
            .body(Full::new(body_bytes))
            .map_err(|e| TrackerError::malformed(format!("failed to build request: {e}")))?;

        let exec = async {
            let tcp = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| {
                    TrackerError::unavailable(format!(
                        "connect failed: {}",
                        redact_tracker_secrets(&e.to_string(), secrets)
                    ))
                })?;

            if is_tls {
                let server_name = ServerName::try_from(host.clone()).map_err(|_| {
                    TrackerError::malformed(format!("invalid TLS server name: {host}"))
                })?;
                let tls_stream =
                    self.tls_connector
                        .connect(server_name, tcp)
                        .await
                        .map_err(|e| {
                            TrackerError::unavailable(format!(
                                "TLS handshake failed: {}",
                                redact_tracker_secrets(&e.to_string(), secrets)
                            ))
                        })?;
                send_http1(TokioIo::new(tls_stream), req, secrets).await
            } else {
                send_http1(TokioIo::new(tcp), req, secrets).await
            }
        };

        timeout(req_timeout, exec)
            .await
            .map_err(|_| TrackerError::timed_out("upstream tracker request timed out"))?
    }
}

async fn send_http1<IO>(
    io: TokioIo<IO>,
    req: Request<Full<Bytes>>,
    secrets: &[String],
) -> Result<HttpResponse, TrackerError>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io).await.map_err(|e| {
        TrackerError::unavailable(format!(
            "HTTP handshake failed: {}",
            redact_tracker_secrets(&e.to_string(), secrets)
        ))
    })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.map_err(|e| TrackerError {
        code: ErrorCode::Unavailable,
        message: format!(
            "HTTP send failed: {}",
            redact_tracker_secrets(&e.to_string(), secrets)
        ),
        retry_after_ms: None,
        upstream_version: None,
        outcome_unknown: true,
    })?;

    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| TrackerError {
            code: ErrorCode::Unavailable,
            message: format!(
                "HTTP body read failed: {}",
                redact_tracker_secrets(&e.to_string(), secrets)
            ),
            retry_after_ms: None,
            upstream_version: None,
            outcome_unknown: true,
        })?
        .to_bytes();
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(TrackerError::malformed(
            "upstream tracker response exceeded 16 MiB limit",
        ));
    }

    let etag = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let rate_limit = extract_rate_limit(&headers);

    Ok(HttpResponse {
        status,
        headers,
        body,
        etag,
        rate_limit,
    })
}

/// Extracts normalized rate-limit metadata across GitHub, GitLab, and standard headers.
pub fn extract_rate_limit(headers: &HeaderMap) -> RateLimitSnapshot {
    let remaining = headers
        .get("x-ratelimit-remaining")
        .or_else(|| headers.get("ratelimit-remaining"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u32>().ok());
    let reset_at = headers
        .get("x-ratelimit-reset")
        .or_else(|| headers.get("ratelimit-reset"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|epoch| OffsetDateTime::from_unix_timestamp(epoch).ok())
        .and_then(|dt| dt.format(&Rfc3339).ok());
    RateLimitSnapshot {
        remaining,
        reset_at,
    }
}

/// Parses `Retry-After` seconds header into milliseconds.
pub fn parse_retry_after_ms(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.saturating_mul(1000))
}

/// Maps non-2xx HTTP responses into normalized [`TrackerError`] values with secret redaction.
pub fn map_http_error(resp: &HttpResponse, secrets: &[String], context: &str) -> TrackerError {
    let snippet: String = String::from_utf8_lossy(&resp.body)
        .chars()
        .take(512)
        .collect();
    let redacted = redact_tracker_secrets(&snippet, secrets);
    let retry_after_ms = parse_retry_after_ms(&resp.headers);
    match resp.status {
        StatusCode::UNAUTHORIZED => {
            TrackerError::unauthenticated(format!("{context}: 401 unauthorized: {redacted}"))
        }
        StatusCode::FORBIDDEN => {
            if resp.rate_limit.remaining == Some(0) || retry_after_ms.is_some() {
                TrackerError::rate_limited(
                    format!("{context}: 403 rate limited: {redacted}"),
                    retry_after_ms,
                )
            } else {
                TrackerError::forbidden(format!("{context}: 403 forbidden: {redacted}"))
            }
        }
        StatusCode::NOT_FOUND => {
            TrackerError::not_found(format!("{context}: 404 not found: {redacted}"))
        }
        StatusCode::CONFLICT => TrackerError::revision_conflict(
            format!("{context}: 409 conflict: {redacted}"),
            resp.etag.clone(),
        ),
        StatusCode::TOO_MANY_REQUESTS => TrackerError::rate_limited(
            format!("{context}: 429 rate limited: {redacted}"),
            retry_after_ms,
        ),
        StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY => {
            TrackerError::malformed(format!("{context}: {}: {redacted}", resp.status.as_u16()))
        }
        status if status.is_server_error() => TrackerError::unavailable(format!(
            "{context}: upstream error {}: {redacted}",
            status.as_u16()
        )),
        status => TrackerError::unavailable(format!(
            "{context}: unexpected status {}: {redacted}",
            status.as_u16()
        )),
    }
}

/// Percent-encodes a single URL path segment safely (e.g. GitLab `group/project`).
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for b in segment.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let _ = write!(out, "{b:02X}");
        }
    }
    out
}

/// Looks up a header value case-insensitively in a `BTreeMap<String, String>`.
pub fn header_get_ci<'a>(headers: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}
