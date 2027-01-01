#![allow(
    clippy::too_many_lines,
    clippy::if_not_else,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::match_same_arms,
    clippy::type_complexity,
    clippy::assert_is_empty
)]
//!
//! Uses a deterministic pure-Rust proto3 wire encoder (zero `protoc` / build-script dependency)
//! and `rustls::crypto::aws_lc_rs::default_provider()` for TLS.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use synapse::somad::{
    OtelSpanStatusCode, RunTraceSpan, TraceCoverage, TracePayloadField, TraceStepKind,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::config::{
    OtlpExportConfig, OtlpHeaderSecretRef, OtlpPayloadModeConfig, OtlpProtocolConfig,
    ProfileDefaultsConfig,
};
use crate::fs_util::hex_decode;
use crate::observability::{RunTraceState, scrub_text};

/// Result of preparing/exporting a run trace to an OTLP collector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpExportOutcome {
    pub exported: bool,
    pub coverage: TraceCoverage,
    pub exported_spans: usize,
    pub skipped_unknown_end_spans: usize,
}

/// Checks per-Profile opt-in and Vault ceiling isolation before any export leaves the node.
pub fn is_export_allowed_for_profile(
    global: &OtlpExportConfig,
    profile: &ProfileDefaultsConfig,
    state: &RunTraceState,
) -> bool {
    if !global.enabled || !profile.observability.otlp_enabled {
        return false;
    }
    if global.endpoint.as_deref().is_none_or(str::is_empty) {
        return false;
    }
    // Enforce Vault ceiling isolation so Personal/private Vault runs never leak to a Work collector.
    let ceiling: Option<BTreeSet<&str>> = if !profile.vault_ceiling.is_empty() {
        Some(profile.vault_ceiling.keys().map(String::as_str).collect())
    } else {
        profile
            .allowed_vaults
            .as_ref()
            .map(|vs| vs.iter().map(String::as_str).collect())
    };
    if let Some(allowed) = ceiling {
        for vault_id in &state.provenance.source_vaults {
            if !allowed.contains(vault_id.as_str()) {
                return false;
            }
        }
    }
    true
}

/// Resolves configured OTLP headers strictly from environment variables or OS Keychain (never inline TOML).
pub fn resolve_otlp_headers(
    refs: &BTreeMap<String, OtlpHeaderSecretRef>,
) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (name, secret_ref) in refs {
        let value = match secret_ref {
            OtlpHeaderSecretRef::Env { env } => std::env::var(env)
                .map_err(|_| format!("missing env var {env} for OTLP header {name}"))?,
            OtlpHeaderSecretRef::Keychain { keychain } => resolve_keychain_secret(keychain)
                .map_err(|e| format!("keychain secret {keychain} for OTLP header {name}: {e}"))?,
        };
        out.insert(name.clone(), value);
    }
    Ok(out)
}

#[cfg(target_os = "macos")]
fn resolve_keychain_secret(service: &str) -> Result<String, String> {
    let output = std::process::Command::new("security")
        .args(["find-generic-password", "-s", service, "-w"])
        .output()
        .map_err(|e| format!("failed to invoke security CLI: {e}"))?;
    if !output.status.success() {
        return Err("not found in macOS Keychain".to_owned());
    }
    let val = String::from_utf8(output.stdout)
        .map_err(|_| "keychain secret is not valid UTF-8".to_owned())?;
    Ok(val.trim_end_matches(&['\r', '\n'][..]).to_owned())
}

#[cfg(not(target_os = "macos"))]
fn resolve_keychain_secret(_service: &str) -> Result<String, String> {
    Err("OS Keychain lookup is only supported on macOS".to_owned())
}

/// Filters spans eligible for OTLP export, strictly skipping spans with `end_time_unix_nano == None`
/// (e.g. crash-recovered `interrupted` steps with `duration_ms: None`) and marking coverage `Partial`.
pub fn select_exportable_spans(state: &RunTraceState) -> (Vec<RunTraceSpan>, usize, TraceCoverage) {
    let mut exportable = Vec::new();
    let mut skipped = 0usize;
    for span in state.spans_in_order() {
        if span.end_time_unix_nano.is_none() || span.duration_ms.is_none() {
            skipped += 1;
            continue;
        }
        exportable.push(span);
    }
    let coverage = if skipped > 0 || state.coverage != TraceCoverage::Complete {
        TraceCoverage::Partial
    } else {
        TraceCoverage::Complete
    };
    (exportable, skipped, coverage)
}

/// Exports an authorized run trace to the configured OTLP/HTTP or OTLP/gRPC collector.
pub async fn export_trace_otlp(
    global: &OtlpExportConfig,
    profile: &ProfileDefaultsConfig,
    state: &RunTraceState,
    extra_secrets: &[String],
) -> Result<OtlpExportOutcome, String> {
    if !is_export_allowed_for_profile(global, profile, state) {
        return Ok(OtlpExportOutcome {
            exported: false,
            coverage: state.coverage,
            exported_spans: 0,
            skipped_unknown_end_spans: 0,
        });
    }
    let endpoint = global
        .endpoint
        .as_deref()
        .ok_or_else(|| "OTLP endpoint is missing".to_owned())?;
    let (spans, skipped, coverage) = select_exportable_spans(state);
    if spans.is_empty() {
        return Ok(OtlpExportOutcome {
            exported: false,
            coverage,
            exported_spans: 0,
            skipped_unknown_end_spans: skipped,
        });
    }
    let mut secrets = extra_secrets.to_vec();
    let headers = resolve_otlp_headers(&global.headers)?;
    for v in headers.values() {
        if v.len() >= 4 {
            secrets.push(v.clone());
        }
    }
    let payload_mode = profile.observability.payload_mode;
    let url = Url::parse(endpoint).map_err(|e| format!("invalid OTLP endpoint URL: {e}"))?;
    let timeout = Duration::from_millis(global.timeout_ms.max(100));

    match global.protocol {
        OtlpProtocolConfig::HttpJson => {
            let body = encode_otlp_json(state, &spans, coverage, payload_mode, &secrets);
            let bytes = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
            send_http1(
                &url,
                global.tls_ca_cert.as_deref(),
                "application/json",
                &headers,
                bytes,
                timeout,
            )
            .await?;
        }
        OtlpProtocolConfig::HttpProtobuf => {
            let bytes = encode_otlp_protobuf(state, &spans, coverage, payload_mode, &secrets);
            send_http1(
                &url,
                global.tls_ca_cert.as_deref(),
                "application/x-protobuf",
                &headers,
                bytes,
                timeout,
            )
            .await?;
        }
        OtlpProtocolConfig::Grpc => {
            let proto = encode_otlp_protobuf(state, &spans, coverage, payload_mode, &secrets);
            let mut framed = Vec::with_capacity(5 + proto.len());
            framed.push(0u8); // compression flag = uncompressed
            framed.extend_from_slice(&(proto.len() as u32).to_be_bytes());
            framed.extend_from_slice(&proto);
            send_grpc_h2(
                &url,
                global.tls_ca_cert.as_deref(),
                &headers,
                framed,
                timeout,
            )
            .await?;
        }
    }

    Ok(OtlpExportOutcome {
        exported: true,
        coverage,
        exported_spans: spans.len(),
        skipped_unknown_end_spans: skipped,
    })
}

fn coverage_str(cov: TraceCoverage) -> &'static str {
    match cov {
        TraceCoverage::Complete => "complete",
        TraceCoverage::Partial => "partial",
        TraceCoverage::Unavailable => "unavailable",
    }
}

fn otel_kind_num(kind: TraceStepKind) -> u64 {
    match kind {
        TraceStepKind::Model => 3, // SPAN_KIND_CLIENT
        TraceStepKind::Tool => 1,  // SPAN_KIND_INTERNAL
        TraceStepKind::Reasoning => 1,
        TraceStepKind::Subagent => 3,
        TraceStepKind::Approval => 1,
        TraceStepKind::Error => 1,
    }
}

fn otel_status_num(status: OtelSpanStatusCode) -> u64 {
    match status {
        OtelSpanStatusCode::Unset => 0,
        OtelSpanStatusCode::Ok => 1,
        OtelSpanStatusCode::Error => 2,
    }
}

fn collect_span_attrs(
    state: &RunTraceState,
    span: &RunTraceSpan,
    coverage: TraceCoverage,
    payload_mode: OtlpPayloadModeConfig,
    secrets: &[String],
) -> Vec<(String, Value)> {
    let mut attrs: Vec<(String, Value)> = Vec::new();
    for (k, v) in &span.attributes {
        if payload_mode == OtlpPayloadModeConfig::MetadataOnly
            && (k.contains("prompt") || k.contains("completion") || k.contains("payload"))
        {
            continue;
        }
        let clean_v = match v {
            Value::String(s) => Value::String(scrub_text(s, secrets)),
            other => other.clone(),
        };
        attrs.push((k.clone(), clean_v));
    }
    attrs.push((
        "soma.run_id".to_owned(),
        json!(state.run_id.as_uuid().to_string()),
    ));
    attrs.push(("soma.coverage".to_owned(), json!(coverage_str(coverage))));
    if let Some(pid) = state.provenance.profile_id {
        attrs.push(("soma.profile_id".to_owned(), json!(pid.to_string())));
    }
    if let Some(bid) = state.provenance.bot_id {
        attrs.push(("soma.bot_id".to_owned(), json!(bid.as_uuid().to_string())));
    }
    attrs
}

fn collect_payload_events(
    state: &RunTraceState,
    span: &RunTraceSpan,
    payload_mode: OtlpPayloadModeConfig,
    secrets: &[String],
) -> Vec<(String, u64, Vec<(String, Value)>)> {
    if payload_mode != OtlpPayloadModeConfig::RedactedPayloads {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Some((_, _, input)) = state.get_field_payload(span.step_id, TracePayloadField::Input)
        && !input.is_empty()
    {
        out.push((
            "soma.input".to_owned(),
            span.start_time_unix_nano,
            vec![("payload".to_owned(), json!(scrub_text(input, secrets)))],
        ));
    }
    if let Some((_, _, result)) = state.get_field_payload(span.step_id, TracePayloadField::Result)
        && !result.is_empty()
    {
        out.push((
            "soma.result".to_owned(),
            span.end_time_unix_nano.unwrap_or(span.start_time_unix_nano),
            vec![("payload".to_owned(), json!(scrub_text(result, secrets)))],
        ));
    }
    out
}

/// Encodes `ExportTraceServiceRequest` as OTLP/HTTP JSON.
pub fn encode_otlp_json(
    state: &RunTraceState,
    spans: &[RunTraceSpan],
    coverage: TraceCoverage,
    payload_mode: OtlpPayloadModeConfig,
    secrets: &[String],
) -> Value {
    let json_spans: Vec<Value> = spans
        .iter()
        .map(|s| {
            let attrs: Vec<Value> = collect_span_attrs(state, s, coverage, payload_mode, secrets)
                .into_iter()
                .map(|(k, v)| json!({ "key": k, "value": json_any_value(&v) }))
                .collect();
            let events: Vec<Value> = collect_payload_events(state, s, payload_mode, secrets)
                .into_iter()
                .map(|(name, ns, ev_attrs)| {
                    json!({
                        "name": name,
                        "timeUnixNano": ns.to_string(),
                        "attributes": ev_attrs.into_iter().map(|(k, v)| json!({ "key": k, "value": json_any_value(&v) })).collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut obj = json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": scrub_text(&s.name, secrets),
                "kind": otel_kind_num(s.kind),
                "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                "endTimeUnixNano": s.end_time_unix_nano.unwrap_or(s.start_time_unix_nano).to_string(),
                "attributes": attrs,
                "events": events,
                "status": { "code": otel_status_num(s.otel_status) }
            });
            if let Some(pid) = &s.parent_span_id {
                obj["parentSpanId"] = json!(pid);
            }
            obj
        })
        .collect();
    json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": "soma" } },
                    { "key": "soma.coverage", "value": { "stringValue": coverage_str(coverage) } }
                ]
            },
            "scopeSpans": [{
                "scope": { "name": "soma.observability" },
                "spans": json_spans
            }]
        }]
    })
}

fn json_any_value(v: &Value) -> Value {
    match v {
        Value::String(s) => json!({ "stringValue": s }),
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                json!({ "intValue": i.to_string() })
            } else {
                json!({ "doubleValue": n.as_f64().unwrap_or(0.0) })
            }
        }
        other => json!({ "stringValue": other.to_string() }),
    }
}

/// Pure-Rust deterministic proto3 encoder for `ExportTraceServiceRequest`.
pub fn encode_otlp_protobuf(
    state: &RunTraceState,
    spans: &[RunTraceSpan],
    coverage: TraceCoverage,
    payload_mode: OtlpPayloadModeConfig,
    secrets: &[String],
) -> Vec<u8> {
    let mut scope_spans = Vec::new();
    // scope (field 1: InstrumentationScope { name = "soma.observability" })
    let mut scope = Vec::new();
    pb_string(&mut scope, 1, "soma.observability");
    pb_bytes(&mut scope_spans, 1, &scope);

    for s in spans {
        let mut span_msg = Vec::new();
        if let Ok(tid) = hex_decode(&s.trace_id) {
            pb_bytes(&mut span_msg, 1, &tid);
        }
        if let Ok(sid) = hex_decode(&s.span_id) {
            pb_bytes(&mut span_msg, 2, &sid);
        }
        if let Some(pid_hex) = &s.parent_span_id
            && let Ok(pid) = hex_decode(pid_hex)
        {
            pb_bytes(&mut span_msg, 4, &pid);
        }
        pb_string(&mut span_msg, 5, &scrub_text(&s.name, secrets));
        pb_varint_field(&mut span_msg, 6, otel_kind_num(s.kind));
        pb_fixed64_field(&mut span_msg, 7, s.start_time_unix_nano);
        pb_fixed64_field(
            &mut span_msg,
            8,
            s.end_time_unix_nano.unwrap_or(s.start_time_unix_nano),
        );
        for (k, v) in collect_span_attrs(state, s, coverage, payload_mode, secrets) {
            let kv = encode_pb_kv(&k, &v);
            pb_bytes(&mut span_msg, 9, &kv);
        }
        for (name, ns, ev_attrs) in collect_payload_events(state, s, payload_mode, secrets) {
            let mut ev = Vec::new();
            pb_fixed64_field(&mut ev, 1, ns);
            pb_string(&mut ev, 2, &name);
            for (k, v) in ev_attrs {
                let kv = encode_pb_kv(&k, &v);
                pb_bytes(&mut ev, 3, &kv);
            }
            pb_bytes(&mut span_msg, 11, &ev);
        }
        let mut status = Vec::new();
        pb_varint_field(&mut status, 2, otel_status_num(s.otel_status));
        pb_bytes(&mut span_msg, 15, &status);

        pb_bytes(&mut scope_spans, 2, &span_msg);
    }

    let mut resource = Vec::new();
    pb_bytes(
        &mut resource,
        1,
        &encode_pb_kv("service.name", &json!("soma")),
    );
    pb_bytes(
        &mut resource,
        1,
        &encode_pb_kv("soma.coverage", &json!(coverage_str(coverage))),
    );

    let mut resource_spans = Vec::new();
    pb_bytes(&mut resource_spans, 1, &resource);
    pb_bytes(&mut resource_spans, 2, &scope_spans);

    let mut req = Vec::new();
    pb_bytes(&mut req, 1, &resource_spans);
    req
}

fn encode_pb_kv(key: &str, value: &Value) -> Vec<u8> {
    let mut kv = Vec::new();
    pb_string(&mut kv, 1, key);
    let mut av = Vec::new();
    match value {
        Value::String(s) => pb_string(&mut av, 1, s),
        Value::Bool(b) => pb_varint_field(&mut av, 2, u64::from(*b)),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                pb_varint_field(&mut av, 3, i as u64);
            } else {
                pb_fixed64_field(&mut av, 4, n.as_f64().unwrap_or(0.0).to_bits());
            }
        }
        other => pb_string(&mut av, 1, &other.to_string()),
    }
    pb_bytes(&mut kv, 2, &av);
    kv
}

fn pb_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
}

fn pb_varint_field(out: &mut Vec<u8>, field: u64, val: u64) {
    pb_varint(out, field << 3);
    pb_varint(out, val);
}

fn pb_fixed64_field(out: &mut Vec<u8>, field: u64, val: u64) {
    pb_varint(out, (field << 3) | 1);
    out.extend_from_slice(&val.to_le_bytes());
}

fn pb_bytes(out: &mut Vec<u8>, field: u64, data: &[u8]) {
    pb_varint(out, (field << 3) | 2);
    pb_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

fn pb_string(out: &mut Vec<u8>, field: u64, s: &str) {
    pb_bytes(out, field, s.as_bytes());
}

fn build_tls_connector(ca_cert: Option<&Path>, alpn_h2: bool) -> Result<TlsConnector, String> {
    let mut root_store = RootCertStore::empty();
    if let Some(ca_path) = ca_cert {
        let bytes = std::fs::read(ca_path).map_err(|e| format!("failed reading CA cert: {e}"))?;
        let mut reader = BufReader::new(bytes.as_slice());
        for cert in rustls_pemfile::certs(&mut reader) {
            let cert = cert.map_err(|e| format!("invalid CA cert PEM: {e}"))?;
            root_store
                .add(cert)
                .map_err(|e| format!("failed adding CA cert: {e}"))?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = root_store.add(cert);
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS init failed: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    if alpn_h2 {
        cfg.alpn_protocols = vec![b"h2".to_vec()];
    }
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn send_http1(
    url: &Url,
    ca_cert: Option<&Path>,
    content_type: &str,
    headers: &BTreeMap<String, String>,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<(), String> {
    let host = url.host_str().ok_or_else(|| "missing host".to_owned())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "missing port".to_owned())?;
    let is_tls = url.scheme() == "https";
    let path = if let Some(q) = url.query() {
        format!("{}?{q}", url.path())
    } else {
        url.path().to_owned()
    };

    let mut req_builder = Request::builder()
        .method(Method::POST)
        .uri(&path)
        .header(http::header::HOST, format!("{host}:{port}"))
        .header(CONTENT_TYPE, content_type);
    for (k, v) in headers {
        let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|e| e.to_string())?;
        let hv = HeaderValue::from_str(v).map_err(|e| e.to_string())?;
        req_builder = req_builder.header(hn, hv);
    }
    let req = req_builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| e.to_string())?;

    tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("OTLP HTTP connect failed: {e}"))?;
        let resp = if is_tls {
            let connector = build_tls_connector(ca_cert, false)?;
            let server_name =
                ServerName::try_from(host.to_owned()).map_err(|e| format!("bad host: {e}"))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("OTLP TLS handshake failed: {e}"))?;
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                .await
                .map_err(|e| format!("OTLP HTTP/1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("OTLP HTTP send failed: {e}"))?
        } else {
            let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                .await
                .map_err(|e| format!("OTLP HTTP/1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("OTLP HTTP send failed: {e}"))?
        };
        let status = resp.status();
        let _ = resp.into_body().collect().await;
        if !status.is_success() {
            return Err(format!("OTLP HTTP collector returned status {status}"));
        }
        Ok(())
    })
    .await
    .map_err(|_| "OTLP HTTP export timed out".to_owned())?
}

async fn send_grpc_h2(
    url: &Url,
    ca_cert: Option<&Path>,
    headers: &BTreeMap<String, String>,
    framed_body: Vec<u8>,
    timeout: Duration,
) -> Result<(), String> {
    let host = url.host_str().ok_or_else(|| "missing host".to_owned())?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "missing port".to_owned())?;
    let is_tls = url.scheme() == "https";
    let uri = format!(
        "{}://{host}:{port}/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        if is_tls { "https" } else { "http" }
    );

    let mut req_builder = Request::builder()
        .method(Method::POST)
        .uri(&uri)
        .header(CONTENT_TYPE, "application/grpc+proto")
        .header("te", "trailers");
    for (k, v) in headers {
        let hn = HeaderName::from_bytes(k.as_bytes()).map_err(|e| e.to_string())?;
        let hv = HeaderValue::from_str(v).map_err(|e| e.to_string())?;
        req_builder = req_builder.header(hn, hv);
    }
    let req = req_builder
        .body(Full::new(Bytes::from(framed_body)))
        .map_err(|e| e.to_string())?;

    tokio::time::timeout(timeout, async move {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("OTLP gRPC connect failed: {e}"))?;
        let resp = if is_tls {
            let connector = build_tls_connector(ca_cert, true)?;
            let server_name =
                ServerName::try_from(host.to_owned()).map_err(|e| format!("bad host: {e}"))?;
            let tls = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| format!("OTLP gRPC TLS handshake failed: {e}"))?;
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                    .await
                    .map_err(|e| format!("OTLP gRPC H2 handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("OTLP gRPC send failed: {e}"))?
        } else {
            let (mut sender, conn) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                    .await
                    .map_err(|e| format!("OTLP gRPC h2c handshake failed: {e}"))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sender
                .send_request(req)
                .await
                .map_err(|e| format!("OTLP gRPC send failed: {e}"))?
        };
        let initial_grpc_status = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("OTLP gRPC body read failed: {e}"))?;
        let trailer_grpc_status = collected
            .trailers()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let grpc_status = trailer_grpc_status.or(initial_grpc_status);
        if grpc_status.as_deref() != Some("0") {
            return Err(format!(
                "OTLP gRPC export failed with grpc-status={grpc_status:?}"
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| "OTLP gRPC export timed out".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observability::{TraceProvenance, TraceWalRecord};
    use synapse::ids::RunId;
    use synapse::somad::{TraceContentType, TraceStepStatus};
    use uuid::Uuid;

    #[test]
    fn unknown_end_span_is_skipped_and_marks_partial_coverage() {
        let run_id = RunId::from_uuid(Uuid::from_u128(0x42));
        let mut state = RunTraceState::new(
            run_id,
            TraceProvenance::default(),
            1000,
            1_000_000_000,
            None,
            vec![],
            1,
        );
        let s1 = Uuid::from_u128(1);
        let s2 = Uuid::from_u128(2);
        state.apply_record(&TraceWalRecord::Start {
            schema_version: 1,
            run_id,
            step_id: s1,
            run_seq: 1,
            source_event_id: None,
            parent_step_id: None,
            kind: TraceStepKind::Tool,
            name: "ok_step".to_owned(),
            started_at_ms: 1000,
            offset_ms: 0,
            start_time_unix_nano: 1_000_000_000,
            input_content_type: TraceContentType::TextPlain,
            result_content_type: TraceContentType::TextPlain,
            attributes: BTreeMap::new(),
        });
        state.apply_record(&TraceWalRecord::Finish {
            schema_version: 1,
            run_id,
            step_id: s1,
            run_seq: 2,
            source_event_id: None,
            status: TraceStepStatus::Succeeded,
            duration_ms: Some(50),
            end_time_unix_nano: Some(1_050_000_000),
            attributes: BTreeMap::new(),
            events: Vec::new(),
            usage: None,
            counters: None,
            input_dropped: false,
            result_dropped: false,
        });
        state.apply_record(&TraceWalRecord::Start {
            schema_version: 1,
            run_id,
            step_id: s2,
            run_seq: 3,
            source_event_id: None,
            parent_step_id: None,
            kind: TraceStepKind::Tool,
            name: "crashed_step".to_owned(),
            started_at_ms: 1060,
            offset_ms: 60,
            start_time_unix_nano: 1_060_000_000,
            input_content_type: TraceContentType::TextPlain,
            result_content_type: TraceContentType::TextPlain,
            attributes: BTreeMap::new(),
        });
        state.apply_record(&TraceWalRecord::Finish {
            schema_version: 1,
            run_id,
            step_id: s2,
            run_seq: 4,
            source_event_id: None,
            status: TraceStepStatus::Interrupted,
            duration_ms: None,
            end_time_unix_nano: None,
            attributes: BTreeMap::new(),
            events: Vec::new(),
            usage: None,
            counters: None,
            input_dropped: false,
            result_dropped: false,
        });

        let (exportable, skipped, cov) = select_exportable_spans(&state);
        assert_eq!(exportable.len(), 1);
        assert_eq!(exportable[0].step_id, s1);
        assert_eq!(skipped, 1);
        assert_eq!(cov, TraceCoverage::Partial);

        let json_payload = encode_otlp_json(
            &state,
            &exportable,
            cov,
            OtlpPayloadModeConfig::MetadataOnly,
            &[],
        );
        let text = serde_json::to_string(&json_payload).unwrap();
        assert!(text.contains("ok_step"));
        assert!(!text.contains("crashed_step"));
        assert!(text.contains("partial"));

        let proto = encode_otlp_protobuf(
            &state,
            &exportable,
            cov,
            OtlpPayloadModeConfig::MetadataOnly,
            &[],
        );
        assert!(!proto.is_empty());
    }

    #[test]
    fn profile_vault_ceiling_blocks_private_vault_export_to_work_collector() {
        let global = OtlpExportConfig {
            enabled: true,
            endpoint: Some("http://127.0.0.1:4318/v1/traces".to_owned()),
            ..OtlpExportConfig::default()
        };
        let mut work_profile = ProfileDefaultsConfig::default();
        work_profile.observability.otlp_enabled = true;
        work_profile.allowed_vaults = Some(vec!["work-vault".to_owned()]);

        let mut prov = TraceProvenance::default();
        prov.source_vaults.insert("personal-vault".to_owned());
        let state = RunTraceState::new(
            RunId::from_uuid(Uuid::from_u128(1)),
            prov,
            0,
            0,
            None,
            vec![],
            1,
        );
        assert!(!is_export_allowed_for_profile(
            &global,
            &work_profile,
            &state
        ));
    }
}
