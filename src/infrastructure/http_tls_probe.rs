//! Bounded HTTP and TLS evidence probes.
//!
//! For every target port the adapter attempts one TLS handshake and records the
//! certificate the peer presented. When TLS completes, the same connection is
//! used for one HTTP `HEAD` request. When TLS does not complete, a fresh
//! connection is used for one plaintext HTTP `HEAD` request.
//!
//! Certificate validation is deliberately disabled: the goal is to record what
//! the peer claims, not to establish trust. No credentials are sent, redirects
//! are not followed, and only response headers are read. A failed handshake or
//! a silent port is not evidence that a service is absent.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{StreamExt, stream};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ProtocolVersion, SignatureScheme,
};
use tokio_util::sync::CancellationToken;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::domain::{HttpObservation, TlsObservation};

/// Ports commonly used for HTTP or HTTPS.
pub const DEFAULT_HTTP_TLS_PORTS: &[u16] = &[80, 443, 8080, 8443];

const MAX_RESPONSE_BYTES: usize = 8 * 1024;

/// `ring` is already in the dependency tree, and the deprecation concerns
/// post-quantum algorithms that do not affect evidence collection.
#[allow(deprecated)]
fn provider() -> tokio_rustls::rustls::crypto::CryptoProvider {
    ring::default_provider()
}

#[derive(Debug, Clone)]
pub struct HttpTlsHost {
    pub ip: IpAddr,
    pub http: Vec<HttpObservation>,
    pub tls: Vec<TlsObservation>,
}

#[derive(Debug, Clone, Default)]
pub struct HttpTlsDiscovery {
    pub hosts: Vec<HttpTlsHost>,
    pub warnings: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpTlsError {
    #[error("TLS client setup failed: {0}")]
    TlsSetup(String),
}

/// Probe `ports` on every address with bounded concurrency.
///
/// Closed ports and silent hosts are normal and produce no entry. Only hosts
/// with at least one HTTP or TLS observation appear in the result.
pub async fn probe_hosts(
    addresses: &[IpAddr],
    ports: &[u16],
    timeout: Duration,
    concurrency: usize,
    cancel: &CancellationToken,
) -> Result<HttpTlsDiscovery, HttpTlsError> {
    let connector = TlsConnector::from(Arc::new(client_config()?));
    let targets: Vec<(IpAddr, u16)> = addresses
        .iter()
        .flat_map(|ip| ports.iter().map(move |port| (*ip, *port)))
        .collect();

    let results: Vec<(IpAddr, ProbeOutcome)> = stream::iter(targets)
        .map(|(ip, port)| {
            let connector = connector.clone();
            let cancel = cancel.clone();
            async move {
                if cancel.is_cancelled() {
                    return (ip, ProbeOutcome::default());
                }
                (ip, probe_one(&connector, ip, port, timeout).await)
            }
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;

    let mut by_host: BTreeMap<IpAddr, HttpTlsHost> = BTreeMap::new();
    for (ip, outcome) in results {
        if outcome.http.is_none() && outcome.tls.is_none() {
            continue;
        }
        let host = by_host.entry(ip).or_insert_with(|| HttpTlsHost {
            ip,
            http: Vec::new(),
            tls: Vec::new(),
        });
        host.http.extend(outcome.http);
        host.tls.extend(outcome.tls);
    }

    let mut hosts: Vec<HttpTlsHost> = by_host.into_values().collect();
    for host in &mut hosts {
        host.http.sort_by_key(|observation| observation.port);
        host.tls.sort_by_key(|observation| observation.port);
    }

    Ok(HttpTlsDiscovery {
        hosts,
        warnings: Vec::new(),
    })
}

fn client_config() -> Result<ClientConfig, HttpTlsError> {
    let config = ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .map_err(|error| HttpTlsError::TlsSetup(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate))
        .with_no_client_auth();
    Ok(config)
}

/// Accepts every certificate. NetAtlas records the certificate as evidence and
/// never treats it as a trusted identity, so chain validation would only hide
/// the data it is trying to collect.
#[derive(Debug)]
struct AcceptAnyCertificate;

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug, Default)]
struct ProbeOutcome {
    http: Option<HttpObservation>,
    tls: Option<TlsObservation>,
}

async fn probe_one(
    connector: &TlsConnector,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
) -> ProbeOutcome {
    let deadline = Instant::now() + timeout;
    let mut outcome = ProbeOutcome::default();

    if let Some(stream) = connect(ip, port, timeout).await {
        let server_name = ServerName::IpAddress(ip.into());
        let handshake = tokio::time::timeout(timeout, connector.connect(server_name, stream)).await;
        if let Ok(Ok(mut stream)) = handshake {
            let (_, connection) = stream.get_ref();
            outcome.tls = Some(tls_observation(ip, port, connection));
            outcome.http = exchange(&mut stream, ip, port, true, deadline).await;
            return outcome;
        }
    }

    // TLS did not complete. One plaintext HTTP exchange on a fresh connection
    // still gives useful banner evidence, and sending plaintext to a TLS-only
    // port is harmless.
    if let Some(mut stream) = connect(ip, port, timeout).await {
        outcome.http = exchange(&mut stream, ip, port, false, deadline).await;
    }

    outcome
}

async fn connect(ip: IpAddr, port: u16, timeout: Duration) -> Option<TcpStream> {
    tokio::time::timeout(timeout, TcpStream::connect((ip, port)))
        .await
        .ok()?
        .ok()
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ip: IpAddr,
    port: u16,
    secure: bool,
    deadline: Instant,
) -> Option<HttpObservation> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return None;
    }
    let request = http_request(ip, port);
    if tokio::time::timeout(remaining, stream.write_all(request.as_bytes()))
        .await
        .is_err()
    {
        return None;
    }

    let buffer = read_headers(stream, deadline).await;
    if buffer.is_empty() {
        return None;
    }
    Some(parse_http_response(ip, port, secure, &buffer))
}

async fn read_headers<S: AsyncRead + Unpin>(stream: &mut S, deadline: Instant) -> Vec<u8> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || buffer.len() >= MAX_RESPONSE_BYTES {
            break;
        }
        let read = tokio::time::timeout(remaining, stream.read(&mut chunk)).await;
        let Ok(Ok(count)) = read else {
            break;
        };
        if count == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..count]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    buffer
}

fn http_request(ip: IpAddr, port: u16) -> String {
    format!(
        "HEAD / HTTP/1.0\r\nHost: {ip}:{port}\r\nUser-Agent: NetAtlas/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
}

fn parse_http_response(ip: IpAddr, port: u16, secure: bool, bytes: &[u8]) -> HttpObservation {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.lines();
    let status = lines.next().and_then(parse_status_line);

    let mut server = None;
    let mut powered_by = None;
    let mut location = None;
    let mut auth_scheme = None;
    for line in text.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match name.trim().to_ascii_lowercase().as_str() {
            "server" => server.get_or_insert_with(|| truncate(value)),
            "x-powered-by" => powered_by.get_or_insert_with(|| truncate(value)),
            "location" => location.get_or_insert_with(|| truncate(value)),
            "www-authenticate" => auth_scheme.get_or_insert_with(|| {
                value.split_whitespace().next().unwrap_or(value).to_string()
            }),
            _ => continue,
        };
    }

    HttpObservation {
        port,
        secure,
        status,
        server,
        powered_by,
        location,
        auth_scheme,
        source_unit: http_source_unit(ip, port),
    }
}

fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

fn truncate(value: &str) -> String {
    value.chars().take(200).collect()
}

fn http_source_unit(ip: IpAddr, port: u16) -> String {
    format!("http:{ip}:{port}")
}

fn tls_source_unit(ip: IpAddr, port: u16) -> String {
    format!("tls:{ip}:{port}")
}

fn tls_observation(
    ip: IpAddr,
    port: u16,
    connection: &tokio_rustls::rustls::ClientConnection,
) -> TlsObservation {
    let mut observation = TlsObservation {
        port,
        version: connection.protocol_version().map(tls_version),
        alpn: connection
            .alpn_protocol()
            .map(|alpn| String::from_utf8_lossy(alpn).into_owned()),
        subject: None,
        issuer: None,
        subject_organization: None,
        dns_names: Vec::new(),
        not_before_ms: None,
        not_after_ms: None,
        sha256_fingerprint: None,
        self_signed: None,
        source_unit: tls_source_unit(ip, port),
    };

    let Some(certificate) = connection
        .peer_certificates()
        .and_then(|certificates| certificates.first())
    else {
        return observation;
    };
    observation.sha256_fingerprint = Some(hex_sha256(certificate.as_ref()));

    let Some(fields) = parse_certificate(certificate.as_ref()) else {
        return observation;
    };
    observation.subject = Some(fields.subject);
    observation.issuer = Some(fields.issuer);
    observation.subject_organization = fields.organization;
    observation.dns_names = fields.dns_names;
    observation.not_before_ms = fields.not_before_ms;
    observation.not_after_ms = fields.not_after_ms;
    observation.self_signed = Some(fields.self_signed);
    observation
}

fn tls_version(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_2 => "TLSv1.2".to_string(),
        ProtocolVersion::TLSv1_3 => "TLSv1.3".to_string(),
        other => format!("{other:?}"),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CertificateFields {
    subject: String,
    issuer: String,
    organization: Option<String>,
    dns_names: Vec<String>,
    not_before_ms: Option<i64>,
    not_after_ms: Option<i64>,
    self_signed: bool,
}

fn parse_certificate(der: &[u8]) -> Option<CertificateFields> {
    let (_, certificate) = X509Certificate::from_der(der).ok()?;
    Some(CertificateFields {
        subject: certificate.subject().to_string(),
        issuer: certificate.issuer().to_string(),
        organization: organization(certificate.subject()),
        dns_names: subject_alt_names(&certificate),
        not_before_ms: Some(
            certificate
                .validity()
                .not_before
                .timestamp()
                .saturating_mul(1000),
        ),
        not_after_ms: Some(
            certificate
                .validity()
                .not_after
                .timestamp()
                .saturating_mul(1000),
        ),
        self_signed: certificate.subject() == certificate.issuer(),
    })
}

fn organization(name: &x509_parser::x509::X509Name) -> Option<String> {
    name.iter()
        .flat_map(|rdn| rdn.iter())
        .find(|attribute| attribute.attr_type().to_string() == "2.5.4.10")
        .and_then(|attribute| attribute.as_str().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

fn subject_alt_names(certificate: &X509Certificate) -> Vec<String> {
    let Ok(Some(extension)) = certificate.subject_alternative_name() else {
        return Vec::new();
    };
    extension
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(name) => Some((*name).to_string()),
            GeneralName::IPAddress(bytes) => ip_from_bytes(bytes).map(|ip| ip.to_string()),
            _ => None,
        })
        .collect()
}

fn ip_from_bytes(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        ))),
        16 => {
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(bytes);
            Some(IpAddr::V6(Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    use rcgen::{CertificateParams, DnType, KeyPair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_util::sync::CancellationToken;

    use super::{parse_certificate, parse_http_response, probe_hosts};

    fn ip() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))
    }

    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Example Devices");
        let key = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        (certificate.der().to_vec(), key.serialize_der())
    }

    #[test]
    fn parses_http_headers() {
        let response = parse_http_response(
            ip(),
            80,
            false,
            b"HTTP/1.1 401 Unauthorized\r\nServer: lighttpd/1.4.59\r\nX-Powered-By: PHP/8.2\r\nWWW-Authenticate: Basic realm=\"device\"\r\nLocation: /login\r\n\r\n",
        );
        assert_eq!(response.status, Some(401));
        assert_eq!(response.server.as_deref(), Some("lighttpd/1.4.59"));
        assert_eq!(response.powered_by.as_deref(), Some("PHP/8.2"));
        assert_eq!(response.auth_scheme.as_deref(), Some("Basic"));
        assert_eq!(response.location.as_deref(), Some("/login"));
        assert_eq!(response.source_unit, "http:192.168.1.10:80");
        assert!(!response.secure);
    }

    #[test]
    fn garbage_response_keeps_only_status_when_parsable() {
        let response = parse_http_response(ip(), 8080, false, b"not http at all\r\n\r\n");
        assert_eq!(response.status, None);
        assert_eq!(response.server, None);
    }

    #[test]
    fn parses_certificate_organization_and_san() {
        let (certificate, _) = self_signed();
        let fields = parse_certificate(&certificate).unwrap();
        assert_eq!(fields.organization.as_deref(), Some("Example Devices"));
        assert!(fields.dns_names.contains(&"localhost".to_string()));
        assert!(fields.self_signed);
        assert!(fields.not_after_ms.unwrap() > fields.not_before_ms.unwrap());
    }

    #[tokio::test]
    async fn probes_a_local_tls_server() {
        let (certificate, key) = self_signed();
        let config = ServerConfig::builder_with_provider(std::sync::Arc::new(super::provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.into()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(stream).await.unwrap();
            let mut request = [0_u8; 512];
            let _ = stream.read(&mut request).await;
            stream
                .write_all(b"HTTP/1.0 200 OK\r\nServer: test/1.0\r\n\r\n")
                .await
                .unwrap();
        });

        let discovery = probe_hosts(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &[port],
            Duration::from_millis(2_000),
            2,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let host = &discovery.hosts[0];
        let tls = &host.tls[0];
        assert_eq!(tls.version.as_deref(), Some("TLSv1.3"));
        assert_eq!(tls.subject_organization.as_deref(), Some("Example Devices"));
        assert!(tls.sha256_fingerprint.as_deref().unwrap().len() == 64);
        let http = &host.http[0];
        assert!(http.secure);
        assert_eq!(http.server.as_deref(), Some("test/1.0"));
    }

    #[tokio::test]
    async fn falls_back_to_plaintext_http() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut request = [0_u8; 512];
                let Ok(count) = stream.read(&mut request).await else {
                    continue;
                };
                if request[..count].starts_with(b"HEAD ") {
                    stream
                        .write_all(b"HTTP/1.0 200 OK\r\nServer: plain/1.0\r\n\r\n")
                        .await
                        .unwrap();
                    break;
                }
            }
        });

        let discovery = probe_hosts(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &[port],
            Duration::from_millis(2_000),
            2,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let host = &discovery.hosts[0];
        assert!(host.tls.is_empty());
        assert_eq!(host.http[0].server.as_deref(), Some("plain/1.0"));
        assert!(!host.http[0].secure);
    }

    #[tokio::test]
    async fn cancellation_returns_no_hosts() {
        let cancel = CancellationToken::new();
        cancel.cancel();
        let discovery = probe_hosts(
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            &[80, 443],
            Duration::from_millis(500),
            4,
            &cancel,
        )
        .await
        .unwrap();
        assert!(discovery.hosts.is_empty());
    }
}
