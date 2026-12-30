//! TLS from the relay to the database, following the sealed URL's `sslmode`
//! the way libpq does, with the system's trusted roots or `sslrootcert`.

use super::{BoxStream, Rejection};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::CryptoProvider,
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use std::{path::PathBuf, sync::Arc};
use tokio::net::TcpStream;

/// libpq's `sslmode` values. `allow` is treated as `prefer`, and `verify-ca`
/// as `verify-full` (the host name is checked too).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TlsMode {
    /// Never use TLS.
    Disable,
    /// Use TLS if the server offers it, without checking its certificate.
    Prefer,
    /// Always use TLS, without checking the certificate.
    Require,
    /// Always use TLS; the certificate must chain to a trusted root and name
    /// the host.
    VerifyFull,
}

#[derive(Clone, Debug)]
pub(crate) struct TlsSettings {
    pub mode: TlsMode,
    /// A PEM file of roots to trust instead of the system's.
    pub root_cert: Option<PathBuf>,
}

impl TlsSettings {
    /// Reads `sslmode` and `sslrootcert` from a sealed URL. Without `sslmode`,
    /// PostgreSQL defaults to `prefer` (as libpq does); `rediss://` to
    /// `verify-full` and `redis://` to `disable`.
    pub(crate) fn from_url(url: &reqwest::Url) -> Result<Self, String> {
        let mut mode = match url.scheme() {
            "rediss" => TlsMode::VerifyFull,
            "redis" => TlsMode::Disable,
            _ => TlsMode::Prefer,
        };
        let mut root_cert = None;
        for (key, value) in url.query_pairs() {
            match key.as_ref() {
                "sslmode" => {
                    mode = match value.as_ref() {
                        "disable" => TlsMode::Disable,
                        "allow" | "prefer" => TlsMode::Prefer,
                        "require" => TlsMode::Require,
                        "verify-ca" | "verify-full" => TlsMode::VerifyFull,
                        other => return Err(format!("unknown sslmode '{other}'")),
                    }
                }
                "sslrootcert" if value != "system" => {
                    root_cert = Some(PathBuf::from(value.as_ref()));
                }
                _ => {}
            }
        }
        if url.scheme() == "redis" && mode != TlsMode::Disable {
            return Err("use rediss:// for Redis over TLS".to_string());
        }
        Ok(Self { mode, root_cert })
    }

    fn client_config(&self) -> Result<ClientConfig, String> {
        // Same TLS backend as the HTTP relay.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .dangerous();
        let verifier: Arc<dyn ServerCertVerifier> = match self.mode {
            TlsMode::Disable => return Err("TLS is disabled".to_string()),
            TlsMode::Prefer | TlsMode::Require => Arc::new(NoCertificateCheck(provider)),
            TlsMode::VerifyFull => self.chain_verifier(provider)?,
        };
        Ok(builder
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth())
    }

    fn chain_verifier(
        &self,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<dyn ServerCertVerifier>, String> {
        match &self.root_cert {
            None => Ok(Arc::new(
                rustls_platform_verifier::Verifier::new(provider).map_err(|e| e.to_string())?,
            )),
            Some(path) => {
                let mut roots = RootCertStore::empty();
                for cert in CertificateDer::pem_file_iter(path)
                    .map_err(|e| format!("sslrootcert {}: {e}", path.display()))?
                {
                    let cert = cert.map_err(|e| format!("sslrootcert {}: {e}", path.display()))?;
                    roots.add(cert).map_err(|e| e.to_string())?;
                }
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .map(|v| v as Arc<dyn ServerCertVerifier>)
                .map_err(|e| e.to_string())
            }
        }
    }

    /// Runs the TLS handshake over an already-negotiated connection.
    pub(crate) async fn connect(
        &self,
        stream: TcpStream,
        host: &str,
    ) -> Result<BoxStream, Rejection> {
        let config = self.client_config().map_err(Rejection::UpstreamTls)?;
        let name = ServerName::try_from(host.to_string())
            .map_err(|_| Rejection::UpstreamTls(format!("invalid host name {host}")))?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, stream)
            .await
            .map_err(|e| Rejection::UpstreamTls(e.to_string()))?;
        Ok(Box::new(tls))
    }
}

/// `sslmode=require`/`prefer`: encrypted, certificate not checked. Handshake
/// signatures are still verified.
#[derive(Debug)]
struct NoCertificateCheck(Arc<CryptoProvider>);

impl ServerCertVerifier for NoCertificateCheck {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
