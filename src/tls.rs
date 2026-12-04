//! Shared verified native-TLS configuration for the client transports.
//! Android's platform CA files supplement the vendored OpenSSL trust store.

#[cfg(target_os = "android")]
fn android_ca_pems() -> &'static [Vec<u8>] {
    use once_cell::sync::Lazy;
    static CERTS: Lazy<Vec<Vec<u8>>> = Lazy::new(|| {
        for directory in ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"] {
            let Ok(entries) = std::fs::read_dir(directory) else { continue; };
            let roots: Vec<Vec<u8>> = entries.flatten()
                .filter_map(|entry| std::fs::read(entry.path()).ok())
                .filter(|pem| native_tls::Certificate::from_pem(pem).is_ok())
                .collect();
            if !roots.is_empty() { return roots; }
        }
        Vec::new()
    });
    &CERTS
}

#[cfg(not(target_os = "android"))]
fn android_ca_pems() -> &'static [Vec<u8>] { &[] }

pub(crate) fn ws_connector_builder() -> native_tls::TlsConnectorBuilder {
    let mut builder = native_tls::TlsConnector::builder();
    builder.min_protocol_version(Some(native_tls::Protocol::Tlsv12));
    builder.request_alpns(&["http/1.1"]);
    for pem in android_ca_pems() {
        if let Ok(cert) = native_tls::Certificate::from_pem(pem) {
            builder.add_root_certificate(cert);
        }
    }
    builder
}

pub(crate) fn http_client_builder() -> reqwest::ClientBuilder {
    let mut builder = reqwest::Client::builder().use_native_tls()
        .min_tls_version(reqwest::tls::Version::TLS_1_2);
    for pem in android_ca_pems() {
        if let Ok(cert) = reqwest::Certificate::from_pem(pem) {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
}
