//! Self-signed certificate generation for backends that load TLS material from
//! file paths (e.g. the QUIC listeners) and for local development.

use std::path::Path;

use eyre::Result;

use crate::pem::CertificatePem;

/// Generate a self-signed certificate and write it to disk if the files don't
/// already exist. The QUIC listener loads TLS material from file paths, so both
/// backends consume the same on-disk PEMs.
pub async fn ensure_self_signed_cert_files(hostname: &str, cert_path: &Path, key_path: &Path) -> Result<()> {
	if let Some((_, expiry)) = CertificatePem::cached(cert_path, key_path).await?
		&& expiry.file_renew_at() > time::OffsetDateTime::now_utc()
	{
		return Ok(());
	}
	let (cert, key) = generate_short_lived_self_signed(hostname)?;
	CertificatePem {
		chain: cert.pem().into_bytes(),
		key: key.serialize_pem().into_bytes(),
	}
	.install(cert_path, key_path)
	.await?;
	Ok(())
}

/// Generate a self-signed leaf certificate (ECDSA P-256, ~45-day validity).
///
/// Uses `is_ca = false` so the leaf is a plain end-entity TLS server cert, and
/// a short validity period (≤398 days) to satisfy Chromium's certificate
/// validation requirements.
fn generate_short_lived_self_signed(hostname: &str) -> Result<(rcgen::Certificate, rcgen::KeyPair)> {
	let mut params = rcgen::CertificateParams::new(vec![hostname.to_owned()])
		.map_err(|e| eyre::eyre!("creating certificate params: {e}"))?;
	params.is_ca = rcgen::IsCa::NoCa;
	params.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(45);
	let key_pair =
		rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| eyre::eyre!("generating key pair: {e}"))?;
	let cert = params
		.self_signed(&key_pair)
		.map_err(|e| eyre::eyre!("generating self-signed certificate: {e}"))?;
	Ok((cert, key_pair))
}
