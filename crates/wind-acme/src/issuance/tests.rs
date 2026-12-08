//! Loopback CA with one dropped polling round. The CA reads the challenge over
//! HTTP and signs the CSR sent by AsterACME, so the returned PEM must match it.
use std::{
	net::SocketAddr,
	sync::{
		Mutex,
		atomic::{AtomicBool, AtomicUsize, Ordering},
	},
};

use aster_acme::crypto::{JwsSigner, key::SoftwareSigningKey};
use axum::{
	Json, Router,
	body::Bytes,
	extract::{OriginalUri, State},
	http::{StatusCode, header},
	response::{IntoResponse, Response},
	routing::any,
};
use base64::prelude::{BASE64_URL_SAFE_NO_PAD as B64, Engine as _};
use rcgen::{BasicConstraints, CertificateParams, CertificateSigningRequestParams, CertifiedIssuer, IsCa, KeyPair};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::task::AbortOnDropHandle;

use super::*;

const TOKEN: &str = "AQIDBAUGBwgJCgsMDQ4PEA";

struct Ca {
	base: String,
	challenge_addr: SocketAddr,
	thumbprint: String,
	fail_poll: AtomicBool,
	orders: AtomicUsize,
	validated: AtomicBool,
	chain: Mutex<Option<String>>,
	ca: CertifiedIssuer<'static, KeyPair>,
}

impl Ca {
	fn order(&self) -> Value {
		let base = &self.base;
		let status = if self.chain.lock().unwrap().is_some() {
			"valid"
		} else if self.validated.load(Ordering::SeqCst) {
			"ready"
		} else {
			"pending"
		};
		let mut order = json!({"status":status,"identifiers":[{"type":"dns","value":"example.test"}],
            "authorizations":[format!("{base}/auth")],"expires":"2099-01-01T00:00:00Z","finalize":format!("{base}/finalize")});
		if status == "valid" {
			order["certificate"] = json!(format!("{base}/certificate"));
		}
		order
	}
}

async fn ca_handler(State(ca): State<Arc<Ca>>, OriginalUri(uri): OriginalUri, body: Bytes) -> Response {
	let base = &ca.base;
	let mut response = match uri.path() {
		"/directory" => Json(
			json!({"newNonce":format!("{base}/nonce"),"newAccount":format!("{base}/accounts"),"newOrder":format!("{base}/orders")}),
		)
		.into_response(),
		"/nonce" => StatusCode::NO_CONTENT.into_response(),
		"/accounts" | "/account" => (
			[(header::LOCATION, format!("{base}/account"))],
			Json(json!({"status":"valid"})),
		)
			.into_response(),
		"/orders" => {
			ca.orders.fetch_add(1, Ordering::SeqCst);
			*ca.chain.lock().unwrap() = None;
			(
				StatusCode::CREATED,
				[(header::LOCATION, format!("{base}/order"))],
				Json(ca.order()),
			)
				.into_response()
		}
		"/order" if ca.fail_poll.swap(false, Ordering::SeqCst) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
		"/order" => Json(ca.order()).into_response(),
		"/auth" => Json(
			json!({"identifier":{"type":"dns","value":"example.test"},"expires":"2099-01-01T00:00:00Z",
            "status":if ca.validated.load(Ordering::SeqCst){"valid"}else{"pending"},
            "challenges":[{"type":"http-01","url":format!("{base}/challenge"),"status":"pending","token":TOKEN}]}),
		)
		.into_response(),
		"/challenge" => {
			let client = reqwest::Client::builder().no_proxy().build().unwrap();
			let path = format!("http://{}/.well-known/acme-challenge", ca.challenge_addr);
			assert_eq!(
				client.get(format!("{path}/unknown")).send().await.unwrap().status(),
				StatusCode::NOT_FOUND
			);
			let actual = client
				.get(format!("{path}/{TOKEN}"))
				.send()
				.await
				.unwrap()
				.text()
				.await
				.unwrap();
			assert_eq!(actual, format!("{TOKEN}.{}", ca.thumbprint));
			ca.validated.store(true, Ordering::SeqCst);
			Json(json!({"type":"http-01","url":format!("{base}/challenge"),"status":"processing","token":TOKEN}))
				.into_response()
		}
		"/finalize" => {
			assert!(ca.validated.load(Ordering::SeqCst));
			let jws: Value = serde_json::from_slice(&body).unwrap();
			let payload: Value = serde_json::from_slice(&B64.decode(jws["payload"].as_str().unwrap()).unwrap()).unwrap();
			let der = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
			let mut csr = CertificateSigningRequestParams::from_der(&der.as_slice().into()).unwrap();
			csr.params.not_after = OffsetDateTime::now_utc() + time::Duration::days(90);
			let leaf = csr.signed_by(&ca.ca).unwrap();
			*ca.chain.lock().unwrap() = Some(format!("{}{}", leaf.pem(), ca.ca.pem()));
			Json(ca.order()).into_response()
		}
		"/certificate" => (
			[(header::CONTENT_TYPE, "application/pem-certificate-chain")],
			ca.chain.lock().unwrap().clone().unwrap(),
		)
			.into_response(),
		_ => StatusCode::NOT_FOUND.into_response(),
	};
	response
		.headers_mut()
		.insert("replay-nonce", "dGVzdC1ub25jZQ".parse().unwrap());
	response.headers_mut().insert("retry-after", "0".parse().unwrap());
	response
}

#[tokio::test]
async fn interrupted_order_resumes_and_deploys_the_challenged_identity() -> Result<()> {
	let temp = tempfile::tempdir()?;
	let listener = TcpListener::bind("127.0.0.1:0").await?;
	let base = format!("http://{}", listener.local_addr()?);
	let directory = AcmeUrl::new(&format!("{base}/directory"))?;
	let old = SoftwareSigningKey::generate(Default::default())?;
	let key_path = temp.path().join("server.key");
	std::fs::write(
		key_path.with_extension("account.json"),
		serde_json::to_vec(&json!({
			"directory_url":directory.as_str(),"credentials":{"id":format!("{base}/account"),"directory":directory.as_str(),"key_pkcs8":B64.encode(old.to_pkcs8()?)}
		}))?,
	)?;
	let mut params = CertificateParams::default();
	params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
	let challenge_socket = TcpListener::bind("127.0.0.1:0").await?;
	let challenge_addr = challenge_socket.local_addr()?;
	let ca = Arc::new(Ca {
		base,
		challenge_addr,
		thumbprint: old.jwk()?.thumbprint()?,
		orders: AtomicUsize::new(0),
		fail_poll: AtomicBool::new(true),
		validated: AtomicBool::new(false),
		chain: Mutex::default(),
		ca: CertifiedIssuer::self_signed(params, KeyPair::generate()?)?,
	});
	let app = Router::new().fallback(any(ca_handler)).with_state(ca.clone());
	let server = AbortOnDropHandle::new(tokio::spawn(async move { axum::serve(listener, app).await }));
	let options = TransportOptions {
		allow_loopback_http: true,
		..Default::default()
	};
	let issuer = Issuer::files("example.test", None, &key_path, true);
	let solver = HttpChallenge::prebound(challenge_socket);
	let error = issuer
		.run(directory.clone(), options.clone(), &solver, Validity::file_renew_at)
		.await
		.err()
		.expect("interrupted poll must fail");
	assert_eq!(ca.orders.load(Ordering::SeqCst), 1, "{error:#}");
	let pem = issuer
		.run(directory.clone(), options.clone(), &solver, Validity::file_renew_at)
		.await?;
	assert_eq!(ca.orders.load(Ordering::SeqCst), 1);
	assert_eq!(pem.chain, ca.chain.lock().unwrap().as_ref().unwrap().as_bytes());
	assert!(pem.validity()?.not_after > OffsetDateTime::now_utc());
	// The CA reuses the authorization. The fixture's only listener was
	// consumed by the first order, so a second bind would fail.
	let renewed = issuer
		.run(directory.clone(), options.clone(), &solver, |_| OffsetDateTime::UNIX_EPOCH)
		.await?;
	assert_eq!(ca.orders.load(Ordering::SeqCst), 2);
	assert!(renewed.key != pem.key);
	// A missing signer may be restored only from the registered legacy key.
	std::fs::remove_file(issuer.root.join("account.pk8"))?;
	std::fs::remove_file(key_path.with_extension("account.json"))?;
	let error = issuer
		.run(directory.clone(), options.clone(), &solver, |_| OffsetDateTime::UNIX_EPOCH)
		.await
		.err()
		.expect("missing signer must fail");
	assert!(error.to_string().contains("missing its signer"), "{error:#}");
	assert!(!issuer.root.join("account.pk8").exists());
	assert_eq!(ca.orders.load(Ordering::SeqCst), 2);
	server.abort();
	let _ = server.await;
	let recovered = issuer
		.run(directory.clone(), options.clone(), &solver, Validity::file_renew_at)
		.await?;
	assert!(renewed == recovered);
	Ok(())
}
