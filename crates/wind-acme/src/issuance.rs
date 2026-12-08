//! Wind owns scheduling and publication. AsterACME owns the durable order,
//! fixed CSR, challenge acknowledgement, finalize, and certificate download.
use std::{
	path::PathBuf,
	sync::Arc,
	time::{Duration, Instant},
};

use aster_acme::{
	account::AccountRecord,
	challenge::ChallengeKind,
	identifier::Identifier,
	issuance::{CertificateName, IssueError, IssueExecution, IssueOutcome, IssueRecord, IssueRequest, service::IssueService},
	solver::ExecutionContext,
	storage::{
		issuance::{IssueSession, IssueStore},
		query::{IssueQuery, IssueView},
	},
	transport::{HttpPool, TransportOptions},
};
use aster_acme_cli_storage::issuance::CliIssueStore;
use aster_acme_protocol::url::AcmeUrl;
use eyre::{Context, Result};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::{
	account::{self, ACCOUNT, LEASE_TIMEOUT, LegacyKey},
	challenge::HttpChallenge,
	pem::{CertificatePem, Validity},
};

#[derive(Clone, Copy)]
pub(crate) enum Directory {
	Staging,
	Production,
}
impl Directory {
	pub(crate) fn from_staging(staging: bool) -> Self {
		if staging { Self::Staging } else { Self::Production }
	}

	pub(crate) fn url(self) -> &'static str {
		match self {
			Self::Staging => "https://acme-staging-v02.api.letsencrypt.org/directory",
			Self::Production => "https://acme-v02.api.letsencrypt.org/directory",
		}
	}
}

pub(crate) struct Issuer {
	pub(crate) hostname: String,
	pub(crate) contact: Option<String>,
	pub(crate) directory: Directory,
	pub(crate) root: PathBuf,
	pub(crate) legacy: LegacyKey,
}

impl Issuer {
	#[cfg(feature = "http01")]
	pub(crate) fn files(hostname: &str, email: Option<&str>, key: &std::path::Path, staging: bool) -> Self {
		let mut base = key.as_os_str().to_owned();
		base.push(".acme");
		let root = PathBuf::from(base).join(if staging { "staging" } else { "production" });
		Self {
			hostname: hostname.to_owned(),
			contact: email.map(|s| format!("mailto:{s}")),
			directory: Directory::from_staging(staging),
			root,
			legacy: LegacyKey::AccountJson(key.with_extension("account.json")),
		}
	}

	pub(crate) async fn obtain(&self, renew_at: impl FnOnce(&Validity) -> OffsetDateTime) -> Result<CertificatePem> {
		let directory = AcmeUrl::new(self.directory.url())?;
		self.run(directory, TransportOptions::default(), &HttpChallenge::default(), renew_at)
			.await
	}

	async fn run(
		&self,
		directory: AcmeUrl,
		options: TransportOptions,
		solver: &HttpChallenge,
		renew_at: impl FnOnce(&Validity) -> OffsetDateTime,
	) -> Result<CertificatePem> {
		let identifier = Identifier::new(&self.hostname)?;
		let canonical_name = identifier.value();
		let digest = hex::encode(Sha256::digest(&canonical_name));
		let name = CertificateName::new(&canonical_name).or_else(|_| CertificateName::new(&digest))?;
		let root = self.root.clone();
		// Serialize the fresh-generation check with first-order creation and
		// resumption.
		let _lease =
			tokio::task::spawn_blocking(move || crate::state::StateLock::acquire(&root, &format!("order-{digest}.lock")))
				.await??;
		let active = self.root.join("certs").join(name.as_str()).join("in_use");
		// A crash can leave the Aster generation committed before Wind installs
		// it.

		if let Some((pem, validity)) = CertificatePem::selected(&active).await?
			&& renew_at(&validity) > OffsetDateTime::now_utc()
		{
			return Ok(pem);
		}
		let store = CliIssueStore::new(self.root.clone(), LEASE_TIMEOUT);
		let client = Arc::new(
			HttpPool::default()
				.discover(directory, options)
				.await
				.context("discovering ACME directory")?,
		);
		let identity = account::identity(client.clone(), self.root.clone(), self.legacy.clone(), self.contact.clone()).await?;
		let request = IssueRequest {
			name,
			identifiers: vec![identifier],
			challenge: ChallengeKind::Http01,
			solver_id: "wind-http01".into(),
			solver_config: serde_json::json!({}),
			account_name: ACCOUNT.into(),
			key_algorithm: Default::default(),
			profile: None,
			chain_selection: None,
		};
		let mut session = open_order(&store, &request, &identity.account).await?;
		let service = IssueService::new(client, identity)?;
		let execution = IssueExecution {
			max_polls: 120,
			poll_interval: Duration::from_secs(2),
			context: ExecutionContext {
				cancellation: Default::default(),
				deadline: Instant::now() + Duration::from_secs(300),
			},
		};
		match service
			.run(session.as_mut(), solver, &execution)
			.await
			.context("running HTTP-01 order")?
		{
			IssueOutcome::Completed { .. } => CertificatePem::selected(&active)
				.await?
				.map(|(pem, _)| pem)
				.ok_or_else(|| eyre::eyre!("AsterACME completed without a usable selected identity")),
			IssueOutcome::ActionRequired { .. } => eyre::bail!("HTTP-01 solver left an outstanding challenge"),
		}
	}
}

enum OrderPlan {
	First,
	Resume(String),
	Renew,
}

impl OrderPlan {
	fn from_record(record: Option<IssueRecord>, now: OffsetDateTime) -> Result<Self, IssueError> {
		let Some(record) = record else { return Ok(Self::First) };
		if record.unfinished() {
			if let Some(failure) = record.creation_failure.as_ref().or(record.finalize_rejection.as_ref())
				&& failure.retry_at.is_some_and(|at| at > now)
			{
				return Err(failure.error());
			}
			let rate_limited = record.creation_failure.as_ref().is_some_and(|failure| failure.status == 429);
			if !rate_limited && !record.failed_unresumable(now) {
				record.check_recovery(now)?;
				return Ok(Self::Resume(record.operation_id));
			}
		}
		Ok(Self::Renew)
	}
}

// The managed view selects the current certificate, or its unfinished first
// order. Once a predecessor exists, AsterACME's renew also resumes interrupted
// renewals.
async fn open_order(
	store: &CliIssueStore,
	request: &IssueRequest,
	account: &AccountRecord,
) -> Result<Box<dyn IssueSession>, IssueError> {
	let record = store
		.query(IssueQuery {
			name: Some(request.name.clone()),
			view: IssueView::Managed,
			..Default::default()
		})
		.await?
		.into_iter()
		.next();
	match OrderPlan::from_record(record, OffsetDateTime::now_utc())? {
		OrderPlan::First => match store.create(request, account).await {
			// The definition can survive a crash before the first journal
			// exists.
			Err(IssueError::NameAlreadyExists(_)) => store.renew(&request.name, account).await,
			first => first,
		},
		OrderPlan::Resume(id) => store.open(&request.name, &id).await,
		OrderPlan::Renew => store.renew(&request.name, account).await,
	}
}

#[cfg(all(test, feature = "http01"))]
mod tests;
