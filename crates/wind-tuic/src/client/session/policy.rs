#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg_attr(verus_only, verus_verify)]
pub(super) const FAILURE_LIMIT: u8 = 3;

#[cfg_attr(verus_only, verus_verify)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum SessionEnd {
	Shutdown,
	Lost,
}

#[cfg_attr(verus_only, verus_verify)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionTransition {
	Shutdown,
	StopAfterLoss,
	Reconnect,
}

#[cfg_attr(verus_only, verus_verify)]
impl SessionTransition {
	#[cfg_attr(verus_only, verus_spec(next =>
		ensures
			(next is Shutdown) == (end is Shutdown || shutting_down),
			(next is Reconnect) == (end is Lost && !shutting_down && reconnect),
			(next is StopAfterLoss) == (end is Lost && !shutting_down && !reconnect),
	))]
	pub(super) fn decide(end: SessionEnd, shutting_down: bool, reconnect: bool) -> Self {
		match end {
			SessionEnd::Shutdown => Self::Shutdown,
			SessionEnd::Lost if shutting_down => Self::Shutdown,
			SessionEnd::Lost if reconnect => Self::Reconnect,
			SessionEnd::Lost => Self::StopAfterLoss,
		}
	}
}

#[cfg_attr(verus_only, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Heartbeat {
	Healthy,
	Retrying(u8),
	Lost,
}

#[cfg_attr(verus_only, verus_verify)]
impl Heartbeat {
	#[cfg_attr(verus_only, verus_spec(state => ensures state == Self::after(Seq::empty())))]
	pub(super) fn initial() -> Self {
		Self::Healthy
	}

	#[cfg_attr(verus_only, verus_verify(dual_spec, open))]
	#[cfg_attr(verus_only, verus_spec(returns self.failures()))]
	pub(super) fn failures(self) -> u8 {
		match self {
			Self::Healthy => 0,
			Self::Retrying(failures) => failures,
			Self::Lost => FAILURE_LIMIT,
		}
	}

	#[cfg_attr(verus_only, verus_spec(next =>
		ensures forall|history: Seq<bool>| self == #[trigger] Self::after(history) ==> next == Self::after(history.push(success)),
	))]
	pub(super) fn advance(self, success: bool) -> Self {
		#[cfg(verus_only)]
		proof! { Self::lemma_loss_after_send(success); }
		match self {
			Self::Lost => Self::Lost,
			_ if success => Self::Healthy,
			_ => {
				let failures = self.failures().saturating_add(1);
				if failures >= FAILURE_LIMIT {
					Self::Lost
				} else {
					Self::Retrying(failures)
				}
			}
		}
	}
}

#[cfg(verus_only)]
verus! {

spec fn three_failures_at(history: Seq<bool>, i: int) -> bool {
	0 <= i && i + 2 < history.len() && !history[i] && !history[i + 1] && !history[i + 2]
}

impl Heartbeat {
	pub(super) closed spec fn after(history: Seq<bool>) -> Self {
		if exists|i: int| #[trigger] three_failures_at(history, i) {
			Self::Lost
		} else if history.len() == 0 || history.last() {
			Self::Healthy
		} else if history.len() == 1 || history[history.len() - 2] {
			Self::Retrying(1)
		} else {
			Self::Retrying(2)
		}
	}

	proof fn lemma_loss_after_send(success: bool)
		ensures forall|history: Seq<bool>| (#[trigger] Self::after(history.push(success)) is Lost)
			== (Self::after(history) is Lost || (!success && Self::after(history) == Self::Retrying(2))),
	{
		assert forall|history: Seq<bool>| (#[trigger] Self::after(history.push(success)) is Lost)
			== (Self::after(history) is Lost || (!success && Self::after(history) == Self::Retrying(2))) by {
			let extended = history.push(success);
			if exists|i: int| #[trigger] three_failures_at(history, i) {
				let i = choose|i: int| #[trigger] three_failures_at(history, i);
				assert(three_failures_at(extended, i));
			}
			if exists|i: int| #[trigger] three_failures_at(extended, i) {
				let i = choose|i: int| #[trigger] three_failures_at(extended, i);
				if i + 2 < history.len() {
					assert(three_failures_at(history, i));
				}
			}
			if Self::after(history) == Self::Retrying(2) && !success {
				assert(three_failures_at(extended, history.len() - 2));
			}
		}
	}
}

} // verus!
