use vstd::prelude::*;

verus! {

pub(super) const FAILURE_LIMIT: u8 = 3;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SessionEnd {
	Shutdown,
	Lost,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionTransition {
	Shutdown,
	StopAfterLoss,
	Reconnect,
}

impl SessionTransition {
	pub(super) fn decide(end: SessionEnd, shutting_down: bool, reconnect: bool) -> (next: Self)
		ensures
			(next is Shutdown) == (end is Shutdown || shutting_down),
			(next is Reconnect) == (end is Lost && !shutting_down && reconnect),
			(next is StopAfterLoss) == (end is Lost && !shutting_down && !reconnect),
	{
		match end {
			SessionEnd::Shutdown => Self::Shutdown,
			SessionEnd::Lost if shutting_down => Self::Shutdown,
			SessionEnd::Lost if reconnect => Self::Reconnect,
			SessionEnd::Lost => Self::StopAfterLoss,
		}
	}
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Heartbeat {
	Healthy,
	Retrying(u8),
	Lost,
}

spec fn failed_three(h: Seq<bool>, i: int) -> bool {
	0 <= i && i + 2 < h.len() && !h[i] && !h[i + 1] && !h[i + 2]
}

impl Heartbeat {
	pub(super) closed spec fn after(h: Seq<bool>) -> Self {
		if exists|i: int| #[trigger] failed_three(h, i) {
			Self::Lost
		} else if h.len() == 0 || h.last() {
			Self::Healthy
		} else if h.len() == 1 || h[h.len() - 2] {
			Self::Retrying(1)
		} else {
			Self::Retrying(2)
		}
	}

	pub(super) fn initial() -> (state: Self)
		ensures state == Self::after(Seq::empty()),
	{
		Self::Healthy
	}

	pub(super) fn failures(self) -> (n: u8)
		ensures n == match self { Self::Healthy => 0, Self::Retrying(f) => f, Self::Lost => FAILURE_LIMIT },
	{
		match self { Self::Healthy => 0, Self::Retrying(f) => f, Self::Lost => FAILURE_LIMIT }
	}

	pub(super) fn advance(self, success: bool) -> (next: Self)
		ensures forall|h: Seq<bool>| self == #[trigger] Self::after(h) ==> next == Self::after(h.push(success)),
	{
		let next = match self {
			Self::Lost => Self::Lost,
			_ if success => Self::Healthy,
			_ => {
				let n = self.failures().saturating_add(1);
				if n >= FAILURE_LIMIT { Self::Lost } else { Self::Retrying(n) }
			},
		};
		proof {
			assert forall|h: Seq<bool>| self == #[trigger] Self::after(h) implies next == Self::after(h.push(success)) by {
				let extended = h.push(success);
				if exists|i: int| #[trigger] failed_three(h, i) {
					let i = choose|i: int| #[trigger] failed_three(h, i);
					assert(failed_three(extended, i));
				}
				if exists|i: int| #[trigger] failed_three(extended, i) {
					let i = choose|i: int| #[trigger] failed_three(extended, i);
					if i + 2 < h.len() { assert(failed_three(h, i)); }
				}
				if self == Self::Retrying(2) && !success { assert(failed_three(extended, h.len() - 2)); }
			}
		}
		next
	}
}

} // verus!
