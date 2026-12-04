//! Admission and credential-result transitions serialized by the connection's
//! watch sender.

#[cfg(verus_only)]
use vstd::prelude::*;

#[cfg_attr(verus_only, verus_verify)]
pub(crate) const MAX_ATTEMPTS: u8 = 3;

// The only constructor is a successful admission. The server pairs this handle
// with the connection that issued it before starting asynchronous credential
// work.
#[cfg_attr(verus_only, verus_verify)]
pub(crate) struct Turn(u8);

#[cfg_attr(verus_only, verus_verify)]
pub(crate) enum Admission {
	Turn(Turn),
	AlreadyAuthenticated,
	Refused,
}

#[cfg_attr(verus_only, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Position {
	Waiting,
	Ready,
	AlreadyAuthenticated,
	Closed,
	Spent,
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) enum Rejection {
	Ignored,
	Retry,
	Exhausted,
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) enum AuthState<U> {
	Pending { admitted: u8, failed: u8 },
	Authenticated(U),
	Closed(Option<U>),
}

#[cfg_attr(verus_only, verus_verify)]
impl<U> AuthState<U> {
	#[cfg_attr(verus_only, verus_spec(state => ensures state == (Self::Pending { admitted: 0, failed: 0 }), state.valid()))]
	pub(crate) fn initial() -> Self {
		Self::Pending { admitted: 0, failed: 0 }
	}

	#[cfg_attr(verus_only, verus_spec(returns match *self { Self::Authenticated(u) => Some(&u), _ => None }))]
	pub(crate) fn live_user(&self) -> Option<&U> {
		match self {
			Self::Authenticated(u) => Some(u),
			_ => None,
		}
	}

	#[cfg_attr(verus_only, verus_spec(returns match *self {
		Self::Authenticated(u) | Self::Closed(Some(u)) => Some(&u),
		_ => None,
	}))]
	pub(crate) fn reported_user(&self) -> Option<&U> {
		match self {
			Self::Authenticated(u) | Self::Closed(Some(u)) => Some(u),
			_ => None,
		}
	}

	#[cfg_attr(verus_only, verus_spec(admission =>
		requires old(self).valid(),
		ensures final(self).valid(), old(self).progresses(*final(self)), old(self).admits(*final(self), admission),
	))]
	pub(crate) fn admit(&mut self) -> Admission {
		match self {
			Self::Pending { admitted, .. } => {
				if *admitted == MAX_ATTEMPTS {
					return Admission::Refused;
				}
				*admitted += 1;
				Admission::Turn(Turn(*admitted))
			}
			Self::Authenticated(_) => Admission::AlreadyAuthenticated,
			Self::Closed(_) => Admission::Refused,
		}
	}

	#[cfg_attr(verus_only, verus_spec(p =>
		requires self.valid(),
		ensures self.position_matches(turn, p),
	))]
	pub(crate) fn position(&self, turn: &Turn) -> Position {
		match self {
			Self::Pending { admitted, failed } => {
				if turn.0 <= *failed || turn.0 > *admitted {
					Position::Spent
				} else if *failed + 1 == turn.0 {
					Position::Ready
				} else {
					Position::Waiting
				}
			}
			Self::Authenticated(_) => Position::AlreadyAuthenticated,
			Self::Closed(_) => Position::Closed,
		}
	}

	#[cfg_attr(verus_only, verus_spec(res =>
		requires old(self).valid(),
		ensures final(self).valid(), old(self).progresses(*final(self)), old(self).rejects(*final(self), turn, res),
	))]
	pub(crate) fn reject(&mut self, turn: &Turn) -> Rejection {
		if !matches!(self.position(turn), Position::Ready) {
			return Rejection::Ignored;
		}
		if turn.0 == MAX_ATTEMPTS {
			*self = Self::Closed(None);
			Rejection::Exhausted
		} else if let Self::Pending { failed, .. } = self {
			*failed = turn.0;
			Rejection::Retry
		} else {
			Rejection::Ignored
		}
	}

	#[cfg_attr(verus_only, verus_spec(published =>
		requires old(self).valid(),
		ensures final(self).valid(), old(self).progresses(*final(self)),
			published == old(self).is_next(turn),
			*final(self) == if published { Self::Authenticated(user) } else { *old(self) },
	))]
	pub(crate) fn publish(&mut self, turn: &Turn, user: U) -> bool {
		if matches!(self.position(turn), Position::Ready) {
			*self = Self::Authenticated(user);
			true
		} else {
			false
		}
	}

	/// TLS errors and user-specific vetoes belong to the credential turn;
	/// expiration belongs to the connection as a whole.
	#[cfg_attr(verus_only, verus_spec(changed =>
		requires old(self).valid(),
		ensures final(self).valid(), old(self).progresses(*final(self)),
			changed == match turn { Some(t) => old(self).is_next(t), None => *old(self) is Pending },
			*final(self) == if changed { Self::Closed(None) } else { *old(self) },
	))]
	pub(crate) fn close_pending(&mut self, turn: Option<&Turn>) -> bool {
		let close = match turn {
			Some(t) => matches!(self.position(t), Position::Ready),
			None => matches!(self, Self::Pending { .. }),
		};
		if close {
			*self = Self::Closed(None);
		}
		close
	}

	#[cfg_attr(verus_only, verus_spec(changed =>
		requires old(self).valid(),
		ensures final(self).valid(), old(self).progresses(*final(self)),
			changed == !(*old(self) is Closed),
			*final(self) == match *old(self) {
				Self::Pending { .. } => Self::Closed(None),
				Self::Authenticated(user) => Self::Closed(Some(user)),
				Self::Closed(_) => *old(self),
			},
	))]
	pub(crate) fn disconnect(&mut self) -> bool {
		if matches!(self, Self::Closed(_)) {
			return false;
		}
		let mut previous = Self::Closed(None);
		core::mem::swap(self, &mut previous);
		if let Self::Authenticated(user) = previous {
			*self = Self::Closed(Some(user));
		}
		true
	}
}

#[cfg(verus_only)]
verus! {

impl Turn {
	pub(crate) closed spec fn number(self) -> u8 { self.0 }
}

impl<U> AuthState<U> {
	pub(crate) open spec fn valid(self) -> bool {
		self matches Self::Pending { admitted, failed } ==> failed <= admitted <= MAX_ATTEMPTS && failed < MAX_ATTEMPTS
	}

	pub(crate) open spec fn is_next(self, turn: &Turn) -> bool {
		self matches Self::Pending { admitted, failed }
			&& turn.number() == failed + 1 && turn.number() <= admitted
	}

	// Each operation preserves this ordering. Only Pending can publish.
	// Once published, the same identity survives teardown for final accounting.
	pub(crate) open spec fn progresses(self, after: Self) -> bool {
		match self {
			Self::Pending { admitted, failed } => after matches Self::Pending { admitted: a, failed: f }
				==> admitted <= a && failed <= f,
			Self::Authenticated(user) => after == self || after == Self::Closed(Some(user)),
			Self::Closed(_) => after == self,
		}
	}

	pub(crate) open spec fn admits(self, after: Self, admission: Admission) -> bool {
		match self {
			Self::Pending { admitted, failed } if admitted < MAX_ATTEMPTS =>
				admission matches Admission::Turn(t) && t.number() == admitted + 1
					&& after == (Self::Pending { admitted: t.number(), failed }),
			Self::Authenticated(_) => admission is AlreadyAuthenticated && after == self,
			_ => admission is Refused && after == self,
		}
	}

	pub(crate) open spec fn position_matches(self, turn: &Turn, p: Position) -> bool {
		&&& (p is Ready) == self.is_next(turn)
		&&& (p is Waiting) == (self matches Self::Pending { admitted, failed }
			&& failed + 1 < turn.number() <= admitted)
		&&& (p is AlreadyAuthenticated) == (self is Authenticated)
		&&& (p is Closed) == (self is Closed)
	}

	pub(crate) open spec fn rejects(self, after: Self, turn: &Turn, res: Rejection) -> bool {
		&&& (res is Ignored) == !self.is_next(turn)
		&&& res is Ignored ==> after == self
		&&& (res is Exhausted) == (self.is_next(turn) && turn.number() == MAX_ATTEMPTS)
		&&& res is Exhausted ==> after == Self::Closed(None)
		&&& res is Retry ==> (self matches Self::Pending { admitted, failed }
			&& turn.number() == failed + 1 && after == (Self::Pending { admitted, failed: turn.number() }))
	}
}

/// All production steps preserve `progresses`. Across any number of such
/// steps the counters never go backwards while pending, a published user
/// can only become that same user's closed record, and a closed record is final.
pub(crate) proof fn progress_over_history<U>(states: Seq<AuthState<U>>, start: int, end: int)
	requires
		0 <= start <= end < states.len(),
		forall|i: int| start <= i < end ==> #[trigger] states[i].progresses(states[i + 1]),
	ensures states[start].progresses(states[end]),
	decreases end - start,
{
	if start < end {
		progress_over_history(states, start, end - 1);
		let i = end - 1;
		assert(states[i].progresses(states[i + 1]));
	}
}

pub(crate) proof fn publication_is_unique<U>(states: Seq<AuthState<U>>, published: int, later: int)
	requires
		0 < published <= later < states.len(),
		states[published - 1] is Pending,
		states[published] is Authenticated,
		forall|i: int| 0 <= i < states.len() - 1 ==> #[trigger] states[i].progresses(states[i + 1]),
	ensures
		!(states[later] is Pending),
		states[published] matches AuthState::Authenticated(user)
			&& (states[later] == states[published] || states[later] == AuthState::Closed(Some(user))),
{
	progress_over_history(states, published, later);
}

} // verus!
