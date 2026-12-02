use vstd::prelude::*;

verus! {

#[cfg_attr(not(verus_only), allow(dead_code))]
pub(super) ghost enum TimerCall {
	Arm,
	Renew,
	Check(bool),
}

pub(super) trait Clock {
	type Sleep;
	fn arm(&mut self) -> Self::Sleep;
	fn renew(&mut self, timer: &mut Self::Sleep);
	fn ready(&mut self, timer: &mut Self::Sleep) -> bool;
}

pub(super) struct ClockPoll<C> {
	clock: C,
	calls: Ghost<Seq<TimerCall>>,
}

impl<C: Clock> ClockPoll<C> {
	pub(super) closed spec fn calls(&self) -> Seq<TimerCall> {
		self.calls@
	}

	pub(super) fn new(clock: C) -> (poll: Self)
		ensures poll.calls() == Seq::<TimerCall>::empty(),
	{
		Self { clock, calls: Ghost(Seq::empty()) }
	}

	fn arm(&mut self) -> C::Sleep
		ensures final(self).calls@ == old(self).calls@.push(TimerCall::Arm),
	{
		let timer = self.clock.arm();
		self.calls = Ghost(self.calls@.push(TimerCall::Arm));
		timer
	}

	fn renew(&mut self, timer: &mut C::Sleep)
		ensures final(self).calls@ == old(self).calls@.push(TimerCall::Renew),
	{
		self.clock.renew(timer);
		self.calls = Ghost(self.calls@.push(TimerCall::Renew));
	}

	fn ready(&mut self, timer: &mut C::Sleep) -> (result: bool)
		ensures final(self).calls@ == old(self).calls@.push(TimerCall::Check(result)),
	{
		let result = self.clock.ready(timer);
		self.calls = Ghost(self.calls@.push(TimerCall::Check(result)));
		result
	}
}

pub(super) enum HalfCloseTimer<S> {
	Disabled,
	AwaitingEof,
	Armed(S),
}

impl<S> HalfCloseTimer<S> {
	pub(super) fn new(disabled: bool) -> (timer: Self)
		ensures timer == (if disabled { Self::Disabled } else { Self::AwaitingEof }),
	{
		if disabled { Self::Disabled } else { Self::AwaitingEof }
	}

	pub(super) fn expired<C: Clock<Sleep = S>>(&mut self, clock: &mut ClockPoll<C>, read_ended: bool, progress: bool) -> (expired: bool)
		ensures
			(*final(self) is Disabled) == (*old(self) is Disabled),
			(*final(self) is AwaitingEof) == (*old(self) is AwaitingEof && !read_ended),
			(*final(self) is Armed) == (*old(self) is Armed || (*old(self) is AwaitingEof && read_ended)),
			!(*final(self) is Armed) ==> !expired && final(clock).calls() == old(clock).calls(),
			*final(self) is Armed ==> {
				let calls = old(clock).calls();
				let armed = if *old(self) is AwaitingEof { calls.push(TimerCall::Arm) } else { calls };
				let current = if progress { armed.push(TimerCall::Renew) } else { armed };
				final(clock).calls() == current.push(TimerCall::Check(expired))
			},
	{
		if matches!(self, Self::AwaitingEof) && read_ended {
			*self = Self::Armed(clock.arm());
		}
		match self {
			Self::Disabled | Self::AwaitingEof => false,
			Self::Armed(timer) => {
				if progress {
					clock.renew(timer);
				}
				clock.ready(timer)
			},
		}
	}
}

} // verus!
