//! Allocation-free layout for native TUIC datagrams. All offsets refer to
//! the original payload and to the size limit sampled before sending.

#[cfg(verus_only)]
use vstd::prelude::*;
use wind_core::utils::chunks::bounded_chunk_count;

use super::MAX_FRAGMENTS;

#[cfg_attr(verus_only, verus_verify)]
pub(crate) enum PlanError {
	HeaderTooLarge,
	TooManyFragments,
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) struct DatagramPlan<'a, A> {
	pub(crate) total: u8,
	pub(crate) payload: &'a [u8],
	pub(crate) target: &'a A,
	pub(crate) first_len: usize,
	pub(crate) stride: usize,
}

#[cfg_attr(verus_only, verus_verify)]
pub(crate) struct Fragment<'a, A> {
	pub(crate) id: u8,
	pub(crate) target: Option<&'a A>,
	pub(crate) payload: &'a [u8],
}

/// An empty packet still needs its addressed header. For a nonempty packet
/// TUIC's sender requires room for payload in every fragment, including
/// fragment 0.
#[cfg_attr(verus_only, verus_spec(result =>
	ensures
		match result {
			Ok(p) => {
				&&& p.valid() && p.payload == payload && p.target == target
				&&& first_header + p.first_len <= limit
				&&& p.total > 1 ==> (first_header + p.first_len == limit && later_header + p.stride == limit)
				&&& (p.total == 1) == (first_header + payload.len() <= limit)
				&&& p.joined(p.total as nat) == payload@
			},
			Err(PlanError::HeaderTooLarge) =>
				first_header > limit || (first_header + payload.len() > limit
					&& (first_header == limit || later_header >= limit)),
			Err(PlanError::TooManyFragments) =>
				first_header < limit && later_header < limit
					&& payload.len() > limit - first_header + (MAX_FRAGMENTS - 1) * (limit - later_header),
		},
))]
pub(crate) fn plan_datagrams<'a, A>(
	payload: &'a [u8],
	target: &'a A,
	limit: usize,
	first_header: usize,
	later_header: usize,
) -> Result<DatagramPlan<'a, A>, PlanError> {
	if limit < first_header {
		return Err(PlanError::HeaderTooLarge);
	}
	let first_len = limit - first_header;
	let plan = if payload.len() <= first_len {
		DatagramPlan {
			total: 1,
			payload,
			target,
			first_len: payload.len(),
			stride: 0,
		}
	} else {
		if first_len == 0 || limit <= later_header {
			return Err(PlanError::HeaderTooLarge);
		}
		let stride = limit - later_header;
		let Some(continuations) = bounded_chunk_count(payload.len() - first_len, stride, (MAX_FRAGMENTS - 1) as usize) else {
			return Err(PlanError::TooManyFragments);
		};
		DatagramPlan {
			total: continuations as u8 + 1,
			payload,
			target,
			first_len,
			stride,
		}
	};
	#[cfg(verus_only)]
	proof! { plan.joined_prefix(plan.total); }
	Ok(plan)
}

#[cfg_attr(verus_only, verus_verify)]
impl<'a, A> DatagramPlan<'a, A> {
	#[cfg_attr(verus_only, verus_spec(offset =>
		requires self.valid(), i <= self.total,
		ensures offset == self.boundary(i as int), offset <= self.payload.len(),
	))]
	fn offset(&self, i: u8) -> usize {
		if i == 0 {
			return 0;
		}
		if i == self.total {
			return self.payload.len();
		}
		#[cfg(verus_only)]
		proof! { self.step_bounds(i as int); }
		self.first_len + (i as usize - 1) * self.stride
	}

	#[cfg_attr(verus_only, verus_spec(f =>
		requires self.valid(), id < self.total,
		ensures
			f.id == id,
			f.target == (if id == 0 { Some(self.target) } else { None }),
			f.payload@ == self.payload@.subrange(self.boundary(id as int), self.boundary(id + 1)),
			f.payload.len() <= (if id == 0 { self.first_len } else { self.stride }),
			self.payload.len() > 0 ==> f.payload.len() > 0,
	))]
	pub(crate) fn fragment(&self, id: u8) -> Fragment<'a, A> {
		let start = self.offset(id);
		let end = self.offset(id + 1);
		#[cfg(verus_only)]
		proof! { self.step_bounds(id as int); }
		Fragment {
			id,
			target: if id == 0 { Some(self.target) } else { None },
			payload: &self.payload[start..end],
		}
	}
}

#[cfg(verus_only)]
verus! {

impl<'a, A> DatagramPlan<'a, A> {
	pub(crate) open spec fn valid(&self) -> bool {
		let len = self.payload@.len() as int;
		&&& 0 < self.total <= MAX_FRAGMENTS
		&&& if self.total == 1 {
			self.first_len == len
		} else {
			&&& self.first_len > 0 && self.stride > 0
			&&& self.first_len + (self.total - 2) * self.stride < len
			&&& len <= self.first_len + (self.total - 1) * self.stride
		}
	}

	pub(crate) open spec fn boundary(&self, i: int) -> int {
		if i == 0 {
			0
		} else if i == self.total {
			self.payload@.len() as int
		} else {
			self.first_len + (i - 1) * self.stride
		}
	}

	#[verifier::nonlinear]
	proof fn step_bounds(&self, id: int)
		requires self.valid(), 0 <= id < self.total,
		ensures
			0 <= self.boundary(id) <= self.boundary(id + 1) <= self.payload.len(),
			self.boundary(id + 1) - self.boundary(id) <= (if id == 0 { self.first_len } else { self.stride }),
			self.payload.len() > 0 ==> self.boundary(id) < self.boundary(id + 1),
	{
	}

	/// Concatenate the exact slices returned by fragment(0)..fragment(n-1).
	pub(crate) open spec fn joined(&self, n: nat) -> Seq<u8>
		decreases n,
	{
		if n == 0 {
			Seq::empty()
		} else {
			self.joined((n - 1) as nat)
				+ self.payload@.subrange(self.boundary(n - 1), self.boundary(n as int))
		}
	}

	proof fn joined_prefix(&self, n: u8)
		requires self.valid(), n <= self.total,
		ensures
			self.joined(n as nat) == self.payload@.take(self.boundary(n as int)),
			n == self.total ==> self.joined(n as nat) == self.payload@,
		decreases n,
	{
		if n > 0 {
			self.joined_prefix((n - 1) as u8);
			self.step_bounds(n - 1);
		}
		assert(self.joined(n as nat) =~= self.payload@.take(self.boundary(n as int)));
	}
}

} // verus!
