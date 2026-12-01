//! Allocation-free layout for native TUIC datagrams. All offsets refer to
//! the original payload and to the size limit sampled before sending.
use vstd::prelude::*;

use super::MAX_FRAGMENTS;

#[rustfmt::skip]
verus! {

pub(crate) enum PlanError {
    HeaderTooLarge,
    TooManyFragments,
}

pub(crate) struct DatagramPlan<'a, A> {
    pub(crate) total: u8,
    pub(crate) payload: &'a [u8],
    pub(crate) target: &'a A,
    pub(crate) first_len: usize,
    pub(crate) stride: usize,
}

pub(crate) struct Fragment<'a, A> {
    pub(crate) id: u8,
    pub(crate) target: Option<&'a A>,
    pub(crate) payload: &'a [u8],
}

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

    fn offset(&self, i: u8) -> (offset: usize)
        requires self.valid(), i <= self.total,
        ensures offset == self.boundary(i as int), offset <= self.payload.len(),
    {
        if i == 0 {
            return 0;
        }
        if i == self.total {
            return self.payload.len();
        }
        proof {
            self.step_bounds(i as int);
            assert((i - 1) * self.stride >= 0) by (nonlinear_arith) requires i >= 1;
            assert(self.payload.len() <= usize::MAX);
        }
        self.first_len + (i as usize - 1) * self.stride
    }

    pub(crate) fn fragment(&self, id: u8) -> (f: Fragment<'a, A>)
        requires self.valid(), id < self.total,
        ensures
            f.id == id,
            f.target == (if id == 0 { Some(self.target) } else { None }),
            f.payload@ == self.payload@.subrange(self.boundary(id as int), self.boundary(id + 1)),
            f.payload.len() <= (if id == 0 { self.first_len } else { self.stride }),
            self.payload.len() > 0 ==> f.payload.len() > 0,
    {
        let start = self.offset(id);
        let end = self.offset(id + 1);
        proof {
            self.step_bounds(id as int);
        }
        Fragment {
            id,
            target: if id == 0 { Some(self.target) } else { None },
            payload: &self.payload[start..end],
        }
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

/// An empty packet still needs its addressed header. For a nonempty packet
/// TUIC's sender requires room for payload in every fragment, including fragment 0.
pub(crate) fn plan_datagrams<'a, A>(
    payload: &'a [u8],
    target: &'a A,
    limit: usize,
    first_header: usize,
    later_header: usize,
) -> (result: Result<DatagramPlan<'a, A>, PlanError>)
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
{
    if limit < first_header {
        return Err(PlanError::HeaderTooLarge);
    }
    let first_len = limit - first_header;
    let plan = if payload.len() <= first_len {
        DatagramPlan { total: 1, payload, target, first_len: payload.len(), stride: 0 }
    } else {
        if first_len == 0 || limit <= later_header {
            return Err(PlanError::HeaderTooLarge);
        }
        let stride = limit - later_header;
        // Leave the last (possibly full) fragment out of the quotient.
        let before_last = (payload.len() - first_len - 1) / stride;
        proof {
            let x = payload.len() - first_len - 1;
            vstd::arithmetic::div_mod::lemma_fundamental_div_mod(x, stride as int);
            vstd::arithmetic::div_mod::lemma_mod_bound(x, stride as int);
            assert(before_last * stride <= x < (before_last + 1) * stride)
                by (nonlinear_arith)
                requires x == stride * before_last + x % (stride as int), 0 <= x % (stride as int) < stride;
        }
        if before_last >= (MAX_FRAGMENTS - 1) as usize {
            proof {
                vstd::arithmetic::mul::lemma_mul_inequality(MAX_FRAGMENTS - 1, before_last as int, stride as int);
            }
            return Err(PlanError::TooManyFragments);
        }
        DatagramPlan { total: before_last as u8 + 2, payload, target, first_len, stride }
    };
    proof {
        plan.joined_prefix(plan.total);
    }
    Ok(plan)
}

} // verus!
