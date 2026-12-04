use vstd::prelude::*;
#[cfg(verus_only)]
use vstd::{
	laws_cmp::{group_laws_cmp, obeys_cmp},
	seq_lib::to_multiset_contains,
};

use super::VNODES_PER_PROXY;

type Node = (u64, usize);

#[cfg_attr(verus_only, verus_verify)]
pub(super) struct Selection {
	pub(super) proxy: usize,
	pub(super) fallback: bool,
	_observations: Ghost<Seq<bool>>,
}

#[cfg_attr(verus_only, verus_spec(out =>
	requires forall|p: usize, v: u32| p < proxy_count && v < VNODES_PER_PROXY ==> #[trigger] call_requires(hash, (p, v)),
	ensures
		sorted(out@), out.len() == proxy_count * VNODES_PER_PROXY,
		forall|i: int| 0 <= i < out.len() ==> (#[trigger] out@[i]).1 < proxy_count,
		exists|rows: Seq<Node>| #[trigger] rows.to_multiset() == out@.to_multiset()
			&& rows.len() == out.len() && in_generation_order(rows, hash),
))]
pub(super) fn build<F: Fn(usize, u32) -> u64>(proxy_count: usize, hash: F) -> Vec<Node> {
	let mut ring = Vec::with_capacity(proxy_count.saturating_mul(VNODES_PER_PROXY as usize));
	#[cfg_attr(verus_only, verus_spec(owners =>
		invariant ring.len() == owners.index() * VNODES_PER_PROXY, in_generation_order(ring@, hash),
			forall|p: usize, v: u32| p < proxy_count && v < VNODES_PER_PROXY ==> #[trigger] call_requires(hash, (p, v)),
	))]
	for index in 0..proxy_count {
		#[cfg_attr(verus_only, verus_spec(nodes =>
			invariant index < proxy_count, ring.len() == index * VNODES_PER_PROXY + nodes.index(),
				in_generation_order(ring@, hash),
				forall|v: u32| v < VNODES_PER_PROXY ==> #[trigger] call_requires(hash, (index, v)),
		))]
		for vnode in 0..VNODES_PER_PROXY {
			#[rustfmt::skip]
			/* The callback preserves the order of the two inputs to DefaultHasher.
			 * Origin Rust: let mut hasher = DefaultHasher::new(); index.hash(&mut hasher);
			 * vnode.hash(&mut hasher); ring.push((hasher.finish(), index));
			 */
			ring.push((hash(index, vnode), index));
		}
	}
	#[cfg(verus_only)]
	proof_decl! { let ghost rows = ring@; }
	#[cfg(verus_only)]
	proof! { broadcast use group_laws_cmp; assert(obeys_cmp::<Node>()); }
	ring.sort_unstable();
	#[cfg(verus_only)]
	proof! {
		broadcast use group_laws_cmp;
		assert(sorted(ring@));
		assert forall|i: int| 0 <= i < ring.len() implies (#[trigger] ring@[i]).1 < proxy_count by {
			let node = ring@[i];
			assert(ring@.contains(node));
			to_multiset_contains(ring@, node);
			to_multiset_contains(rows, node);
			let k = choose|k: int| 0 <= k < rows.len() && #[trigger] rows[k] == node;
		}
		assert(rows.to_multiset() == ring@.to_multiset());
	}
	ring
}

#[cfg_attr(verus_only, verus_spec(start =>
	requires ring.len() > 0, sorted(ring@),
	ensures start < ring.len(), start == origin(ring@, hash),
))]
fn start_index(ring: &[Node], hash: u64) -> usize {
	let mut lo: usize = 0;
	let mut hi = ring.len();
	#[cfg_attr(verus_only, verus_spec(
		invariant
			lo <= hi <= ring.len(), sorted(ring@),
			forall|i: int| 0 <= i < lo ==> (#[trigger] ring@[i]).0 < hash,
			forall|i: int| hi <= i < ring.len() ==> (#[trigger] ring@[i]).0 >= hash,
		decreases hi - lo,
	))]
	while lo < hi {
		let mid = lo + (hi - lo) / 2;
		if ring[mid].0 < hash {
			lo = mid + 1;
		} else {
			hi = mid;
		}
	}
	#[cfg(verus_only)]
	proof! {
		assert(partition(ring@, hash, lo as int));
		let cut = choose|c: int| partition(ring@, hash, c);
		if cut < lo { assert(ring@[cut].0 < hash); }
		if cut > lo { assert(ring@[lo as int].0 >= hash); }
	}
	if lo == ring.len() { 0 } else { lo }
}

#[cfg_attr(verus_only, verus_spec(choice =>
	requires
		ring.len() > 0, sorted(ring@),
		forall|i: int| 0 <= i < ring.len() ==> call_requires(alive, ((#[trigger] ring@[i]).1,)),
	ensures
		choice.valid(ring@, origin(ring@, hash)),
		forall|k: int| 0 <= k < choice.observations().len() ==> call_ensures(alive,
			(owner(ring@, origin(ring@, hash), k),), #[trigger] choice.observations()[k]),
))]
pub(super) fn select<F: Fn(usize) -> bool>(ring: &[Node], hash: u64, alive: F) -> Selection {
	let start = start_index(ring, hash);
	let mut index = start;
	let mut offset: usize = 0;
	#[cfg(verus_only)]
	proof_decl! { let ghost mut reads = Seq::<bool>::empty(); }
	#[cfg_attr(verus_only, verus_spec(
		invariant
			start < ring.len(), start == origin(ring@, hash), offset <= ring.len(),
			index == position(ring@.len(), start as int, offset as int),
			reads.len() == offset,
			forall|k: int| 0 <= k < offset ==> !(#[trigger] reads[k]),
			forall|k: int| 0 <= k < offset ==> call_ensures(alive, (owner(ring@, start as int, k),), #[trigger] reads[k]),
			forall|i: int| 0 <= i < ring.len() ==> call_requires(alive, ((#[trigger] ring@[i]).1,)),
		decreases ring.len() - offset,
	))]
	while offset < ring.len() {
		let proxy = ring[index].1;
		let healthy = alive(proxy);
		#[cfg(verus_only)]
		proof! { reads = reads.push(healthy); }
		if healthy {
			return Selection {
				proxy,
				fallback: false,
				_observations: verus_exec_expr!(Ghost(reads)),
			};
		}
		offset += 1;
		index = if index + 1 == ring.len() { 0 } else { index + 1 };
	}
	Selection {
		proxy: ring[start].1,
		fallback: true,
		_observations: verus_exec_expr!(Ghost(reads)),
	}
}

#[cfg(verus_only)]
verus! {

pub(super) open spec fn in_generation_order<F: Fn(usize, u32) -> u64>(rows: Seq<Node>, hash: F) -> bool {
	forall|k: int| 0 <= k < rows.len() ==> {
		let node = #[trigger] rows[k];
		&&& node.1 == k / (VNODES_PER_PROXY as int)
		&&& call_ensures(hash, (node.1, (k % (VNODES_PER_PROXY as int)) as u32), node.0)
	}
}

pub(super) closed spec fn sorted(ring: Seq<Node>) -> bool {
	forall|i: int, j: int| 0 <= i < j < ring.len() ==> (#[trigger] ring[i]).0 <= (#[trigger] ring[j]).0
}

spec fn partition(ring: Seq<Node>, hash: u64, cut: int) -> bool {
	&&& 0 <= cut <= ring.len()
	&&& forall|i: int| 0 <= i < cut ==> (#[trigger] ring[i]).0 < hash
	&&& forall|i: int| cut <= i < ring.len() ==> (#[trigger] ring[i]).0 >= hash
}

pub(super) closed spec fn origin(ring: Seq<Node>, hash: u64) -> int {
	let cut = choose|c: int| partition(ring, hash, c);
	if cut == ring.len() { 0 } else { cut }
}

spec fn position(len: nat, start: int, offset: int) -> int {
	if start + offset < len { start + offset } else { start + offset - len }
}

spec fn offset_of(len: nat, start: int, index: int) -> int {
	if index >= start { index - start } else { len - start + index }
}

pub(super) closed spec fn owner(ring: Seq<Node>, start: int, offset: int) -> usize {
	ring[position(ring.len(), start, offset)].1
}

impl Selection {
	pub(super) closed spec fn observations(self) -> Seq<bool> { self._observations@ }

	spec fn misses(self) -> int {
		if self.fallback { self.observations().len() as int } else { self.observations().len() - 1 }
	}

	pub(super) closed spec fn valid(self, ring: Seq<Node>, start: int) -> bool {
		&&& 0 < self.observations().len() <= ring.len()
		&&& forall|k: int| 0 <= k < self.observations().len() ==> {
			let index = #[trigger] position(ring.len(), start, k);
			0 <= index < ring.len() && offset_of(ring.len(), start, index) == k
		}
		&&& forall|k: int| 0 <= k < self.misses() ==> !(#[trigger] self.observations()[k])
		&&& if self.fallback {
			&&& self.observations().len() == ring.len()
			&&& self.proxy == owner(ring, start, 0)
			&&& forall|index: int| 0 <= index < ring.len() ==> {
				let k = #[trigger] offset_of(ring.len(), start, index);
				0 <= k < self.observations().len() && position(ring.len(), start, k) == index
			}
		} else {
			self.observations().last() && self.proxy == owner(ring, start, self.misses())
		}
	}

	spec fn agrees(self, ring: Seq<Node>, start: int, alive: spec_fn(usize) -> bool) -> bool {
		forall|k: int| 0 <= k < self.observations().len() ==> (#[trigger] self.observations()[k]) == alive(owner(ring, start, k))
	}
}

proof fn single_failure(ring: Seq<Node>, hash: u64, before: Selection, after: Selection,
	alive: spec_fn(usize) -> bool, failed: usize)
	requires
		ring.len() > 0, sorted(ring), alive(failed),
		before.valid(ring, origin(ring, hash)), after.valid(ring, origin(ring, hash)),
		before.agrees(ring, origin(ring, hash), alive),
		after.agrees(ring, origin(ring, hash), |proxy: usize| proxy != failed && alive(proxy)),
	ensures before.proxy != after.proxy ==> before.proxy == failed,
{
	let a = before.misses();
	let b = after.misses();
	if a < b {
		assert(before.observations()[a] && !after.observations()[a]);
	} else if b < a {
		assert(after.observations()[b] && !before.observations()[b]);
	}
}

} // verus!
