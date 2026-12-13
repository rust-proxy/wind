//! Turn port chains into balanced decision trees using the existing v4
//! instructions. Even a reader without import features can execute the index.
use super::{Compiler, Exits, Junction, Result, Test};
use crate::program::{FIRST_STEP, HIT};

impl Compiler {
	pub(super) fn index_ports(&mut self) -> Result<()> {
		if !self
			.steps
			.windows(2)
			.any(|pair| pair.iter().all(|s| matches!(s.test, Test::Port { .. })))
		{
			return Ok(());
		}

		// A branch outside a run may enter its middle (e.g. (A && B) || C).
		// Never combine across such an entry. Once an instruction has been
		// emitted its reference count can be reused for the relocated address.
		let mut positions = vec![0u32; self.steps.len() + FIRST_STEP];
		for step in &self.steps {
			for target in [step.hit, step.miss] {
				if target as usize >= FIRST_STEP {
					positions[target as usize] += 1;
				}
			}
		}
		positions[HIT as usize] = HIT;
		let mut input = std::mem::take(&mut self.steps).into_iter().peekable();
		let mut pc = FIRST_STEP - 1;
		while let Some(step) = input.next() {
			pc += 1;
			let exits = Exits {
				hit: positions[step.hit as usize],
				miss: positions[step.miss as usize],
			};
			let Test::Port { source, start, end } = step.test else {
				positions[pc] = self.emit(step.test, exits, step.resolve)?;
				continue;
			};
			let mut ranges = [Vec::new(), Vec::new()];
			let mut junction = None;
			while positions[pc] == 1
				&& let Some(next) = input.peek()
				&& let Test::Port { source, start, end } = next.test
			{
				let next_junction = if next.hit as usize == pc && next.miss == step.miss {
					Junction::All
				} else if next.miss as usize == pc && next.hit == step.hit {
					Junction::Any
				} else {
					break;
				};
				if junction.is_some_and(|kind| kind != next_junction) {
					break;
				}
				junction = Some(next_junction);
				ranges[source as usize].push((u32::from(start), u32::from(end)));
				input.next();
				pc += 1;
			}
			positions[pc] = if let Some(junction) = junction {
				ranges[source as usize].push((u32::from(start), u32::from(end)));
				self.port_group(ranges, junction, exits)?
			} else {
				self.emit(step.test, exits, false)?
			};
		}
		Ok(())
	}

	// Pure tests with the same exits can be grouped by endpoint even when
	// source and destination alternate. Each side needs at most one lookup.
	fn port_group(&mut self, ranges: [Vec<(u32, u32)>; 2], junction: Junction, mut exits: Exits) -> Result<u32> {
		for (source, intervals) in [false, true].into_iter().zip(ranges) {
			if intervals.is_empty() {
				continue;
			}
			if junction == Junction::All {
				let (lo, hi) = intervals
					.into_iter()
					.fold((0, u16::MAX), |(lo, hi), (a, b)| (lo.max(a as u16), hi.min(b as u16)));
				if lo > hi {
					// An empty intersection still needs an entry instruction.
					return self.emit(
						Test::Always,
						Exits {
							hit: exits.miss,
							..exits
						},
						false,
					);
				}
				exits.hit = self.emit(
					Test::Port {
						source,
						start: lo,
						end: hi,
					},
					exits,
					false,
				)?;
			} else {
				exits.miss = self.port_tree(source, &crate::ranges::v4::merge(intervals), exits)?;
			}
		}
		Ok(*exits.continuation(junction))
	}

	fn port_tree(&mut self, source: bool, ranges: &[(u32, u32)], mut exits: Exits) -> Result<u32> {
		// Bound linear work at the leaves and avoid a split per interval.
		// Missing ports always take the right branch and miss at the leaf.
		if ranges.len() <= 4 {
			for &(lo, hi) in ranges.iter().rev() {
				exits.miss = self.emit(
					Test::Port {
						source,
						start: lo as u16,
						end: hi as u16,
					},
					exits,
					false,
				)?;
			}
			return Ok(exits.miss);
		}
		let (left, right) = ranges.split_at(ranges.len() / 2);
		let hit = self.port_tree(source, left, exits)?;
		let miss = self.port_tree(source, right, exits)?;
		self.emit(
			Test::Port {
				source,
				start: 0,
				end: (right[0].0 - 1) as u16,
			},
			Exits { hit, miss },
			false,
		)
	}
}

#[cfg(test)]
mod tests {
	use super::{
		super::{Expr, Program, compile},
		Test,
	};

	fn port(start: u16, end: u16) -> Expr {
		Expr::Port {
			source: false,
			start,
			end,
		}
	}

	fn depth(program: &Program) -> usize {
		let mut depth = vec![0, 0];
		for step in &program.steps {
			depth.push(1 + depth[step.hit as usize].max(depth[step.miss as usize]));
		}
		*depth.last().unwrap()
	}

	#[test]
	fn sparse_ports_have_logarithmic_depth() {
		let rules = (0..=u16::MAX).rev().step_by(2).map(|p| port(p, p)).collect();
		let program = compile(Expr::Any(rules)).unwrap();
		assert!(depth(&program) <= 17);
	}

	#[test]
	fn alternating_endpoints_need_at_most_two_searches() {
		let rules = (0..=u16::MAX)
			.map(|p| Expr::Port {
				source: p % 2 == 0,
				start: p,
				end: p,
			})
			.collect();
		let program = compile(Expr::Any(rules)).unwrap();
		assert!(depth(&program) <= 34);
	}

	#[test]
	fn port_unions_and_intersections_collapse_to_one_test() {
		let union = compile(Expr::Any(vec![port(100, 500), port(0, 99), port(250, u16::MAX)])).unwrap();
		assert_eq!(union.steps.len(), 1);
		assert!(matches!(
			union.steps[0].test,
			Test::Port {
				start: 0,
				end: u16::MAX,
				..
			}
		));
		let intersection = compile(Expr::All(vec![port(50, 100), port(100, u16::MAX)])).unwrap();
		assert_eq!(intersection.steps.len(), 1);
		assert!(matches!(
			intersection.steps[0].test,
			Test::Port {
				start: 100,
				end: 100,
				..
			}
		));
		let empty = compile(Expr::All(vec![port(50, 99), port(100, u16::MAX)])).unwrap();
		assert_eq!(empty.steps.len(), 1);
		assert_eq!((empty.steps[0].hit, empty.steps[0].miss), (0, 0));
	}
}
