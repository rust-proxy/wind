use std::{fmt::Write, hint::black_box};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use wind_acl::{Ruleset, compile};
use wind_core::{
	RouteAction,
	rule::{MatchContext, Rule},
};

fn port_map(c: &mut Criterion) {
	let mut config = String::new();
	for port in 8000..8064 {
		let outbound = if port % 2 == 0 { "even" } else { "odd" };
		writeln!(config, "DST-PORT,{port},{outbound}").unwrap();
	}
	let rules = Rule::parse_rules(&config).into_iter().collect::<Result<Vec<_>, _>>().unwrap();
	let input = Ruleset::from_rules(rules, "fallback");
	let compiled = compile(input.clone());
	assert_eq!(compiled.maps.len(), 1);
	assert_eq!(compiled.maps[0].entries.len(), 64);

	c.bench_function("acl/compile/64_disjoint_ports", |b| {
		b.iter_batched(|| input.clone(), compile, BatchSize::SmallInput)
	});
	for (case, port, expected) in [
		("first_hit", 8000, "even"),
		("last_hit", 8063, "odd"),
		("miss", 9000, "fallback"),
	] {
		let ctx = MatchContext {
			dst_port: Some(port),
			..Default::default()
		};
		assert!(matches!(compiled.route(&ctx), RouteAction::Forward(ref name) if name == expected));
		c.bench_function(&format!("acl/route/port_map/{case}"), |b| {
			b.iter(|| compiled.route(black_box(&ctx)))
		});
	}
}

criterion_group!(benches, port_map);
criterion_main!(benches);
