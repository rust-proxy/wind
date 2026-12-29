//! Loading uses real .dat files. The separate query benchmark is fully offline.

use std::{fs, hint::black_box, io::Read, path::Path};

use criterion::{Criterion, criterion_group, criterion_main};
use wind_geodata::{GeoData, builder};

fn fixture(name: &str) -> Vec<u8> {
	let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(name);
	if path.exists() {
		return fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
	}

	eprintln!("downloading {name} …");
	let url = format!("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{name}");
	let agent: ureq::Agent = ureq::Agent::config_builder()
		.proxy(ureq::Proxy::try_from_env())
		.build()
		.into();
	let resp = agent.get(&url).call().expect("download failed");
	let mut body = Vec::new();
	resp.into_body().as_reader().read_to_end(&mut body).expect("read failed");
	fs::write(path, &body).expect("write failed");
	body
}

fn bench_load(c: &mut Criterion) {
	let geosite = fixture("geosite.dat");
	let geoip = fixture("geoip.dat");
	// Seed an isolated cache once. No download, cache creation or snapshot
	// file read belongs in the timed in-memory load.
	let dir = tempfile::tempdir().unwrap();
	let cache = dir.path().join("geodata.cache");
	drop(GeoData::build_and_open(&geosite, &geoip, &cache).unwrap());
	let snapshot = fs::read(&cache).unwrap();
	eprintln!("Snapshot size: {} bytes", snapshot.len());

	c.bench_function("build/from_dat", |b| {
		b.iter(|| builder::build_snapshot(black_box(&geosite), black_box(&geoip)).unwrap())
	});
	c.bench_function("memory/from_dat", |b| {
		b.iter(|| GeoData::from_bytes(black_box(&geosite), black_box(&geoip)).unwrap())
	});
	c.bench_function("memory/from_snapshot", |b| {
		b.iter(|| GeoData::from_snapshot_bytes(black_box(&snapshot)).unwrap())
	});
	c.bench_function("mmap/open", |b| b.iter(|| GeoData::open(black_box(&cache)).unwrap()));
	c.bench_function("cache/open_or_build/hit", |b| {
		b.iter(|| GeoData::open_or_build(black_box(&geosite), black_box(&geoip), black_box(&cache)).unwrap())
	});
	// Include first-use checksums and ordering checks on each fresh handle.
	c.bench_function("mmap/open_and_bind", |b| {
		b.iter(|| {
			let db = std::sync::Arc::new(GeoData::open(black_box(&cache)).unwrap());
			let ip = db.try_bind_geoip("CN").unwrap().expect("fixture needs GeoIP CN");
			let site = db.try_bind_geosite("GOOGLE").unwrap().expect("fixture needs GeoSite GOOGLE");
			black_box((ip, site))
		})
	});
}

criterion_group!(benches, bench_load);
criterion_main!(benches);
