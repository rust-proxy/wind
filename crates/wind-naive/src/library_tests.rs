use std::{env, fs, path::Path, process::Command};

use super::{CRONET_SEARCH_PATHS, load_cronet};

fn library_name() -> &'static str {
	Path::new(CRONET_SEARCH_PATHS[0]).file_name().unwrap().to_str().unwrap()
}

#[test]
#[ignore = "requires WIND_NAIVE_CRONET_LIB pointing to a compatible shared library"]
fn process_library_conflicts() {
	if libcronet::sys::STATIC_LINKED {
		return;
	}
	// Each scenario needs a fresh process because the native handle lives
	// forever.
	if let Ok(scenario) = env::var("WIND_TEST_LIBRARY_SCENARIO") {
		tracing_subscriber::fmt().with_ansi(false).without_time().init();
		let active = env::current_dir().unwrap().join("active").join(library_name());
		let other = env::current_dir().unwrap().join("other").join(library_name());
		// Even with a real library in the working directory, in the loader
		// path and beside the executable, an invalid selection must fail.
		let missing = env::current_dir().unwrap().join("missing").join(library_name());
		assert!(load_cronet(Some(missing.to_str().unwrap().to_owned())).is_err());
		assert!(load_cronet(Some(format!("./{}", library_name()))).is_err());
		assert!(libcronet::sys::loaded_library_path().is_none());
		if scenario == "concurrent" {
			let barrier = std::sync::Barrier::new(2);
			std::thread::scope(|scope| {
				for path in [&active, &other] {
					let barrier = &barrier;
					scope.spawn(move || {
						barrier.wait();
						load_cronet(Some(path.to_str().unwrap().to_owned())).unwrap();
					});
				}
			});
			let actual = libcronet::sys::loaded_library_path().unwrap();
			assert!([active, other].iter().any(|p| p.canonicalize().unwrap() == actual));
			return;
		}
		let first = (scenario == "reload").then(|| active.to_str().unwrap().to_owned());
		load_cronet(first).unwrap();
		let actual = libcronet::sys::loaded_library_path().unwrap();
		assert_eq!(actual, active.canonicalize().unwrap());

		let hard_link = Path::new("aliases").join(library_name());
		for alias in [
			active.to_str().unwrap(),
			"active",
			library_name(),
			hard_link.to_str().unwrap(),
		] {
			assert!(libcronet::sys::conflicting_library(Path::new(alias)).is_none());
			load_cronet(Some(alias.to_owned())).unwrap();
		}
		assert_eq!(libcronet::sys::conflicting_library(&other), Some(actual));
		for _ in 0..2 {
			load_cronet(Some(other.to_str().unwrap().to_owned())).unwrap();
		}
		assert_eq!(libcronet::sys::loaded_library_path(), Some(actual));
		return;
	}

	let fixture = tempfile::tempdir().unwrap();
	let active = fixture.path().join("active");
	let other = fixture.path().join("other");
	fs::create_dir(&active).unwrap();
	fs::create_dir(&other).unwrap();
	let library = env::var_os("WIND_NAIVE_CRONET_LIB").unwrap();
	for dir in [&active, &other] {
		fs::copy(&library, dir.join(library_name())).unwrap();
	}
	fs::hard_link(active.join(library_name()), fixture.path().join(library_name())).unwrap();
	let aliases = fixture.path().join("aliases");
	fs::create_dir(&aliases).unwrap();
	fs::hard_link(active.join(library_name()), aliases.join(library_name())).unwrap();
	let exe = active.join(env::current_exe().unwrap().file_name().unwrap());
	fs::copy(env::current_exe().unwrap(), &exe).unwrap();
	for scenario in ["default", "reload", "concurrent"] {
		if scenario == "default" && (cfg!(feature = "download") || !cfg!(windows)) {
			// Only the Windows default searches next to this test executable.
			continue;
		}
		let output = Command::new(&exe)
			.args([
				"--exact",
				"library_tests::process_library_conflicts",
				"--ignored",
				"--nocapture",
			])
			.current_dir(fixture.path())
			.env("WIND_TEST_LIBRARY_SCENARIO", scenario)
			.env("LD_LIBRARY_PATH", &active)
			.env("DYLD_LIBRARY_PATH", &active)
			.output()
			.unwrap();
		let log = String::from_utf8_lossy(&output.stdout);
		assert!(
			output.status.success(),
			"{scenario}: {log} {}",
			String::from_utf8_lossy(&output.stderr)
		);
		let warnings: Vec<_> = log.lines().filter(|line| line.contains("Restart the process")).collect();
		assert_eq!(warnings.len(), 1, "{scenario}: {log}");
		assert!(warnings[0].contains("other") && warnings[0].contains("active"));
		if scenario != "concurrent" {
			assert!(warnings[0].contains(active.join(library_name()).canonicalize().unwrap().to_string_lossy().as_ref()));
		}
	}
}
