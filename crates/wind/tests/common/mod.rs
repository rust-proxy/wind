use std::process::Command;

pub fn wind_command() -> Command {
	let exe = env!("CARGO_BIN_EXE_wind");
	// Cross wraps the test harness, but Command does not inherit Cargo's
	// runner. Its images expose a whitespace-separated runner command (e.g.
	// `/linux-runner aarch64`); use it for the child binary as well.
	match std::env::var("CROSS_TARGET_RUNNER") {
		Ok(runner) => {
			let mut parts = runner.split_whitespace();
			let mut command = Command::new(parts.next().expect("CROSS_TARGET_RUNNER must not be empty"));
			command.args(parts).arg(exe);
			command
		}
		Err(std::env::VarError::NotPresent) => Command::new(exe),
		Err(err) => panic!("invalid CROSS_TARGET_RUNNER: {err}"),
	}
}
