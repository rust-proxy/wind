//! Run the actual CLI against a socket held by the test process.

use std::{
	fs,
	net::TcpListener,
	process::Stdio,
	time::{Duration, Instant},
};

mod common;

#[test]
fn occupied_port_exits_nonzero_without_waiting_for_a_signal() -> std::io::Result<()> {
	let listener = TcpListener::bind("127.0.0.1:0")?;
	let addr = listener.local_addr()?;
	let dir = std::env::temp_dir().join(format!("wind-bind-{}-{}", std::process::id(), addr.port()));
	fs::create_dir(&dir)?;
	for (kind, extra) in [("socks", ""), ("tunnel", "network: tcp\n    remote_addr: 127.0.0.1:9")] {
		let config = format!(
			r#"inbounds:
  - type: {kind}
    tag: blocked-{kind}
    listen_addr: {addr}
    {extra}
outbounds:
  - type: socks
    tag: upstream
    server_addr: 127.0.0.1:9
"#
		);
		fs::write(dir.join("local.yaml"), config)?;
		let mut command = common::wind_command();
		for (key, _) in std::env::vars_os() {
			if key.to_string_lossy().to_ascii_uppercase().starts_with("WIND_") {
				command.env_remove(key);
			}
		}
		let mut child = command
			.args(["-c", "local.yaml"])
			.current_dir(&dir)
			.stdout(Stdio::null())
			.stderr(Stdio::piped())
			.spawn()?;
		let start = Instant::now();
		while child.try_wait()?.is_none() {
			if start.elapsed() >= Duration::from_secs(5) {
				child.kill()?;
				child.wait()?;
				panic!("{kind} kept running after a bind error");
			}
			std::thread::sleep(Duration::from_millis(10));
		}
		let output = child.wait_with_output()?;
		let message = String::from_utf8_lossy(&output.stderr);
		assert_eq!(output.status.code(), Some(1), "{message}");
		assert!(
			message.contains(&format!("inbound 'blocked-{kind}' failed to start")),
			"{message}"
		);
		assert!(message.contains(&addr.to_string()), "{message}");
	}
	fs::remove_file(dir.join("local.yaml"))?;
	fs::remove_dir(dir)
}
