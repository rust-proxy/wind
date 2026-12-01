use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
	const SCHEMA: &str = "src/uot/wire.vest";
	println!("cargo::rerun-if-changed={SCHEMA}");
	let generated = vest::compile_file(SCHEMA)?;
	let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("Cargo did not set OUT_DIR")?);
	fs::write(
		out.join("uot.rs"),
		format!("mod generated {{\n{generated}\ninclude!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/uot/codec.rs\"));\n}}\n"),
	)?;
	Ok(())
}
