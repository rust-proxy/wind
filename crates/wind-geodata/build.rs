use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
	const SCHEMA: &str = "src/snapshot.vest";
	println!("cargo::rerun-if-changed={SCHEMA}");
	#[rustfmt::skip]
	/* Vest exposes StaticByteLen only in spec mode. Feed the same declarations
	 * to the Rust layout macros so widths are also available after erasure.
	 * Origin Rust: let generated = vest::compile_file(SCHEMA)?;
	 */
	let schema = fs::read_to_string(SCHEMA)?;
	let generated = vest::compile(SCHEMA, schema.clone())?;
	let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("Cargo did not set OUT_DIR")?);
	fs::write(out.join("snapshot.rs"), format!("mod generated {{\n{generated}\n}}\n"))?;
	#[rustfmt::skip]
	/* Expose Vest field tokens for compile-time layout lookup.
	 * Origin Rust: <none; new executable code>
	 */
	fs::write(out.join("layout.rs"), format!("schema! {{\n{schema}\n}}\n"))?;
	Ok(())
}
