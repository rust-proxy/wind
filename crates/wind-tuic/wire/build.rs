use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
	println!("cargo::rerun-if-changed=tuic.vest");
	let generated = vest::compile_file("tuic.vest")?;
	let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("Cargo did not set OUT_DIR")?);
	// Keep Vest's inner attributes and the checked constructors for its private
	// format parameters in the generated module.
	fs::write(
		out.join("tuic.rs"),
		format!("mod generated {{\n{generated}\ninclude!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/codec.rs\"));\n}}\n"),
	)?;
	Ok(())
}
