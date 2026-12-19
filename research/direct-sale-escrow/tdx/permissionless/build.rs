use std::{env, path::PathBuf};

fn main() {
    assert!(env::var_os("RISC0_SKIP_BUILD").is_none());
    let project = env::current_dir().unwrap();
    // risc0-build clears CARGO_* for the guest, so its registry is HOME/.cargo
    // even if a different CARGO_HOME is configured for the host.
    let home = PathBuf::from(env::var_os("HOME").unwrap()).join(".cargo");
    println!("cargo:rerun-if-changed=remap-guest.sh");
    println!("cargo:rerun-if-changed=guest");
    // The RISC-V target must never inherit the host clippy driver.
    env::remove_var("RUSTC_WORKSPACE_WRAPPER");
    env::set_var("RUSTC_WRAPPER", project.join("remap-guest.sh"));
    env::set_var("TDX_CARGO_HOME", home);
    env::set_var("TDX_PROJECT", project);
    env::set_var("RISC0_BUILD_LOCKED", "1");
    risc0_build::embed_methods();
}
