fn main() {
    // The target triple picks this Agent's binary for an Agent update (sent in Hello).
    println!(
        "cargo:rustc-env=VALANCERMM_TARGET={}",
        std::env::var("TARGET").expect("cargo sets TARGET")
    );
}
