use std::path::PathBuf;

fn main() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let csrc = manifest_dir.join("csrc");

    for file in [
        "coherence.h",
        "safety_kernel_atomics.h",
        "safety_kernel_contract.h",
        "zeno_params.h",
        "zeno_veto.h",
        "observador_primordial.h",
        "zeno_veto.c",
        "observador_primordial.c",
        "safety_kernel_session.c",
        "metatron_unitary_kernel.c",
    ] {
        println!("cargo:rerun-if-changed={}", csrc.join(file).display());
    }

    let mut build = cc::Build::new();
    build
        .include(&csrc)
        .define("ARKHE_BARE_METAL", None)
        .file(csrc.join("zeno_veto.c"))
        .file(csrc.join("observador_primordial.c"))
        .file(csrc.join("safety_kernel_session.c"))
        .file(csrc.join("metatron_unitary_kernel.c"))
        .flag_if_supported("-std=c11")
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra")
        .flag_if_supported("-fstack-protector-strong")
        .warnings(true);

    if std::env::var("OPT_LEVEL").unwrap_or_default() != "0" {
        build.define("_FORTIFY_SOURCE", Some("2"));
    }

    build.compile("arkhe_safety_kernels");

    println!("cargo:rustc-link-lib=m");
}
