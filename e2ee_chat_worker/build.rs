fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        // `slh-dsa` 0.2's `Signature::try_from` / `HypertreeSig::try_from` places multiple ~50 KiB
        // `Signature`/`HypertreeSig` temporaries on the call stack in unoptimized `--dev` WASM
        // builds, exceeding wasm32's default 1 MiB stack inside nested async DO handlers. Raise
        // the cdylib stack size to 4 MiB (well within Cloudflare Workers' 128 MiB isolate limit).
        println!("cargo:rustc-link-arg-cdylib=-zstack-size=4194304");
    }
}
