const SERDE: &str =
    r#"#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]"#;
/// The wire message format, from `proto/party.proto` (`party.v3`).
const WIRE: [&str; 2] = [".party.v3.EncryptedMessage", ".party.v3.Header"];
/// The party's secret-holding state messages, from `proto/party_state.proto`, with `prost`.
const STATE: [&str; 3] = [
    ".party.v3.Party",
    ".party.v3.SkippedChain",
    ".party.v3.MessageKey",
];

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    let mut protos = vec!["proto/party.proto"];
    let mut includes = vec!["proto"];
    let mut config = prost_build::Config::new();
    // EncryptedMessage enforces the encrypted-header budget in prost::Message::merge_field.
    config.extern_path(".party.v3.EncryptedMessage", "crate::EncryptedMessage");
    config.bytes(WIRE);
    // The party's state has its own validated serde impl, on `Party`.
    for message in WIRE {
        config.type_attribute(message, SERDE).type_attribute(
            message,
            r#"#[cfg_attr(feature = "serde", serde(deny_unknown_fields))]"#,
        );
    }
    if cfg!(feature = "prost") {
        protos.push("proto/party_state.proto");
        includes.push("../ratchetx2/proto");
        // State messages hold keys: zeroized on drop, so no `Bytes` (which cannot be zeroized),
        // and their `Debug` is written by hand without leaking key material.
        config
            .extern_path(".ratchetx2.v3", "::ratchetx2::proto")
            .skip_debug(STATE);
        for message in STATE {
            config.type_attribute(
                message,
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            );
        }
        // `EvictedRange` holds only public u32 counters (and prost derives `Copy` for it),
        // so derive `Zeroize` without `ZeroizeOnDrop`.
        config.type_attribute(".party.v3.EvictedRange", "#[derive(::zeroize::Zeroize)]");
        println!("cargo:rerun-if-changed=../ratchetx2/proto");
    }
    #[cfg(feature = "protox")]
    config.compile_fds(protox::compile(&protos, &includes)?)?;
    #[cfg(not(feature = "protox"))]
    config.compile_protos(&protos, &includes)?;
    println!("cargo:rerun-if-changed=proto");
    Ok(())
}
