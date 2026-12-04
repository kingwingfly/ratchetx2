fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(all(feature = "protox", not(feature = "prost")))]
    use protox as _;
    // With `prost`, generate the v3 state persistence messages (`session.v3`).
    #[cfg(feature = "prost")]
    {
        let protos = ["proto/session.proto"];
        let includes = [
            "proto",
            "../party/proto",
            "../ratchetx2/proto",
            "../x3dh/proto",
        ];
        for include in includes {
            println!("cargo:rerun-if-changed={include}");
        }
        let mut config = prost_build::Config::new();
        config
            .extern_path(".party.v3", "::party::proto")
            .extern_path(".ratchetx2.v3", "::ratchetx2::proto")
            .extern_path(".x3dh.v3", "::x3dh::proto")
            // Every persisted v3 state message holds key material or heap byte buffers:
            // zeroize on drop, use `Vec<u8>` (never `Bytes`, which cannot be zeroized), and
            // provide hand-written secret-redacting `Debug` implementations in `src/proto.rs`.
            .message_attribute(
                ".session.v3.DelegationCert",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .message_attribute(
                ".session.v3.PeerCertPin",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .message_attribute(
                ".session.v3.ManifestDigestSpk",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .message_attribute(
                ".session.v3.ClientState",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .message_attribute(
                ".session.v3.EarlierSession",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .message_attribute(
                ".session.v3.PendingGrant",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .message_attribute(
                ".session.v3.SessionState",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .skip_debug(["."]);
        #[cfg(feature = "protox")]
        config.compile_fds(protox::compile(protos, includes)?)?;
        #[cfg(not(feature = "protox"))]
        config.compile_protos(&protos, &includes)?;
    }
    Ok(())
}
