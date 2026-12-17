const PROTOS: [&str; 5] = [
    "proto/attachment.proto",
    "proto/content.proto",
    "proto/handshake_v3.proto",
    "proto/mailbox_v3.proto",
    "proto/notify_v3.proto",
];
const INCLUDES: [&str; 2] = ["proto", "../party/proto"];
const SERDE: &str =
    r#"#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]"#;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=../party/proto");

    let mut config = prost_build::Config::new();
    config
        // A message's content stays in `Vec`s, as its clients take its files.
        .bytes([".attachment", ".handshake", ".mailbox", ".notify"])
        .extern_path(".party.v3", "::party::proto")
        // Messages holding secret keys or tokens redact them in hand-written `Debug` impls.
        .skip_debug([
            ".content.v1.AttachmentPointer",
            ".content.v1.CallSignal",
            ".content.v1.CallOffer",
            ".content.v1.CallAnswer",
            ".content.v1.CallIceCandidate",
            ".content.v1.CallIce",
            ".content.v1.CallRekeyOffer",
            ".content.v1.CallRekeyAnswer",
            ".content.v1.CallRenegotiate",
            ".attachment.v1.StartUploadResponse",
            ".attachment.v1.PutChunkRequest",
            ".attachment.v1.DeleteAttachmentRequest",
            ".handshake.v3.PublishV3Request",
            ".mailbox.v3.PushV3Request",
        ])
        .message_attribute(
            ".content.v1.AttachmentPointer",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.File",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.Hello",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.Contact",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallSignal",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .enum_attribute(
            ".content.v1.CallSignal.payload",
            "#[derive(::zeroize::Zeroize)]",
        )
        .message_attribute(
            ".content.v1.CallOffer",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallAnswer",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallIceCandidate",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallIce",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(".content.v1.CallRinging", "#[derive(::zeroize::Zeroize)]")
        .message_attribute(".content.v1.CallReject", "#[derive(::zeroize::Zeroize)]")
        .message_attribute(".content.v1.CallHangup", "#[derive(::zeroize::Zeroize)]")
        .message_attribute(
            ".content.v1.CallRekeyOffer",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallRekeyAnswer",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallRenegotiate",
            "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
        )
        .message_attribute(
            ".content.v1.CallMediaState",
            "#[derive(::zeroize::Zeroize)]",
        )
        .type_attribute(".", SERDE);
    #[cfg(feature = "protox")]
    config.compile_fds(protox::compile(PROTOS, INCLUDES)?)?;
    #[cfg(not(feature = "protox"))]
    config.compile_protos(&PROTOS, &INCLUDES)?;
    Ok(())
}
