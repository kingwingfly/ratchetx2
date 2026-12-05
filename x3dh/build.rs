fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=build.rs");
    #[cfg(any(feature = "prost", feature = "prost-protoc"))]
    {
        println!("cargo:rerun-if-changed=proto");
        let mut config = prost_build::Config::new();
        // Local prekey protobuf messages hold secret ML-KEM-1024 seeds: zeroize on drop and write
        // secret-redacting `Debug` implementations by hand.
        config
            .type_attribute(
                ".",
                "#[derive(::zeroize::Zeroize, ::zeroize::ZeroizeOnDrop)]",
            )
            .skip_debug(["."])
            // The outer state message enforces its byte budget, including when embedded.
            .extern_path(".x3dh.v3.LocalPrekeys", "crate::proto::LocalPrekeys");
        #[cfg(feature = "protox")]
        config.compile_fds(protox::compile(["proto/x3dh.proto"], ["proto"])?)?;
        #[cfg(not(feature = "protox"))]
        config.compile_protos(&["proto/x3dh.proto"], &["proto"])?;
    }
    Ok(())
}
