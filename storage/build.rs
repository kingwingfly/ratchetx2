fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schemas = [
        "../protocol/proto/owner.proto",
        "../protocol/proto/initial.proto",
    ];
    let includes = ["../protocol/proto", "../party/proto"];
    for schema in schemas {
        println!("cargo:rerun-if-changed={schema}");
    }
    println!("cargo:rerun-if-changed=../party/proto/party.proto");
    let mut config = prost_build::Config::new();
    config.bytes(["."]).type_attribute(
        ".owner",
        r#"#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]"#,
    );
    config.compile_fds(protox::compile(schemas, includes)?)?;
    Ok(())
}
