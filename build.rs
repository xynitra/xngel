use embed_manifest::{embed_manifest, manifest::ExecutionLevel, new_manifest};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("Xynitra.Xngel").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("unable to embed the manifest");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
