use embed_manifest::{embed_manifest, manifest::ExecutionLevel, new_manifest};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("Xynitra.Xngel").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("unable to embed the manifest");
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("assets/xngel.ico").set("ProductName", "Xngel").set("FileDescription", "Xngel").set("CompanyName", "Xynitra");
        resource.compile().expect("unable to embed the icon");
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=locales");
    println!("cargo:rerun-if-changed=assets/xngel.ico");
}
