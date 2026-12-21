fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    println!("cargo:rerun-if-changed=assets/ja-optimizer.ico");
    println!("cargo:rerun-if-changed=assets/windows-app.manifest");

    let mut res = winres::WindowsResource::new();
    res.set_icon("assets/ja-optimizer.ico");
    res.set_manifest_file("assets/windows-app.manifest");
    res.set_language(0x0409);
    res.set("CompanyName", "Fulcrum007");
    res.set("ProductName", "JA Performance Suite");
    res.set(
        "FileDescription",
        "JA Performance Suite - Auto-Pilot Windows performance governor",
    );
    res.set("OriginalFilename", "ja-optimizer.exe");
    res.set("LegalCopyright", "Copyright (C) 2026 Fulcrum007");
    res.compile().expect("compile Windows resources");
}
