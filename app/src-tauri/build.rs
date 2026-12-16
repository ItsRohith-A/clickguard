use std::path::Path;

fn main() {
    // `generate_context!` embeds app/dist and fails to compile if it is missing. The folder is
    // built by `pnpm web:build` and git-ignored, so a fresh clone (or rust-analyzer, or a plain
    // `cargo build`) would not compile. Write a placeholder page that says how to build the UI;
    // the real build replaces it.
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../dist");
    let index = dist.join("index.html");
    if !index.exists() {
        let _ = std::fs::create_dir_all(&dist);
        let _ = std::fs::write(
            &index,
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>ClickGuard</title></head>\
             <body style=\"font-family:Segoe UI,sans-serif;background:#07090d;color:#e8edf5;padding:40px\">\
             <h1>UI not built</h1><p>Run <code>pnpm web:build</code> (or <code>pnpm tauri dev</code>) in the \
             repository root, then rebuild the app.</p></body></html>",
        );
    }
    println!("cargo:rerun-if-changed=../dist/index.html");
    tauri_build::build()
}
