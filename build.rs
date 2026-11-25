use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        println!("cargo:rustc-link-arg=/MANIFEST:NO");
    }

    build_app_icon();
    rasterize_flags();
}

fn build_app_icon() {
    println!("cargo:rerun-if-changed=assets/icon.png");
    println!("cargo:rerun-if-changed=netpulse.manifest");
    let png_path = Path::new("assets/icon.png");
    let ico_path = Path::new("assets/icon.ico");

    if png_path.exists() {
        if let Ok(img) = image::open(png_path) {
            let mut icon_dir = ico::IconDir::new(ico::ResourceType::Icon);
            for size in [16u32, 32, 48, 256] {
                let resized = img
                    .resize_exact(size, size, image::imageops::FilterType::Lanczos3)
                    .to_rgba8();
                let icon_img = ico::IconImage::from_rgba_data(size, size, resized.into_raw());
                if let Ok(entry) = ico::IconDirEntry::encode(&icon_img) {
                    icon_dir.add_entry(entry);
                }
            }
            if let Ok(file) = fs::File::create(ico_path) {
                let _ = icon_dir.write(file);
            }
        }
    }

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winres::WindowsResource::new();
        res.set("CompanyName", "F0rS3c");
        res.set("ProductName", "NetPulse");
        res.set("FileDescription", "NetPulse — Network Watcher & PC Optimizer");
        res.set("LegalCopyright", "Copyright © 2026 F0rS3c");
        if ico_path.exists() {
            res.set_icon("assets/icon.ico");
        }
        if Path::new("netpulse.manifest").exists() {
            res.set_manifest_file("netpulse.manifest");
        }
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres resource embed failed: {}", e);
        }
    }
}

fn rasterize_flags() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let flags_out = out_dir.join("flags_png");
    let _ = fs::create_dir_all(&flags_out);

    let flags_src = Path::new("ui/flags");
    println!("cargo:rerun-if-changed=ui/flags");

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    if let Ok(dir) = fs::read_dir(flags_src) {
        for entry in dir.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("svg") {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    let code = stem.to_ascii_lowercase();
                    let out_png = flags_out.join(format!("{}.png", code));
                    if !out_png.exists() {
                        if let Ok(svg_data) = fs::read(&path) {
                            if let Some(png_bytes) = render_svg_to_png(&svg_data, 20, 15) {
                                let _ = fs::write(&out_png, png_bytes);
                            }
                        }
                    }
                    if out_png.exists() {
                        entries.push((code, out_png));
                    }
                }
            }
        }
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut generated = String::from("pub fn get_flag_png(code: &str) -> Option<&'static [u8]> {\n    match code.to_ascii_lowercase().as_str() {\n");
    for (code, png_path) in entries {
        let escaped = png_path.to_string_lossy().replace('\\', "\\\\");
        generated.push_str(&format!(
            "        \"{}\" => Some(include_bytes!(\"{}\")),\n",
            code, escaped
        ));
    }
    generated.push_str("        _ => None,\n    }\n}\n");

    let _ = fs::write(out_dir.join("flags_embedded.rs"), generated);
}

fn render_svg_to_png(svg_data: &[u8], w: u32, h: u32) -> Option<Vec<u8>> {
    let opt = resvg::usvg::Options::default();
    let tree = resvg::usvg::Tree::from_data(svg_data, &opt).ok()?;
    let mut pixmap = resvg::tiny_skia::Pixmap::new(w, h)?;
    let size = tree.size();
    let sx = w as f32 / size.width().max(1.0);
    let sy = h as f32 / size.height().max(1.0);
    let transform = resvg::tiny_skia::Transform::from_scale(sx, sy);
    resvg::render(&tree, transform, &mut pixmap.as_mut());
    pixmap.encode_png().ok()
}
