use image::{ImageBuffer, ImageEncoder, Rgba};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
};
use windows::Win32::UI::Shell::ExtractIconExW;
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

pub struct IconCache {
    cache_dir: PathBuf,
    mem: RwLock<HashMap<(String, u64), Option<Vec<u8>>>>,
}

impl IconCache {
    pub fn new(data_dir: &Path) -> Self {
        let cache_dir = data_dir.join("icons");
        let _ = std::fs::create_dir_all(&cache_dir);
        Self {
            cache_dir,
            mem: RwLock::new(HashMap::new()),
        }
    }

    pub fn get_icon_png(&self, exe_path: &str) -> Option<Vec<u8>> {
        let trimmed = exe_path.trim();
        if trimmed.is_empty() {
            return None;
        }
        let meta = std::fs::metadata(trimmed).ok()?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let key = (trimmed.to_ascii_lowercase(), mtime);
        if let Some(cached) = self.mem.read().get(&key) {
            return cached.clone();
        }

        let disk_file = self
            .cache_dir
            .join(format!("{:016x}_{}.png", fnv1a_64(&key.0), mtime));
        if let Ok(bytes) = std::fs::read(&disk_file) {
            self.mem.write().insert(key, Some(bytes.clone()));
            return Some(bytes);
        }

        let extracted = extract_exe_icon_png(trimmed);
        if let Some(ref bytes) = extracted {
            let _ = std::fs::write(&disk_file, bytes);
        }
        self.mem.write().insert(key, extracted.clone());
        extracted
    }
}

fn extract_exe_icon_png(exe_path: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut hicon = HICON::default();
    let count = unsafe { ExtractIconExW(PCWSTR(wide.as_ptr()), 0, Some(&mut hicon), None, 1) };
    if count == 0 || hicon.is_invalid() {
        return None;
    }

    let result = hicon_to_png(hicon);
    unsafe {
        let _ = DestroyIcon(hicon);
    }
    result
}

fn hicon_to_png(hicon: HICON) -> Option<Vec<u8>> {
    unsafe {
        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            return None;
        }

        let hbm_color = icon_info.hbmColor;
        let hbm_mask = icon_info.hbmMask;

        let res = if !hbm_color.is_invalid() {
            read_bitmap_rgba(hbm_color)
        } else {
            None
        };

        if !hbm_color.is_invalid() {
            let _ = DeleteObject(hbm_color);
        }
        if !hbm_mask.is_invalid() {
            let _ = DeleteObject(hbm_mask);
        }
        res
    }
}

unsafe fn read_bitmap_rgba(hbm: windows::Win32::Graphics::Gdi::HBITMAP) -> Option<Vec<u8>> {
    let mut bmp = BITMAP::default();
    let got = GetObjectW(
        hbm,
        std::mem::size_of::<BITMAP>() as i32,
        Some(&mut bmp as *mut _ as *mut c_void),
    );
    if got == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 {
        return None;
    }

    let w = bmp.bmWidth as u32;
    let h = bmp.bmHeight as u32;
    let hdc = CreateCompatibleDC(None);
    if hdc.is_invalid() {
        return None;
    }

    let mut bmi = BITMAPINFO::default();
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: w as i32,
        biHeight: -(h as i32), // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB.0,
        ..Default::default()
    };

    let mut bgra = vec![0u8; (w * h * 4) as usize];
    let lines = GetDIBits(
        hdc,
        hbm,
        0,
        h,
        Some(bgra.as_mut_ptr() as *mut c_void),
        &mut bmi,
        DIB_RGB_COLORS,
    );
    let _ = DeleteDC(hdc);

    if lines == 0 {
        return None;
    }

    let mut has_alpha = false;
    for px in bgra.chunks_exact_mut(4) {
        px.swap(0, 2); // BGRA -> RGBA
        if px[3] != 0 {
            has_alpha = true;
        }
    }
    if !has_alpha {
        for px in bgra.chunks_exact_mut(4) {
            if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                px[3] = 255;
            }
        }
    }

    let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_raw(w, h, bgra)?;
    let mut png_bytes = Vec::new();
    let encoder = image::codecs::png::PngEncoder::new(&mut png_bytes);
    encoder
        .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgba8)
        .ok()?;
    Some(png_bytes)
}

fn fnv1a_64(s: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}
