// Copyright (C) 2026 HrshD1eux <hrshd1eux@proton.me>
// SPDX-License-Identifier: GPL-3.0-only

use std::collections::HashMap;
use std::path::Path;

/// Raw RGBA pixels extracted for a 16x16 Win32 shell icon.
#[derive(Debug, Clone)]
pub struct ExtractedIcon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

/// Cache of `lowercase_image_path` -> `egui::TextureHandle` for table row icons.
#[derive(Default)]
pub struct FileIconCache {
    textures: HashMap<String, Option<egui::TextureHandle>>,
}

impl FileIconCache {
    pub fn insert_extracted(
        &mut self,
        ctx: &egui::Context,
        path_key: String,
        icon: Option<ExtractedIcon>,
    ) {
        let handle = icon.map(|ic| {
            let img = egui::ColorImage::from_rgba_unmultiplied(
                [ic.width as usize, ic.height as usize],
                &ic.rgba,
            );
            ctx.load_texture(
                format!("icon:{path_key}"),
                img,
                egui::TextureOptions::LINEAR,
            )
        });
        self.textures.insert(path_key, handle);
    }

    pub fn get(&self, path: &str) -> Option<&egui::TextureHandle> {
        self.textures
            .get(&path.to_ascii_lowercase())
            .and_then(|opt| opt.as_ref())
    }

    pub fn contains_key(&self, path: &str) -> bool {
        self.textures.contains_key(&path.to_ascii_lowercase())
    }
}

/// Extracts a 16x16 RGBA shell icon for `path` via `SHGetFileInfoW` + `GetDIBits`.
pub fn extract_file_icon_rgba(path: &Path) -> Option<ExtractedIcon> {
    if !path.is_file() {
        return None;
    }
    #[cfg(windows)]
    {
        extract_icon_windows(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[cfg(windows)]
fn extract_icon_windows(path: &Path) -> Option<ExtractedIcon> {
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
        DeleteObject, GetDIBits,
    };
    use windows::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_SMALLICON, SHGetFileInfoW};
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
    use windows::core::PCWSTR;

    let wide: Vec<u16> = path
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut shfi = SHFILEINFOW::default();
        let ok = SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut shfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_SMALLICON,
        );
        if ok == 0 || shfi.hIcon.is_invalid() {
            return None;
        }

        let mut icon_info = ICONINFO::default();
        let got_info = GetIconInfo(shfi.hIcon, &mut icon_info).is_ok();
        let result = if got_info && !icon_info.hbmColor.is_invalid() {
            let hdc = CreateCompatibleDC(None);
            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: 16,
                    biHeight: -16, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut bgra = vec![0u8; 16 * 16 * 4];
            let lines = GetDIBits(
                hdc,
                icon_info.hbmColor,
                0,
                16,
                Some(bgra.as_mut_ptr().cast()),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            let _ = DeleteDC(hdc);
            if lines > 0 {
                // Convert BGRA -> RGBA
                let mut has_alpha = false;
                for px in bgra.as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                    if px[3] != 0 {
                        has_alpha = true;
                    }
                }
                if !has_alpha {
                    for px in bgra.as_chunks_mut::<4>().0 {
                        px[3] = 255;
                    }
                }
                Some(ExtractedIcon {
                    width: 16,
                    height: 16,
                    rgba: bgra,
                })
            } else {
                None
            }
        } else {
            None
        };

        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(icon_info.hbmColor.into());
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(icon_info.hbmMask.into());
        }
        let _ = DestroyIcon(shfi.hIcon);
        result
    }
}

/// Embedded canonical vector logo (`logo.svg` at repository root).
pub const APP_LOGO_SVG: &[u8] = include_bytes!("../../../logo.svg");

fn pad_color_image_square(img: &egui::ColorImage, size: usize) -> Vec<u8> {
    let [w, h] = img.size;
    let mut rgba = vec![0u8; size * size * 4];
    let ox = size.saturating_sub(w) / 2;
    let oy = size.saturating_sub(h) / 2;
    for y in 0..h.min(size) {
        for x in 0..w.min(size) {
            let px = img.pixels[y * w + x];
            let dst = ((y + oy) * size + (x + ox)) * 4;
            rgba[dst] = px.r();
            rgba[dst + 1] = px.g();
            rgba[dst + 2] = px.b();
            rgba[dst + 3] = px.a();
        }
    }
    rgba
}

/// Renders `logo.svg` into a square RGBA texture for UI headers and Help/Options dialogs.
pub fn build_app_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let img = egui_extras::image::load_svg_bytes_with_size(
        APP_LOGO_SVG,
        Some(egui::SizeHint::Size(128, 128)),
    )
    .ok()?;
    let square = pad_color_image_square(&img, 128);
    let color_img = egui::ColorImage::from_rgba_unmultiplied([128, 128], &square);
    Some(ctx.load_texture("allruns_app_logo", color_img, egui::TextureOptions::LINEAR))
}

/// Renders `logo.svg` into a 64x64 RGBA `IconData` for the native window titlebar and taskbar.
pub fn build_app_icon() -> egui::IconData {
    if let Ok(img) = egui_extras::image::load_svg_bytes_with_size(
        APP_LOGO_SVG,
        Some(egui::SizeHint::Size(64, 64)),
    ) {
        return egui::IconData {
            rgba: pad_color_image_square(&img, 64),
            width: 64,
            height: 64,
        };
    }
    egui::IconData {
        rgba: vec![0u8; 32 * 32 * 4],
        width: 32,
        height: 32,
    }
}
