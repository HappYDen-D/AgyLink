//! Generates the AgyLink multi-size Windows icon (`icon.ico`) procedurally with
//! 2x2 supersampled antialiasing and embeds it into the Windows PE resources via `winres`.

#[cfg(windows)]
fn main() {
    use std::fs;
    use std::path::PathBuf;

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let ico_path = out_dir.join("agylink.ico");
    let ico_bytes = build_ico(&[16, 32, 48, 64, 128]);
    fs::write(&ico_path, ico_bytes).expect("write agylink.ico");

    let mut res = winres::WindowsResource::new();
    res.set_icon(ico_path.to_str().expect("utf8 ico path"));
    res.set("ProductName", "AgyLink");
    res.set("FileDescription", "AgyLink — Antigravity Router & Patcher");
    res.set("InternalName", "agy-link");
    res.set("OriginalFilename", "agy-link.exe");
    res.compile().expect("embed Windows icon resource");
}

#[cfg(not(windows))]
fn main() {}

#[cfg(windows)]
fn build_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        images.push((sz, make_bmp_dib(sz)));
    }

    let count = images.len() as u16;
    let mut ico = Vec::new();
    // ICONDIR (6 bytes)
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    ico.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6u32 + (images.len() as u32) * 16;
    for (sz, data) in &images {
        let dim = if *sz >= 256 { 0u8 } else { *sz as u8 };
        ico.push(dim); // width
        ico.push(dim); // height
        ico.push(0); // palette
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&32u16.to_le_bytes()); // bpp
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&offset.to_le_bytes());
        offset += data.len() as u32;
    }
    for (_, data) in images {
        ico.extend_from_slice(&data);
    }
    ico
}

/// Builds a 32-bit BGRA DIB + 1-bit AND mask for an ICO entry (standard Windows format, no extra crates needed).
#[cfg(windows)]
fn make_bmp_dib(size: u32) -> Vec<u8> {
    let w = size as usize;
    let h = size as usize;
    let rgba = render_brand_icon(w);

    let mask_stride = ((w + 31) / 32) * 4;
    let pixel_bytes = w * h * 4;
    let mask_bytes = mask_stride * h;

    let mut out = Vec::with_capacity(40 + pixel_bytes + mask_bytes);
    // BITMAPINFOHEADER (40 bytes); biHeight is doubled for XOR + AND masks.
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // planes
    out.extend_from_slice(&32u16.to_le_bytes()); // bpp
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&((pixel_bytes + mask_bytes) as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up BGRA pixels
    for y in (0..h).rev() {
        for x in 0..w {
            let i = (y * w + x) * 4;
            out.push(rgba[i + 2]); // B
            out.push(rgba[i + 1]); // G
            out.push(rgba[i]);     // R
            out.push(rgba[i + 3]); // A
        }
    }
    // Bottom-up 1-bit transparency mask
    for y in (0..h).rev() {
        let mut row = vec![0u8; mask_stride];
        for x in 0..w {
            let a = rgba[(y * w + x) * 4 + 3];
            if a < 16 {
                row[x / 8] |= 1 << (7 - (x % 8));
            }
        }
        out.extend_from_slice(&row);
    }
    out
}

#[cfg(windows)]
fn render_brand_icon(size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size * size * 4];
    let inv = 1.0 / (size as f32);
    // 2x2 supersampling for crisp edges at every size (16..128)
    for y in 0..size {
        for x in 0..size {
            let mut acc = [0.0f32; 4];
            for sy in 0..2 {
                for sx in 0..2 {
                    let u = ((x as f32 + 0.25 + 0.5 * sx as f32) * inv) * 2.0 - 1.0;
                    let v = ((y as f32 + 0.25 + 0.5 * sy as f32) * inv) * 2.0 - 1.0;
                    let s = sample_icon(u, v);
                    acc[0] += s[0] * s[3];
                    acc[1] += s[1] * s[3];
                    acc[2] += s[2] * s[3];
                    acc[3] += s[3];
                }
            }
            let a = (acc[3] * 0.25).clamp(0.0, 1.0);
            let idx = (y * size + x) * 4;
            if a > 1e-4 {
                out[idx] = ((acc[0] / acc[3]) * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 1] = ((acc[1] / acc[3]) * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 2] = ((acc[2] / acc[3]) * 255.0).clamp(0.0, 255.0) as u8;
                out[idx + 3] = (a * 255.0).clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

#[cfg(windows)]
fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - r
}

#[cfg(windows)]
fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = (bax * bax + bay * bay).max(1e-6);
    let h = ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0);
    (pax - bax * h).hypot(pay - bay * h)
}

#[cfg(windows)]
fn sample_icon(u: f32, v: f32) -> [f32; 4] {
    // Squircle dark badge (#0F172A -> #1E293B) with subtle metallic rim
    let d_box = sd_rounded_box(u, v, 0.90, 0.90, 0.36);
    if d_box > 0.04 {
        return [0.0, 0.0, 0.0, 0.0];
    }
    let alpha = ((0.04 - d_box) / 0.08).clamp(0.0, 1.0);

    let grad = ((v + 1.0) * 0.5).clamp(0.0, 1.0);
    let mut r = 0.07 + 0.05 * (1.0 - grad);
    let mut g = 0.10 + 0.06 * (1.0 - grad);
    let mut b = 0.17 + 0.08 * (1.0 - grad);

    // Subtle soft radial emerald glow behind the emblem
    let dist_c = u.hypot(v + 0.05);
    let glow = (1.0 - dist_c * 1.15).clamp(0.0, 1.0).powf(2.0);
    r += 0.04 * glow;
    g += 0.24 * glow;
    b += 0.20 * glow;

    // Outer subtle rim highlight
    if d_box > -0.055 {
        let rim = ((d_box + 0.055) / 0.055).clamp(0.0, 1.0);
        r = r * (1.0 - 0.35 * rim) + 0.28 * 0.35 * rim;
        g = g * (1.0 - 0.35 * rim) + 0.48 * 0.35 * rim;
        b = b * (1.0 - 0.35 * rim) + 0.56 * 0.35 * rim;
    }

    // Stylized "A" delta chevron (emerald #10B981 -> cyan #38BDF8 gradient)
    let left_leg = sd_segment(u, v, 0.0, -0.48, -0.42, 0.42);
    let right_leg = sd_segment(u, v, 0.0, -0.48, 0.42, 0.42);
    let crossbar = sd_segment(u, v, -0.22, 0.12, 0.22, 0.12);
    let d_a = left_leg.min(right_leg).min(crossbar) - 0.105;

    // Bright node dot at the apex
    let d_dot = u.hypot(v + 0.48) - 0.115;
    let d_sym = d_a.min(d_dot);

    if d_sym < 0.04 {
        let cov = ((0.04 - d_sym) / 0.08).clamp(0.0, 1.0);
        let t = ((u + 0.45) / 0.90).clamp(0.0, 1.0);
        let sr = 0.08 + 0.14 * t;
        let sg = 0.82 - 0.06 * t;
        let sb = 0.54 + 0.44 * t;
        r = r * (1.0 - cov) + sr * cov;
        g = g * (1.0 - cov) + sg * cov;
        b = b * (1.0 - cov) + sb * cov;
    }

    [r.clamp(0.0, 1.0), g.clamp(0.0, 1.0), b.clamp(0.0, 1.0), alpha]
}
