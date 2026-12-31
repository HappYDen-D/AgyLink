use eframe::egui::{self, ColorImage, TextureHandle, TextureOptions};

const PNG_IDLE: &[u8] = include_bytes!("../assets/v3/ready/agy_01_idle.png");
const PNG_CAST: &[u8] = include_bytes!("../assets/v3/ready/agy_02_cast.png");
const PNG_ACTIVE: &[u8] = include_bytes!("../assets/v3/ready/agy_03_active.png");
const PNG_HAPPY: &[u8] = include_bytes!("../assets/v3/ready/agy_04_happy.png");
const PNG_ERROR: &[u8] = include_bytes!("../assets/v3/ready/agy_05_error.png");
const PNG_SCOUT: &[u8] = include_bytes!("../assets/v3/ready/agy_06_scout.png");
const PNG_SHIELD: &[u8] = include_bytes!("../assets/v3/ready/agy_07_shield.png");
const PNG_SLEEP: &[u8] = include_bytes!("../assets/v3/ready/agy_08_sleep.png");
const PNG_PATCH: &[u8] = include_bytes!("../assets/v3/ready/agy_09_patch.png");
const PNG_SWITCH: &[u8] = include_bytes!("../assets/v3/ready/agy_10_switch.png");
const PNG_EMBLEM: &[u8] = include_bytes!("../assets/v3/ready/agy_emblem.png");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MascotPose {
    Idle,
    Cast,
    Active,
    Happy,
    Error,
    Scout,
    Shield,
    Sleep,
    Patch,
    Switch,
}

pub struct MascotTextures {
    pub idle: TextureHandle,
    pub cast: TextureHandle,
    pub active: TextureHandle,
    pub happy: TextureHandle,
    pub error: TextureHandle,
    pub scout: TextureHandle,
    pub shield: TextureHandle,
    pub sleep: TextureHandle,
    pub patch: TextureHandle,
    pub switch: TextureHandle,
    pub emblem: TextureHandle,
}

impl MascotTextures {
    pub fn load(ctx: &egui::Context) -> Option<Self> {
        Some(Self {
            idle: decode_png_texture(ctx, "agy_01_idle", PNG_IDLE)?,
            cast: decode_png_texture(ctx, "agy_02_cast", PNG_CAST)?,
            active: decode_png_texture(ctx, "agy_03_active", PNG_ACTIVE)?,
            happy: decode_png_texture(ctx, "agy_04_happy", PNG_HAPPY)?,
            error: decode_png_texture(ctx, "agy_05_error", PNG_ERROR)?,
            scout: decode_png_texture(ctx, "agy_06_scout", PNG_SCOUT)?,
            shield: decode_png_texture(ctx, "agy_07_shield", PNG_SHIELD)?,
            sleep: decode_png_texture(ctx, "agy_08_sleep", PNG_SLEEP)?,
            patch: decode_png_texture(ctx, "agy_09_patch", PNG_PATCH)?,
            switch: decode_png_texture(ctx, "agy_10_switch", PNG_SWITCH)?,
            emblem: decode_png_texture(ctx, "agy_emblem", PNG_EMBLEM)?,
        })
    }

    pub fn get(&self, pose: MascotPose) -> &TextureHandle {
        match pose {
            MascotPose::Idle => &self.idle,
            MascotPose::Cast => &self.cast,
            MascotPose::Active => &self.active,
            MascotPose::Happy => &self.happy,
            MascotPose::Error => &self.error,
            MascotPose::Scout => &self.scout,
            MascotPose::Shield => &self.shield,
            MascotPose::Sleep => &self.sleep,
            MascotPose::Patch => &self.patch,
            MascotPose::Switch => &self.switch,
        }
    }
}

pub fn decode_emblem_rgba() -> Option<(Vec<u8>, u32, u32)> {
    let ([w, h], rgba) = decode_png_rgba(PNG_EMBLEM)?;
    Some((rgba, w as u32, h as u32))
}

fn decode_png_rgba(bytes: &[u8]) -> Option<([usize; 2], Vec<u8>)> {
    let mut decoder = png::Decoder::new(bytes);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let slice = &buf[..info.buffer_size()];
    let w = info.width as usize;
    let h = info.height as usize;

    let rgba: Vec<u8> = match info.color_type {
        png::ColorType::Rgba => slice.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(w * h * 4);
            for chunk in slice.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(w * h * 4);
            for chunk in slice.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(w * h * 4);
            for &g in slice {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        _ => return None,
    };

    Some(([w, h], rgba))
}

fn decode_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<TextureHandle> {
    let (size, rgba) = decode_png_rgba(bytes)?;
    let image = ColorImage::from_rgba_unmultiplied(size, &rgba);
    Some(ctx.load_texture(name, image, TextureOptions::LINEAR))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_mascot_pngs_decode_cleanly() {
        let specs: &[(&[u8], usize)] = &[
            (PNG_IDLE, 384),
            (PNG_CAST, 384),
            (PNG_ACTIVE, 384),
            (PNG_HAPPY, 384),
            (PNG_ERROR, 384),
            (PNG_SCOUT, 320),
            (PNG_SHIELD, 320),
            (PNG_SLEEP, 320),
            (PNG_PATCH, 320),
            (PNG_SWITCH, 384),
            (PNG_EMBLEM, 128),
        ];
        for &(bytes, expected) in specs {
            let ([w, h], rgba) = decode_png_rgba(bytes).expect("mascot PNG must decode");
            assert_eq!((w, h), (expected, expected));
            assert_eq!(rgba.len(), w * h * 4);
            assert_eq!(rgba[3], 0, "top-left corner must be transparent");
        }
    }
}
