//! RGB888 software canvas + drawing primitives for the M3100 LCD.
//!
//! The panel is 320x240, 3 bytes/pixel (RR GG BB), stride 960 bytes, no
//! alignment padding. We render into an owned `[u8; WIDTH*HEIGHT*3]` buffer and
//! blit the whole frame to `/dev/fb0` (the kernel stores 8-bit channels even
//! though the physical panel is 6 bits/channel).

use super::font;

pub const WIDTH: u32 = 320;
pub const HEIGHT: u32 = 240;
pub const BPP: usize = 3;
pub const STRIDE: usize = (WIDTH as usize) * BPP;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Color(pub u8, pub u8, pub u8);

impl Color {
    pub const BLACK: Color = Color(0x00, 0x00, 0x00);
    pub const WHITE: Color = Color(0xff, 0xff, 0xff);
    pub const GRAY: Color = Color(0x7a, 0x7a, 0x7a);
    pub const LIGHT_GRAY: Color = Color(0xcc, 0xcc, 0xcc);
    pub const RED: Color = Color(0xcd, 0x04, 0x0b);
}

/// The render surface. Owns the full-frame RGB888 buffer.
pub struct Canvas {
    buf: Vec<u8>,
    dirty: bool,
}

impl Canvas {
    /// Associated surface bounds (mirror the free module constants).
    pub const WIDTH: u32 = WIDTH;
    pub const HEIGHT: u32 = HEIGHT;

    pub fn new() -> Self {
        Canvas {
            buf: vec![0x00; WIDTH as usize * HEIGHT as usize * BPP],
            dirty: true,
        }
    }

    /// Raw buffer access for the fb write.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Clear the whole surface to `c`.
    pub fn clear(&mut self, c: Color) {
        for px in self.buf.chunks_exact_mut(3) {
            px[0] = c.0;
            px[1] = c.1;
            px[2] = c.2;
        }
        self.dirty = true;
    }

    #[inline]
    fn in_bounds(x: i32, y: i32) -> bool {
        x >= 0 && y >= 0 && (x as u32) < WIDTH && (y as u32) < HEIGHT
    }

    /// Set a single pixel (clipped).
    #[inline]
    pub fn set_pixel(&mut self, x: i32, y: i32, c: Color) {
        if !Self::in_bounds(x, y) {
            return;
        }
        let idx = (y as usize) * STRIDE + (x as usize) * BPP;
        self.buf[idx] = c.0;
        self.buf[idx + 1] = c.1;
        self.buf[idx + 2] = c.2;
        self.dirty = true;
    }

    /// Filled rectangle (clipped).
    pub fn fill_rect(&mut self, x: i32, y: i32, w: u32, h: u32, c: Color) {
        let x1 = x + w as i32;
        let y1 = y + h as i32;
        for yy in y.max(0)..y1.min(HEIGHT as i32) {
            for xx in x.max(0)..x1.min(WIDTH as i32) {
                let idx = (yy as usize) * STRIDE + (xx as usize) * BPP;
                self.buf[idx] = c.0;
                self.buf[idx + 1] = c.1;
                self.buf[idx + 2] = c.2;
            }
        }
        self.dirty = true;
    }

    /// 1px rectangle outline.
    pub fn rect(&mut self, x: i32, y: i32, w: u32, h: u32, c: Color) {
        self.fill_rect(x, y, w, 1, c);
        self.fill_rect(x, y + h as i32 - 1, w, 1, c);
        self.fill_rect(x, y, 1, h, c);
        self.fill_rect(x + w as i32 - 1, y, 1, h, c);
    }

    /// Horizontal line.
    pub fn hline(&mut self, x: i32, y: i32, w: u32, c: Color) {
        self.fill_rect(x, y, w, 1, c);
    }

    /// Measure the pixel width of `text` at 8x16 (advance 8px/char).
    pub fn text_width(text: &str) -> u32 {
        text.chars().count() as u32 * font::WIDTH
    }

    /// Draw text at (x,y) top-left, 8x16 font, `c` foreground. Uppercase-only
    /// glyphs will map lowercase to lowercase glyphs (font has both cases).
    pub fn text(&mut self, x: i32, y: i32, text: &str, c: Color) {
        let mut cx = x;
        for ch in text.bytes() {
            let g = font::glyph(ch);
            for (row, &bits) in g.iter().enumerate() {
                for col in 0..8 {
                    if bits & (0x80 >> col) != 0 {
                        self.set_pixel(cx + col, y + row as i32, c);
                    }
                }
            }
            cx += font::WIDTH as i32;
        }
        self.dirty = true;
    }

    /// Draw text right-aligned so its right edge is at `x`.
    pub fn text_right(&mut self, x: i32, y: i32, text: &str, c: Color) {
        let w = Self::text_width(text);
        self.text(x - w as i32, y, text, c);
    }

    /// Draw text centered horizontally around `cx`.
    pub fn text_center(&mut self, cx: i32, y: i32, text: &str, c: Color) {
        let w = Self::text_width(text);
        self.text(cx - (w as i32) / 2, y, text, c);
    }

    /// Rounded-corner button body (filled + 1px border).
    pub fn button(&mut self, x: i32, y: i32, w: u32, h: u32, fill: Color, border: Color) {
        self.fill_rect(x, y, w, h, fill);
        self.rect(x, y, w, h, border);
    }

    pub fn marked_dirty(&self) -> bool {
        self.dirty
    }

    pub fn clear_dirty(&mut self) {
        self.dirty = false;
    }
}

impl Default for Canvas {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_fills_buffer() {
        let mut c = Canvas::new();
        c.clear(Color(1, 2, 3));
        for px in c.as_bytes().chunks_exact(3) {
            assert_eq!(px, [1, 2, 3]);
        }
    }

    #[test]
    fn text_width_scales_with_length() {
        assert_eq!(Canvas::text_width("AB"), 16);
        assert_eq!(Canvas::text_width(""), 0);
    }

    #[test]
    fn set_pixel_clips_offscreen() {
        let mut c = Canvas::new();
        c.set_pixel(-5, -5, Color::WHITE);
        c.set_pixel(WIDTH as i32 + 10, HEIGHT as i32 + 10, Color::WHITE);
        // No panic = pass.
    }
}
