//! The pixels of a redacted screenshot: making the copy, and checking one
//! that was made elsewhere.
//!
//! The server makes the copy. It decodes the original, paints every box
//! black, and writes the result as a PNG, so two things hold by construction:
//! every pixel inside a box is the redaction colour (opaque black), and
//! every pixel outside the boxes is the original's. The browser only says
//! where the boxes are.
//!
//! A copy that arrives in a handoff file was made by another RFWT, so
//! [`verify`] checks the same two rules against this RFWT's own decoding of
//! the original, and `rfwt-server verify` runs it over the copies already
//! stored. What "the original's pixel" means, by the original's format:
//!
//! - PNG, GIF and lossless WebP decode to the same pixels everywhere, so the
//!   copy must match exactly.
//! - JPEG and lossy WebP leave the last rounding step to the decoder. A copy
//!   made here is exact against this decoder; one made elsewhere may differ
//!   by at most [`LOSSY_TOLERANCE`] in a channel (out of 255), which cannot
//!   be seen and cannot carry different content. Inside a box nothing is
//!   tolerated.
//!
//! Refused, with a message that says why: animated GIF, WebP and PNG (one
//! frame would be redacted and the rest not), a PNG or WebP stored rotated
//! (browsers disagree on showing it, so the boxes could land elsewhere),
//! pictures over [`MAX_PIXELS`] or [`MAX_DECODED_BYTES`], and anything the
//! decoder cannot read. A JPEG stored rotated is turned upright first, as
//! every browser shows it.
//!
//! PNG colour types: palette images become RGB, a transparency chunk becomes
//! an alpha channel and grey below 8 bits becomes 8 bits, none of which
//! changes a colour; 16-bit images stay 16-bit. The copy keeps the original's
//! colour profile (ICC, sRGB, gamma) and nothing else of its metadata.
//!
//! Decoders are attack surface. The size is read from the header and held
//! against the limits before anything is decoded, the work runs on a
//! blocking thread, at most [`AT_ONCE`] at a time, and a decoder that
//! panics refuses the image instead of ending the request badly.

use std::io::Cursor;

use super::files::{self, MAX_UPLOAD_BYTES};
use crate::model::Region;

/// Most boxes on one screenshot.
pub const MAX_REGIONS: usize = 200;
/// Largest picture that is decoded: an 8K screen (7680 by 4320) fits.
pub const MAX_PIXELS: u64 = 36_000_000;
/// Most memory one decoded picture may take.
pub const MAX_DECODED_BYTES: usize = 144 * 1024 * 1024;
/// How far a channel of a JPEG or lossy WebP original may differ outside the
/// boxes when a copy made elsewhere is checked.
pub const LOSSY_TOLERANCE: u16 = 2;
/// Pictures decoded at the same time; more wait their turn.
pub const AT_ONCE: usize = 2;

const MSG_NO_BOX: &str = "Draw at least one box first.";
const MSG_TOO_MANY: &str = "Too many boxes on one screenshot (at most 200).";
const MSG_OUTSIDE: &str = "A box lies outside the image.";
const MSG_NOT_PNG: &str = "The redacted copy must be a PNG image.";

/// A decoded picture: rows of pixels, top to bottom.
struct Raster {
    width: u32,
    height: u32,
    /// Samples in a pixel: 1 grey, 2 grey and alpha, 3 RGB, 4 RGBA.
    channels: usize,
    /// 16-bit samples (big-endian, as PNG stores them) instead of 8-bit.
    wide: bool,
    data: Vec<u8>,
    colour: Colour,
    /// Decoded from a format whose decoders may round differently.
    lossy: bool,
}

/// How the samples are to be read as colours; carried into the copy.
#[derive(Default)]
struct Colour {
    icc: Option<Vec<u8>>,
    srgb: Option<png::SrgbRenderingIntent>,
    gamma: Option<png::ScaledFloat>,
    chromaticities: Option<png::SourceChromaticities>,
}

impl Raster {
    fn pixel_bytes(&self) -> usize {
        self.channels * if self.wide { 2 } else { 1 }
    }

    fn row(&self, y: u32) -> &[u8] {
        let line = self.width as usize * self.pixel_bytes();
        &self.data[y as usize * line..(y as usize + 1) * line]
    }

    /// One pixel of a row as red, green, blue and alpha.
    fn rgba(&self, row: &[u8], x: usize) -> [u16; 4] {
        let size = self.pixel_bytes();
        let p = &row[x * size..(x + 1) * size];
        let at = |i: usize| {
            if self.wide {
                u16::from_be_bytes([p[2 * i], p[2 * i + 1]])
            } else {
                u16::from(p[i])
            }
        };
        let opaque = if self.wide { u16::MAX } else { 255 };
        match self.channels {
            1 => [at(0), at(0), at(0), opaque],
            2 => [at(0), at(0), at(0), at(1)],
            3 => [at(0), at(1), at(2), opaque],
            _ => [at(0), at(1), at(2), at(3)],
        }
    }
}

/// The byte count of `width` by `height` pixels of `pixel_bytes` each, when
/// that is inside the limits. Called with what a header says, before any
/// pixel is decoded.
fn fits(width: u32, height: u32, pixel_bytes: usize, what: &str) -> Result<usize, String> {
    if width == 0 || height == 0 {
        return Err(format!("{what} could not be read as an image."));
    }
    let pixels = u64::from(width) * u64::from(height);
    let bytes = pixels.saturating_mul(pixel_bytes as u64);
    if pixels > MAX_PIXELS || bytes > MAX_DECODED_BYTES as u64 {
        return Err(format!(
            "{what} is too large to redact: {width} by {height} pixels. The limit is {} million pixels and {} MB decoded.",
            MAX_PIXELS / 1_000_000,
            MAX_DECODED_BYTES / (1024 * 1024)
        ));
    }
    Ok(bytes as usize)
}

fn unreadable(what: &str) -> String {
    format!(
        "{what} could not be read as an image: the file is damaged or of a kind RFWT does not decode."
    )
}

fn animated(what: &str) -> String {
    format!("{what} is animated. Only one frame would be redacted, so it cannot be redacted here.")
}

fn rotated(what: &str) -> String {
    format!(
        "{what} is stored rotated (EXIF orientation), and browsers do not agree on how to show that for this format. Save it upright and upload it again to redact it."
    )
}

/// Width and height from a PNG's first chunk, when `bytes` starts like one.
fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let n =
        |at: usize| u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
    Some((n(16), n(20)))
}

/// The orientation an EXIF block asks for: 1 (upright) to 8. Anything that
/// cannot be read is upright, as browsers treat it.
fn orientation(exif: &[u8]) -> u8 {
    let tiff = exif.strip_prefix(b"Exif\0\0").unwrap_or(exif);
    let big = match tiff.get(..4) {
        Some(b"MM\0*") => true,
        Some(b"II*\0") => false,
        _ => return 1,
    };
    let u16_at = |at: usize| {
        tiff.get(at..at + 2).map(|b| {
            if big {
                u16::from_be_bytes([b[0], b[1]])
            } else {
                u16::from_le_bytes([b[0], b[1]])
            }
        })
    };
    let u32_at = |at: usize| {
        tiff.get(at..at.checked_add(4)?).map(|b| {
            if big {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        })
    };
    let Some(start) = u32_at(4).map(|v| v as usize) else {
        return 1;
    };
    let Some(count) = start.checked_add(2).and_then(|_| u16_at(start)) else {
        return 1;
    };
    for i in 0..usize::from(count) {
        let Some(entry) = start.checked_add(2 + 12 * i) else {
            return 1;
        };
        match u16_at(entry) {
            // Orientation: one 16-bit value, held in the entry itself.
            Some(0x0112) => {
                return match entry.checked_add(8).and_then(u16_at) {
                    Some(v @ 1..=8) => v as u8,
                    _ => 1,
                };
            }
            Some(_) => {}
            None => return 1,
        }
    }
    1
}

/// Turns a picture upright: `data` is `width` by `height` pixels stored with
/// EXIF `orientation` 2 to 8. Returns the pixels and size as shown.
fn upright(
    data: &[u8],
    width: u32,
    height: u32,
    pixel_bytes: usize,
    orientation: u8,
) -> (Vec<u8>, u32, u32) {
    let (w, h) = (width as usize, height as usize);
    let turned = orientation >= 5;
    let (out_w, out_h) = if turned { (h, w) } else { (w, h) };
    let mut out = vec![0u8; data.len()];
    for sy in 0..h {
        for sx in 0..w {
            let (dx, dy) = match orientation {
                2 => (w - 1 - sx, sy),
                3 => (w - 1 - sx, h - 1 - sy),
                4 => (sx, h - 1 - sy),
                5 => (sy, sx),
                6 => (h - 1 - sy, sx),
                7 => (h - 1 - sy, w - 1 - sx),
                8 => (sy, w - 1 - sx),
                _ => (sx, sy),
            };
            let from = (sy * w + sx) * pixel_bytes;
            let to = (dy * out_w + dx) * pixel_bytes;
            out[to..to + pixel_bytes].copy_from_slice(&data[from..from + pixel_bytes]);
        }
    }
    (out, out_w as u32, out_h as u32)
}

fn decode_png(bytes: &[u8], what: &str) -> Result<Raster, String> {
    // The header first: nothing is handed to the decoder for a picture that
    // is over the limits whatever its colour type.
    let (width, height) = png_size(bytes).ok_or_else(|| unreadable(what))?;
    fits(width, height, 1, what)?;
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_DECODED_BYTES,
        },
    );
    // Palette to RGB, a transparency chunk to alpha, grey below 8 bits to 8.
    decoder.set_transformations(png::Transformations::EXPAND);
    decoder.set_ignore_text_chunk(true);
    let mut reader = decoder.read_info().map_err(|_| unreadable(what))?;
    let info = reader.info();
    if info.animation_control.is_some_and(|a| a.num_frames > 1) {
        return Err(animated(what));
    }
    if info
        .exif_metadata
        .as_deref()
        .is_some_and(|e| orientation(e) != 1)
    {
        return Err(rotated(what));
    }
    let colour = Colour {
        icc: info.icc_profile.as_ref().map(|p| p.to_vec()),
        srgb: info.srgb,
        gamma: info.source_gamma,
        chromaticities: info.source_chromaticities,
    };
    let (colour_type, depth) = reader.output_color_type();
    let wide = match depth {
        png::BitDepth::Eight => false,
        png::BitDepth::Sixteen => true,
        _ => return Err(unreadable(what)),
    };
    let channels = match colour_type {
        png::ColorType::Grayscale => 1,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        png::ColorType::Indexed => return Err(unreadable(what)),
    };
    let size = fits(width, height, channels * if wide { 2 } else { 1 }, what)?;
    if reader.output_buffer_size() != Some(size) {
        return Err(unreadable(what));
    }
    let mut data = vec![0u8; size];
    reader.next_frame(&mut data).map_err(|_| unreadable(what))?;
    Ok(Raster {
        width,
        height,
        channels,
        wide,
        data,
        colour,
        lossy: false,
    })
}

fn decode_jpeg(bytes: &[u8], what: &str) -> Result<Raster, String> {
    use zune_jpeg::zune_core::{colorspace::ColorSpace, options::DecoderOptions};

    // No processor-specific code: the same pixels on every machine.
    let options = DecoderOptions::default()
        .set_use_unsafe(false)
        .jpeg_set_out_colorspace(ColorSpace::RGB);
    let mut decoder = zune_jpeg::JpegDecoder::new_with_options(Cursor::new(bytes), options);
    decoder.decode_headers().map_err(|_| unreadable(what))?;
    let info = decoder.info().ok_or_else(|| unreadable(what))?;
    let (width, height) = (u32::from(info.width), u32::from(info.height));
    let size = fits(width, height, 3, what)?;
    let turn = decoder.exif().map_or(1, |e| orientation(e));
    let icc = decoder.icc_profile();
    let data = decoder.decode().map_err(|_| unreadable(what))?;
    if data.len() != size {
        return Err(unreadable(what));
    }
    let (data, width, height) = if turn == 1 {
        (data, width, height)
    } else {
        upright(&data, width, height, 3, turn)
    };
    Ok(Raster {
        width,
        height,
        channels: 3,
        wide: false,
        data,
        colour: Colour {
            icc,
            ..Colour::default()
        },
        lossy: true,
    })
}

fn decode_webp(bytes: &[u8], what: &str) -> Result<Raster, String> {
    let mut decoder =
        image_webp::WebPDecoder::new(Cursor::new(bytes)).map_err(|_| unreadable(what))?;
    if decoder.is_animated() {
        return Err(animated(what));
    }
    let (width, height) = decoder.dimensions();
    let channels = if decoder.has_alpha() { 4 } else { 3 };
    let size = fits(width, height, channels, what)?;
    decoder.set_memory_limit(MAX_DECODED_BYTES);
    if decoder
        .exif_metadata()
        .map_err(|_| unreadable(what))?
        .is_some_and(|e| orientation(&e) != 1)
    {
        return Err(rotated(what));
    }
    let icc = decoder.icc_profile().map_err(|_| unreadable(what))?;
    let lossy = decoder.is_lossy();
    if decoder.output_buffer_size() != Some(size) {
        return Err(unreadable(what));
    }
    let mut data = vec![0u8; size];
    decoder
        .read_image(&mut data)
        .map_err(|_| unreadable(what))?;
    Ok(Raster {
        width,
        height,
        channels,
        wide: false,
        data,
        colour: Colour {
            icc,
            ..Colour::default()
        },
        lossy,
    })
}

fn decode_gif(bytes: &[u8], what: &str) -> Result<Raster, String> {
    let mut options = gif::DecodeOptions::new();
    options.set_color_output(gif::ColorOutput::RGBA);
    if let Some(limit) = std::num::NonZeroU64::new(MAX_DECODED_BYTES as u64) {
        options.set_memory_limit(gif::MemoryLimit::Bytes(limit));
    }
    // The screen size sits in the first ten bytes; it is held against the
    // limits before the decoder reads anything.
    let stated = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u32::from(u16::from_le_bytes([b[0], b[1]])))
    };
    let (Some(width), Some(height)) = (stated(6), stated(8)) else {
        return Err(unreadable(what));
    };
    let size = fits(width, height, 4, what)?;
    let mut decoder = options
        .read_info(Cursor::new(bytes))
        .map_err(|_| unreadable(what))?;
    if (u32::from(decoder.width()), u32::from(decoder.height())) != (width, height) {
        return Err(unreadable(what));
    }
    // The first frame, placed on a transparent screen as a browser shows it.
    let mut data = vec![0u8; size];
    {
        let frame = decoder
            .read_next_frame()
            .map_err(|_| unreadable(what))?
            .ok_or_else(|| unreadable(what))?;
        let (fw, fh) = (usize::from(frame.width), usize::from(frame.height));
        let (left, top) = (usize::from(frame.left), usize::from(frame.top));
        if frame.buffer.len() != fw * fh * 4 {
            return Err(unreadable(what));
        }
        // A frame may state a place partly or wholly off the screen.
        let (w, h) = (width as usize, height as usize);
        let visible = fw.min(w.saturating_sub(left));
        let rows = if visible == 0 {
            0
        } else {
            fh.min(h.saturating_sub(top))
        };
        for y in 0..rows {
            let from = y * fw * 4;
            let to = ((top + y) * w + left) * 4;
            data[to..to + visible * 4].copy_from_slice(&frame.buffer[from..from + visible * 4]);
        }
    }
    match decoder.read_next_frame() {
        Ok(None) => {}
        Ok(Some(_)) => return Err(animated(what)),
        Err(_) => return Err(unreadable(what)),
    }
    Ok(Raster {
        width,
        height,
        channels: 4,
        wide: false,
        data,
        colour: Colour::default(),
        lossy: false,
    })
}

/// Decodes an original of any of the four screenshot formats.
fn decode(bytes: &[u8], what: &str) -> Result<Raster, String> {
    if bytes.len() > MAX_UPLOAD_BYTES {
        return Err(format!("{what} is too large to redact."));
    }
    match files::sniff_image(bytes) {
        Some("image/png") => decode_png(bytes, what),
        Some("image/jpeg") => decode_jpeg(bytes, what),
        Some("image/webp") => decode_webp(bytes, what),
        Some("image/gif") => decode_gif(bytes, what),
        _ => Err(unreadable(what)),
    }
}

/// Between one and [`MAX_REGIONS`] boxes: what can be said before the
/// picture is read.
pub fn check_count(regions: &[Region]) -> Result<(), &'static str> {
    if regions.is_empty() {
        return Err(MSG_NO_BOX);
    }
    if regions.len() > MAX_REGIONS {
        return Err(MSG_TOO_MANY);
    }
    Ok(())
}

/// Between one and [`MAX_REGIONS`] boxes, all inside `width` by `height`.
fn check_boxes(regions: &[Region], width: u32, height: u32) -> Result<(), &'static str> {
    check_count(regions)?;
    if regions.iter().any(|r| {
        r.w == 0
            || r.h == 0
            || r.x.checked_add(r.w).is_none_or(|right| right > width)
            || r.y.checked_add(r.h).is_none_or(|bottom| bottom > height)
    }) {
        return Err(MSG_OUTSIDE);
    }
    Ok(())
}

/// What can be said about a redacted copy from its first bytes: it starts
/// like a PNG and its boxes lie inside the size it states. Returns that size.
/// The import uses this on every copy in a handoff file; [`verify`] does the
/// real work on the ones it is about to store.
pub fn check_copy(bytes: &[u8], regions: &[Region]) -> Result<(u32, u32), &'static str> {
    let (width, height) = png_size(bytes).ok_or(MSG_NOT_PNG)?;
    check_boxes(regions, width, height)?;
    Ok((width, height))
}

/// Paints every box opaque black. The boxes are inside the picture.
fn paint(raster: &mut Raster, regions: &[Region]) {
    let size = raster.pixel_bytes();
    let line = raster.width as usize * size;
    // Colour samples are zero; an alpha sample, when there is one, is full.
    let mut black = vec![0u8; size];
    if raster.channels == 2 || raster.channels == 4 {
        let alpha = size - if raster.wide { 2 } else { 1 };
        black[alpha..].fill(0xFF);
    }
    for r in regions {
        for y in r.y..r.y + r.h {
            let start = y as usize * line + r.x as usize * size;
            for pixel in raster.data[start..start + r.w as usize * size].chunks_exact_mut(size) {
                pixel.copy_from_slice(&black);
            }
        }
    }
}

fn encode(raster: &Raster) -> Result<Vec<u8>, String> {
    let failed = |_| "The redacted copy could not be written.".to_owned();
    let mut info = png::Info::with_size(raster.width, raster.height);
    info.color_type = match raster.channels {
        1 => png::ColorType::Grayscale,
        2 => png::ColorType::GrayscaleAlpha,
        3 => png::ColorType::Rgb,
        _ => png::ColorType::Rgba,
    };
    info.bit_depth = if raster.wide {
        png::BitDepth::Sixteen
    } else {
        png::BitDepth::Eight
    };
    info.icc_profile = raster.colour.icc.as_deref().map(Into::into);
    info.srgb = raster.colour.srgb;
    info.source_gamma = raster.colour.gamma;
    info.source_chromaticities = raster.colour.chromaticities;
    let mut out = Vec::new();
    let mut encoder = png::Encoder::with_info(&mut out, info).map_err(failed)?;
    // The copy is written once and then read by everyone, on every view and
    // in every handoff file: the smaller file is worth the slower write.
    encoder.set_compression(png::Compression::Balanced);
    let mut writer = encoder.write_header().map_err(failed)?;
    writer.write_image_data(&raster.data).map_err(failed)?;
    writer.finish().map_err(failed)?;
    Ok(out)
}

/// A redacted copy made here.
#[derive(Debug)]
pub struct Made {
    /// The copy, a PNG.
    pub png: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

/// Makes the redacted copy of `original`: its pixels with `regions` painted
/// black, as a PNG. `seen` is the size the browser showed the picture at;
/// when it is not the size decoded here the boxes were drawn on something
/// else, and nothing is made.
fn make(original: &[u8], regions: &[Region], seen: Option<(u32, u32)>) -> Result<Made, String> {
    let mut raster = decode(original, "The screenshot")?;
    if let Some((w, h)) = seen
        && (w, h) != (raster.width, raster.height)
    {
        return Err(format!(
            "The browser showed this screenshot as {w} by {h} pixels, but it is stored as {} by {}, so the boxes would land in the wrong place. Nothing was redacted.",
            raster.width, raster.height
        ));
    }
    check_boxes(regions, raster.width, raster.height)?;
    paint(&mut raster, regions);
    Ok(Made {
        png: encode(&raster)?,
        width: raster.width,
        height: raster.height,
    })
}

/// Checks that `copy` is `original` with `regions` painted black and nothing
/// else changed. The error names the rule that failed.
fn verify(original: &[u8], copy: &[u8], regions: &[Region]) -> Result<(), String> {
    const COPY: &str = "The redacted copy";
    if png_size(copy).is_none() {
        return Err(MSG_NOT_PNG.to_owned());
    }
    if copy.len() > MAX_UPLOAD_BYTES {
        return Err(format!("{COPY} is too large."));
    }
    let copy = decode_png(copy, COPY)?;
    let mut expected = decode(original, "The original screenshot")?;
    if (copy.width, copy.height) != (expected.width, expected.height) {
        return Err(format!(
            "{COPY} is {} by {} pixels and the original {} by {}: a copy must have the size of the original.",
            copy.width, copy.height, expected.width, expected.height
        ));
    }
    check_boxes(regions, expected.width, expected.height)?;
    if copy.wide != expected.wide {
        return Err(format!(
            "{COPY} does not have the bit depth of the original, so it is not the original with boxes painted on."
        ));
    }
    paint(&mut expected, regions);
    // A copy made by the same decoder is the same bytes.
    if copy.channels == expected.channels && copy.data == expected.data {
        return Ok(());
    }
    let tolerance = if expected.lossy { LOSSY_TOLERANCE } else { 0 };
    let width = expected.width as usize;
    let mut boxed = vec![false; width];
    for y in 0..expected.height {
        boxed.fill(false);
        for r in regions.iter().filter(|r| r.y <= y && y - r.y < r.h) {
            boxed[r.x as usize..(r.x + r.w) as usize].fill(true);
        }
        let (got, want) = (copy.row(y), expected.row(y));
        for (x, inside) in boxed.iter().enumerate() {
            let (g, w) = (copy.rgba(got, x), expected.rgba(want, x));
            if g == w {
                continue;
            }
            if *inside {
                return Err(format!(
                    "{COPY} does not hide what its boxes say: the pixel at {x}, {y} is inside a box and is not black."
                ));
            }
            if g.iter().zip(&w).any(|(a, b)| a.abs_diff(*b) > tolerance) {
                return Err(format!(
                    "{COPY} differs from the original outside its boxes, first at pixel {x}, {y}: it is not the original with boxes painted on."
                ));
            }
        }
    }
    Ok(())
}

/// Runs decoding work on a blocking thread, [`AT_ONCE`] at a time. A panic
/// in a decoder refuses the image.
async fn off_runtime<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    static TURNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(AT_ONCE);
    let failed = || "The image could not be read.".to_owned();
    let turn = TURNS.acquire().await.map_err(|_| failed())?;
    // The turn goes with the work, so it is held until the thread is done
    // even if the request that asked is gone.
    tokio::task::spawn_blocking(move || {
        let _turn = turn;
        work()
    })
    .await
    .unwrap_or_else(|_| Err(failed()))
}

/// [`make`], off the async runtime.
pub async fn make_copy(
    original: Vec<u8>,
    regions: Vec<Region>,
    seen: Option<(u32, u32)>,
) -> Result<Made, String> {
    off_runtime(move || make(&original, &regions, seen)).await
}

/// [`verify`], off the async runtime.
pub async fn verify_copy(
    original: Vec<u8>,
    copy: Vec<u8>,
    regions: Vec<Region>,
) -> Result<(), String> {
    off_runtime(move || verify(&original, &copy, &regions)).await
}

/// Pictures for the tests here and in the modules that store copies.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A picture with a different value in every sample, none of them black.
    pub(super) fn picture(
        width: u32,
        height: u32,
        channels: usize,
        wide: bool,
        seed: u8,
    ) -> Raster {
        let size = channels * if wide { 2 } else { 1 };
        let mut data = Vec::with_capacity(width as usize * height as usize * size);
        for y in 0..height {
            for x in 0..width {
                for c in 0..size as u32 {
                    let v = (x * 7 + y * 13 + c * 29 + u32::from(seed) * 31) % 200 + 40;
                    data.push(v as u8);
                }
            }
        }
        Raster {
            width,
            height,
            channels,
            wide,
            data,
            colour: Colour::default(),
            lossy: false,
        }
    }

    /// A real RGB PNG of `width` by `height`; `seed` changes its pixels.
    pub(crate) fn png(width: u32, height: u32, seed: u8) -> Vec<u8> {
        encode(&picture(width, height, 3, false, seed)).unwrap()
    }

    /// The pixels of a PNG as red, green, blue and alpha, row by row.
    pub(crate) fn pixels(png: &[u8]) -> (u32, u32, Vec<[u16; 4]>) {
        let r = decode_png(png, "The test picture").unwrap();
        let mut out = Vec::new();
        for y in 0..r.height {
            let row = r.row(y);
            out.extend((0..r.width as usize).map(|x| r.rgba(row, x)));
        }
        (r.width, r.height, out)
    }

    /// The same pixels as `png` in a file with other bytes.
    pub(crate) fn written_again(png: &[u8]) -> Vec<u8> {
        let mut r = decode_png(png, "The test picture").unwrap();
        r.colour.gamma = Some(png::ScaledFloat::new(0.5));
        let out = encode(&r).unwrap();
        assert_ne!(out, png);
        out
    }

    /// `png` with the first sample of the pixel at `x`, `y` changed by one.
    pub(crate) fn with_pixel_changed(png: &[u8], x: u32, y: u32) -> Vec<u8> {
        let mut r = decode_png(png, "The test picture").unwrap();
        let at = (y * r.width + x) as usize * r.pixel_bytes();
        r.data[at] ^= 1;
        encode(&r).unwrap()
    }

    /// Whether `copy` is `original` with exactly `regions` painted black.
    pub(crate) fn is_redacted(original: &[u8], copy: &[u8], regions: &[Region]) -> bool {
        verify(original, copy, regions).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{picture, pixels};
    use super::*;

    const JPEG: &[u8] = include_bytes!("../../tests/fixtures/redaction/shot.jpg");
    const GIF: &[u8] = include_bytes!("../../tests/fixtures/redaction/shot.gif");
    const WEBP_LOSSY: &[u8] = include_bytes!("../../tests/fixtures/redaction/lossy.webp");
    const WEBP_LOSSLESS: &[u8] = include_bytes!("../../tests/fixtures/redaction/lossless.webp");
    const GIF_ANIMATED: &[u8] = include_bytes!("../../tests/fixtures/redaction/anim.gif");
    const WEBP_ANIMATED: &[u8] = include_bytes!("../../tests/fixtures/redaction/anim.webp");

    const BOXES: [Region; 2] = [
        Region {
            x: 3,
            y: 2,
            w: 10,
            h: 5,
        },
        // Overlaps the first and touches the right and bottom edges.
        Region {
            x: 8,
            y: 4,
            w: 40,
            h: 28,
        },
    ];

    fn inside(x: u32, y: u32, regions: &[Region]) -> bool {
        regions
            .iter()
            .any(|r| x >= r.x && x - r.x < r.w && y >= r.y && y - r.y < r.h)
    }

    /// A PNG the encoder here never writes: a palette, with or without
    /// transparency, or grey at one bit.
    fn odd_png(colour: png::ColorType, depth: png::BitDepth, trns: bool) -> Vec<u8> {
        let (w, h) = (48u32, 32u32);
        let mut out = Vec::new();
        let mut encoder = png::Encoder::new(&mut out, w, h);
        encoder.set_color(colour);
        encoder.set_depth(depth);
        if colour == png::ColorType::Indexed {
            let palette: Vec<u8> = (0..16u8)
                .flat_map(|i| [i * 15 + 9, 200 - i * 9, 77])
                .collect();
            encoder.set_palette(palette);
            if trns {
                encoder.set_trns(vec![255, 128, 0, 200]);
            }
        }
        let mut writer = encoder.write_header().unwrap();
        let data: Vec<u8> = match depth {
            // 48 pixels are 6 bytes a row at one bit and 24 at four.
            png::BitDepth::One => (0..h * 6).map(|i| (i * 37 % 251) as u8).collect(),
            png::BitDepth::Four => (0..h * 24).map(|i| (i * 37 % 251) as u8).collect(),
            _ => (0..w * h).map(|i| (i % 16) as u8).collect(),
        };
        writer.write_image_data(&data).unwrap();
        writer.finish().unwrap();
        out
    }

    /// Checks rule (a) and rule (b) pixel by pixel, without `verify`.
    fn assert_redacted(original: &[u8], copy: &[u8], regions: &[Region], tolerance: u16) {
        let source = decode(original, "The original").unwrap();
        let (w, h, got) = pixels(copy);
        assert_eq!((w, h), (source.width, source.height));
        let opaque = if source.wide { u16::MAX } else { 255 };
        for y in 0..h {
            let row = source.row(y);
            for x in 0..w {
                let g = got[(y * w + x) as usize];
                if inside(x, y, regions) {
                    assert_eq!(g, [0, 0, 0, opaque], "inside a box at {x}, {y}");
                } else {
                    let want = source.rgba(row, x as usize);
                    assert!(
                        g.iter()
                            .zip(&want)
                            .all(|(a, b)| a.abs_diff(*b) <= tolerance),
                        "outside the boxes at {x}, {y}: {g:?} is not {want:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_copy_made_here_is_the_original_with_black_boxes() {
        let mut originals: Vec<(&str, Vec<u8>)> = vec![
            ("grey", encode(&picture(48, 32, 1, false, 1)).unwrap()),
            (
                "grey and alpha",
                encode(&picture(48, 32, 2, false, 2)).unwrap(),
            ),
            ("rgb", encode(&picture(48, 32, 3, false, 3)).unwrap()),
            ("rgba", encode(&picture(48, 32, 4, false, 4)).unwrap()),
            ("16-bit grey", encode(&picture(48, 32, 1, true, 5)).unwrap()),
            ("16-bit rgb", encode(&picture(48, 32, 3, true, 6)).unwrap()),
            ("16-bit rgba", encode(&picture(48, 32, 4, true, 7)).unwrap()),
            (
                "palette",
                odd_png(png::ColorType::Indexed, png::BitDepth::Four, false),
            ),
            (
                "palette with transparency",
                odd_png(png::ColorType::Indexed, png::BitDepth::Eight, true),
            ),
            (
                "1-bit grey",
                odd_png(png::ColorType::Grayscale, png::BitDepth::One, false),
            ),
        ];
        originals.push(("gif", GIF.to_vec()));
        originals.push(("lossless webp", WEBP_LOSSLESS.to_vec()));
        originals.push(("lossy webp", WEBP_LOSSY.to_vec()));
        originals.push(("jpeg", JPEG.to_vec()));
        for (name, original) in originals {
            let made =
                make(&original, &BOXES, Some((48, 32))).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!((made.width, made.height), (48, 32), "{name}");
            assert_eq!(files::sniff_image(&made.png), Some("image/png"), "{name}");
            // Exact for every format: the copy comes from this decoding.
            assert_redacted(&original, &made.png, &BOXES, 0);
            verify(&original, &made.png, &BOXES).unwrap_or_else(|e| panic!("{name}: {e}"));
            // The same boxes in another order, or one more box, are not these boxes.
            let fewer = [BOXES[0]];
            assert!(verify(&original, &made.png, &fewer).is_err(), "{name}");
        }
    }

    #[test]
    fn a_copy_that_hides_nothing_is_refused() {
        // The original itself, written again so the files differ: the check
        // that used to stand in for this one (not the same bytes) passes it.
        let original = testing::png(48, 32, 1);
        let copy = testing::written_again(&original);
        let why = verify(&original, &copy, &BOXES).unwrap_err();
        assert!(why.contains("inside a box and is not black"), "{why}");
        // One pixel of one box left as it was is enough.
        let mut nearly = decode(&original, "x").unwrap();
        paint(&mut nearly, &BOXES);
        let at = (31 * 48 + 47) * 3;
        nearly.data[at] = 1;
        let why = verify(&original, &encode(&nearly).unwrap(), &BOXES).unwrap_err();
        assert!(why.contains("pixel at 47, 31 is inside a box"), "{why}");
        // Painted, but not opaque: what is under it could show through.
        let rgba = encode(&picture(48, 32, 4, false, 9)).unwrap();
        let mut clear = decode(&rgba, "x").unwrap();
        paint(&mut clear, &BOXES);
        clear.data[(2 * 48 + 3) * 4 + 3] = 0;
        let why = verify(&rgba, &encode(&clear).unwrap(), &BOXES).unwrap_err();
        assert!(why.contains("pixel at 3, 2 is inside a box"), "{why}");
    }

    #[test]
    fn a_copy_with_a_changed_pixel_outside_the_boxes_is_refused() {
        let original = testing::png(48, 32, 1);
        let mut changed = decode(&original, "x").unwrap();
        paint(&mut changed, &BOXES);
        // The last channel of the pixel at 1, 0, by the smallest step.
        changed.data[5] ^= 1;
        let why = verify(&original, &encode(&changed).unwrap(), &BOXES).unwrap_err();
        assert!(
            why.contains("differs from the original outside its boxes, first at pixel 1, 0"),
            "{why}"
        );
        // 16-bit: a change in the low byte only.
        let wide = encode(&picture(48, 32, 3, true, 2)).unwrap();
        let mut changed = decode(&wide, "x").unwrap();
        paint(&mut changed, &BOXES);
        changed.data[1] ^= 1;
        let why = verify(&wide, &encode(&changed).unwrap(), &BOXES).unwrap_err();
        assert!(why.contains("first at pixel 0, 0"), "{why}");
        // Another picture altogether under the same boxes.
        let mut other = decode(&testing::png(48, 32, 2), "x").unwrap();
        paint(&mut other, &BOXES);
        assert!(verify(&original, &encode(&other).unwrap(), &BOXES).is_err());
    }

    #[test]
    fn a_copy_of_another_size_depth_or_type_is_refused() {
        let original = testing::png(48, 32, 1);
        let small = [Region {
            x: 1,
            y: 1,
            w: 4,
            h: 4,
        }];
        let other_size = make(&testing::png(40, 32, 1), &small, None).unwrap();
        let why = verify(&original, &other_size.png, &small).unwrap_err();
        assert!(why.contains("must have the size of the original"), "{why}");
        let wide = make(&encode(&picture(48, 32, 3, true, 1)).unwrap(), &small, None).unwrap();
        let why = verify(&original, &wide.png, &small).unwrap_err();
        assert!(why.contains("bit depth"), "{why}");
        for not_png in [JPEG, GIF, WEBP_LOSSY, &b"plain text"[..], &[][..]] {
            assert_eq!(verify(&original, not_png, &small).unwrap_err(), MSG_NOT_PNG);
        }
        // An original that is no image at all.
        assert!(verify(b"not an image", &other_size.png, &small).is_err());
    }

    #[test]
    fn a_copy_stored_with_other_channels_is_compared_by_colour() {
        // What a browser's canvas wrote before the server made the copy:
        // RGBA for an RGB original. Same colours, so it holds.
        let original = testing::png(48, 32, 1);
        let mut painted = decode(&original, "x").unwrap();
        paint(&mut painted, &BOXES);
        let mut rgba = picture(48, 32, 4, false, 0);
        let from = painted.data.as_chunks::<3>().0;
        for (to, from) in rgba.data.as_chunks_mut::<4>().0.iter_mut().zip(from) {
            *to = [from[0], from[1], from[2], 255];
        }
        verify(&original, &encode(&rgba).unwrap(), &BOXES).unwrap();
        rgba.data[3] = 254;
        assert!(verify(&original, &encode(&rgba).unwrap(), &BOXES).is_err());
    }

    #[test]
    fn a_lossy_original_allows_a_rounding_step_outside_the_boxes_only() {
        for (name, original, lossy) in [
            ("jpeg", JPEG, true),
            ("lossy webp", WEBP_LOSSY, true),
            ("lossless webp", WEBP_LOSSLESS, false),
            ("gif", GIF, false),
        ] {
            assert_eq!(decode(original, "x").unwrap().lossy, lossy, "{name}");
            let made = make(original, &BOXES, None).unwrap();
            let step = |at: usize, by: u8| {
                let mut copy = decode_png(&made.png, "x").unwrap();
                let v = &mut copy.data[at];
                *v = if *v > 128 { *v - by } else { *v + by };
                verify(original, &encode(&copy).unwrap(), &BOXES)
            };
            // Outside every box: the first sample of the picture.
            let within = step(0, LOSSY_TOLERANCE as u8);
            assert_eq!(within.is_ok(), lossy, "{name}: {within:?}");
            let beyond = step(0, LOSSY_TOLERANCE as u8 + 1).unwrap_err();
            assert!(beyond.contains("outside its boxes"), "{name}: {beyond}");
            // Inside a box nothing is allowed, whatever the format.
            let size = decode_png(&made.png, "x").unwrap().pixel_bytes();
            let boxed = step((4 * 48 + 20) * size, 1).unwrap_err();
            assert!(boxed.contains("inside a box"), "{name}: {boxed}");
        }
    }

    /// SHA-256 of what the JPEG and lossy WebP fixtures decode to. A copy of
    /// such an original made by another RFWT is held against this RFWT's
    /// decoding, so a new decoder version that changes these pixels by more
    /// than [`LOSSY_TOLERANCE`] would refuse handoff files from RFWTs that
    /// still run the old one. If this fails after a dependency update,
    /// compare the old and new pixels before accepting the new hashes.
    #[test]
    fn lossy_decoding_has_not_changed() {
        let digest = |bytes: &[u8]| files::sha256_hex(&decode(bytes, "x").unwrap().data);
        assert_eq!(
            digest(JPEG),
            "12b004adad79ce365c4e924b6c41ab861ca02a32177227765af93b9c8ef71b61"
        );
        assert_eq!(
            digest(WEBP_LOSSY),
            "e5273ecc98da5e003cb680f2708dbcb7f6c4f5084daf4d9925a7affe340d8e9e"
        );
    }

    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        // The decoder is told to skip checksums nowhere, so make a real one.
        let mut crc = 0xFFFF_FFFFu32;
        for b in kind.iter().chain(data) {
            crc ^= u32::from(*b);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
            }
        }
        let mut out = (data.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&(!crc).to_be_bytes());
        out
    }

    /// `png` with a chunk put in right after its header.
    fn with_chunk(png: &[u8], kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = png[..33].to_vec();
        out.extend(chunk(kind, data));
        out.extend_from_slice(&png[33..]);
        out
    }

    /// An EXIF block that only states an orientation.
    fn exif(orientation: u8) -> Vec<u8> {
        let mut v = b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0".to_vec();
        v.extend_from_slice(&[orientation, 0, 0, 0, 0, 0, 0]);
        v
    }

    /// The JPEG fixture with its own EXIF block replaced by `exif`.
    fn jpeg_with_exif(exif: &[u8]) -> Vec<u8> {
        // SOI, the JFIF segment (18 bytes), then the fixture's EXIF segment.
        assert_eq!(&JPEG[20..22], &[0xFF, 0xE1]);
        let old = usize::from(u16::from_be_bytes([JPEG[22], JPEG[23]]));
        let mut out = JPEG[..20].to_vec();
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&(exif.len() as u16 + 8).to_be_bytes());
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(exif);
        out.extend_from_slice(&JPEG[22 + old..]);
        out
    }

    #[test]
    fn animated_pictures_are_refused() {
        for (name, bytes) in [("gif", GIF_ANIMATED), ("webp", WEBP_ANIMATED)] {
            let why = make(bytes, &BOXES, None).unwrap_err();
            assert!(why.contains("is animated"), "{name}: {why}");
        }
        // An animated PNG: the animation chunk says two frames.
        let apng = with_chunk(&testing::png(48, 32, 1), b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]);
        let why = make(&apng, &BOXES, None).unwrap_err();
        assert!(why.contains("is animated"), "{why}");
        // As a copy it is refused too.
        assert!(verify(&testing::png(48, 32, 1), &apng, &BOXES).is_err());
    }

    #[test]
    fn a_rotated_jpeg_is_turned_upright_and_other_rotated_formats_are_refused() {
        assert_eq!(orientation(&exif(6)), 6);
        assert_eq!(orientation(&exif(0)), 1);
        assert_eq!(orientation(&exif(9)), 1);
        assert_eq!(
            orientation(b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x03\0\0\0"),
            3
        );
        for garbage in [
            &b""[..],
            b"MM",
            b"MM\0*\xFF\xFF\xFF\xFF",
            b"MM\0*\0\0\0\x08\xFF\xFF",
        ] {
            assert_eq!(orientation(garbage), 1);
        }

        let plain = decode(&jpeg_with_exif(&exif(1)), "x").unwrap();
        assert_eq!((plain.width, plain.height), (48, 32));
        let at = |r: &Raster, x: u32, y: u32| r.rgba(r.row(y), x as usize);
        for turn in 2..=8u8 {
            let turned = decode(&jpeg_with_exif(&exif(turn)), "x").unwrap();
            let (w, h) = (48u32, 32u32);
            let expected = if turn >= 5 { (h, w) } else { (w, h) };
            assert_eq!(
                (turned.width, turned.height),
                expected,
                "orientation {turn}"
            );
            for (sx, sy) in [(0, 0), (47, 0), (0, 31), (47, 31), (5, 9), (30, 20)] {
                let (dx, dy) = match turn {
                    2 => (w - 1 - sx, sy),
                    3 => (w - 1 - sx, h - 1 - sy),
                    4 => (sx, h - 1 - sy),
                    5 => (sy, sx),
                    6 => (h - 1 - sy, sx),
                    7 => (h - 1 - sy, w - 1 - sx),
                    _ => (sy, w - 1 - sx),
                };
                assert_eq!(
                    at(&turned, dx, dy),
                    at(&plain, sx, sy),
                    "orientation {turn}"
                );
            }
        }
        // Rotated a quarter turn, the browser shows 32 by 48: boxes drawn on
        // that are painted on that, and the copy is that size.
        let sideways = jpeg_with_exif(&exif(6));
        let tall = [Region {
            x: 2,
            y: 40,
            w: 30,
            h: 8,
        }];
        let made = make(&sideways, &tall, Some((32, 48))).unwrap();
        assert_eq!((made.width, made.height), (32, 48));
        assert_redacted(&sideways, &made.png, &tall, 0);
        let why = make(&sideways, &BOXES, Some((48, 32))).unwrap_err();
        assert!(why.contains("showed this screenshot as 48 by 32"), "{why}");

        let png = with_chunk(&testing::png(48, 32, 1), b"eXIf", &exif(6));
        let why = make(&png, &BOXES, None).unwrap_err();
        assert!(why.contains("stored rotated"), "{why}");
        make(
            &with_chunk(&testing::png(48, 32, 1), b"eXIf", &exif(1)),
            &BOXES,
            None,
        )
        .unwrap();
    }

    #[test]
    fn the_copy_keeps_the_colour_profile_and_no_other_metadata() {
        let mut source = picture(48, 32, 3, false, 1);
        source.colour.icc = Some(b"not a real profile, but carried all the same".to_vec());
        let plain = encode(&source).unwrap();
        let original = with_chunk(&plain, b"tEXt", b"Comment\0internal host db01.corp.example");
        assert!(original.windows(4).any(|w| w == b"db01"));
        let made = make(&original, &BOXES, None).unwrap();
        assert!(!made.png.windows(4).any(|w| w == b"db01"));
        assert!(!made.png.windows(4).any(|w| w == b"tEXt"));
        let copy = decode_png(&made.png, "x").unwrap();
        assert_eq!(copy.colour.icc, source.colour.icc);
        // The JPEG fixture's EXIF block does not travel either.
        let made = make(JPEG, &BOXES, None).unwrap();
        assert!(!made.png.windows(4).any(|w| w == b"eXIf" || w == b"Exif"));
    }

    #[test]
    fn boxes_are_counted_and_must_lie_inside() {
        let original = testing::png(48, 32, 1);
        let b = |x, y, w, h| Region { x, y, w, h };
        assert_eq!(make(&original, &[], None).unwrap_err(), MSG_NO_BOX);
        assert_eq!(
            make(&original, &vec![b(0, 0, 1, 1); MAX_REGIONS + 1], None).unwrap_err(),
            MSG_TOO_MANY
        );
        make(&original, &vec![b(0, 0, 1, 1); MAX_REGIONS], None).unwrap();
        for outside in [
            b(0, 0, 49, 1),
            b(0, 0, 1, 33),
            b(48, 0, 1, 1),
            b(0, 0, 0, 5),
            b(0, 0, 5, 0),
            b(u32::MAX, 0, 2, 1),
            b(1, u32::MAX, 1, 2),
        ] {
            assert_eq!(make(&original, &[outside], None).unwrap_err(), MSG_OUTSIDE);
            let whole = make(&original, &[b(0, 0, 48, 32)], None).unwrap();
            assert_eq!(
                verify(&original, &whole.png, &[outside]).unwrap_err(),
                MSG_OUTSIDE
            );
            assert_eq!(check_copy(&whole.png, &[outside]), Err(MSG_OUTSIDE));
        }
        assert_eq!(check_copy(b"GIF89a", &[b(0, 0, 1, 1)]), Err(MSG_NOT_PNG));
        assert_eq!(check_copy(&original, &[b(47, 31, 1, 1)]), Ok((48, 32)));
    }

    /// A header of each format that states a size, with nothing after it.
    fn headers(width: u32, height: u32) -> Vec<(&'static str, Vec<u8>)> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = width.to_be_bytes().to_vec();
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend(chunk(b"IHDR", &ihdr));
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(&(width as u16).to_le_bytes());
        gif.extend_from_slice(&(height as u16).to_le_bytes());
        gif.extend_from_slice(&[0, 0, 0]);
        // The fixture's own size fields, overwritten.
        let mut jpeg = JPEG.to_vec();
        let sof = jpeg
            .windows(2)
            .position(|w| w == [0xFF, 0xC0])
            .expect("a baseline JPEG");
        jpeg[sof + 5..sof + 7].copy_from_slice(&(height as u16).to_be_bytes());
        jpeg[sof + 7..sof + 9].copy_from_slice(&(width as u16).to_be_bytes());
        // A lossless WebP header: 14 bits for each of width and height.
        let (w, h) = ((width - 1) & 0x3FFF, (height - 1) & 0x3FFF);
        let bits = w | (h << 14);
        let mut webp = b"RIFF\x12\0\0\0WEBPVP8L\x06\0\0\0\x2f".to_vec();
        webp.extend_from_slice(&bits.to_le_bytes());
        webp.push(0);
        vec![("png", png), ("gif", gif), ("jpeg", jpeg), ("webp", webp)]
    }

    #[test]
    fn a_picture_over_the_limits_is_refused_from_its_header() {
        // 16 000 by 16 000 is 256 million pixels: a gigabyte as RGBA. The
        // files hold a header and no pixels, so nothing can have been decoded
        // by the time each is refused, and the reason is the size.
        for (name, bytes) in headers(16_000, 16_000) {
            let started = std::time::Instant::now();
            let why = make(&bytes, &BOXES, None).unwrap_err();
            assert!(why.contains("too large to redact"), "{name}: {why}");
            assert!(started.elapsed().as_millis() < 500, "{name}");
        }
        // The same as a copy.
        let png = &headers(16_000, 16_000)[0].1;
        let why = verify(&testing::png(48, 32, 1), png, &BOXES).unwrap_err();
        assert!(why.contains("too large to redact"), "{why}");
        // PNG states its size in 32 bits.
        for (w, h) in [
            (u32::MAX, u32::MAX),
            (1 << 31, 1),
            (1, 1 << 31),
            (0, 5),
            (5, 0),
        ] {
            assert!(make(&headers(w.max(1), h.max(1))[0].1, &BOXES, None).is_err());
            let mut zero = headers(1, 1).remove(0).1;
            zero[16..20].copy_from_slice(&w.to_be_bytes());
            zero[20..24].copy_from_slice(&h.to_be_bytes());
            assert!(make(&zero, &BOXES, None).is_err());
        }
        // Inside the pixel limit but over the byte limit: 16-bit RGBA.
        assert!(fits(6000, 5000, 4, "x").is_ok());
        assert!(fits(6000, 5000, 8, "x").is_err());
        assert!(fits(7680, 4320, 4, "x").is_ok());
        // A file over the upload limit is not looked at.
        let mut long = testing::png(48, 32, 1);
        long.resize(MAX_UPLOAD_BYTES + 1, 0);
        assert!(make(&long, &BOXES, None).unwrap_err().contains("too large"));
    }

    #[test]
    fn hostile_files_never_panic() {
        let png = testing::png(48, 32, 1);
        let wide = encode(&picture(48, 32, 4, true, 1)).unwrap();
        let palette = odd_png(png::ColorType::Indexed, png::BitDepth::Eight, true);
        let good_copy = make(&png, &BOXES, None).unwrap().png;
        let files: [(&str, &[u8]); 9] = [
            ("png", &png),
            ("16-bit png", &wide),
            ("palette png", &palette),
            ("jpeg", JPEG),
            ("gif", GIF),
            ("animated gif", GIF_ANIMATED),
            ("lossy webp", WEBP_LOSSY),
            ("lossless webp", WEBP_LOSSLESS),
            ("animated webp", WEBP_ANIMATED),
        ];
        let mut tried = 0usize;
        // Whatever comes back, it comes back: a panic fails the test.
        // As an original, and (a PNG) as the copy of a good original.
        let mut try_one = |bytes: &[u8]| {
            let _ = make(bytes, &BOXES, None);
            if bytes.starts_with(b"\x89PNG") {
                let _ = verify(&png, bytes, &BOXES);
            }
            tried += 1;
        };
        for (name, file) in files {
            // Cut short at every length: nothing truncated makes a copy.
            for cut in 0..file.len() {
                try_one(&file[..cut]);
                if cut < file.len() / 2 {
                    assert!(
                        make(&file[..cut], &BOXES, None).is_err(),
                        "{name} cut at {cut}"
                    );
                }
            }
            // Every byte in turn inverted, and moved by one.
            for at in 0..file.len() {
                for change in [|b: u8| !b, |b: u8| b.wrapping_add(1)] {
                    let mut damaged = file.to_vec();
                    damaged[at] = change(damaged[at]);
                    try_one(&damaged);
                }
            }
            // Bytes that are not this file's after a good header, and the
            // file followed by rubbish.
            let mut noise = file[..file.len().min(64)].to_vec();
            noise.extend((0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
            try_one(&noise);
            let mut tail = file.to_vec();
            tail.extend_from_slice(&[0xFF; 512]);
            try_one(&tail);
        }
        for (w, h) in [(65_535, 65_535), (16_384, 16_384), (65_535, 1), (1, 65_535)] {
            for (_, bytes) in headers(w, h) {
                try_one(&bytes);
            }
        }
        for junk in [
            &b""[..],
            b"\x89PNG\r\n\x1a\n",
            b"\xFF\xD8\xFF",
            b"GIF89a",
            b"RIFF\0\0\0\0WEBP",
        ] {
            try_one(junk);
            assert!(make(junk, &BOXES, None).is_err());
        }
        assert!(verify(&png, &good_copy, &BOXES).is_ok());
        assert!(tried > 10_000, "{tried} files tried");
    }

    #[tokio::test]
    async fn the_work_runs_off_the_runtime_and_a_panic_refuses_the_image() {
        let png = testing::png(48, 32, 1);
        let made = make_copy(png.clone(), BOXES.to_vec(), Some((48, 32)))
            .await
            .unwrap();
        verify_copy(png.clone(), made.png.clone(), BOXES.to_vec())
            .await
            .unwrap();
        assert!(
            verify_copy(png.clone(), png.clone(), BOXES.to_vec())
                .await
                .is_err()
        );
        let refused: Result<(), String> = off_runtime(|| panic!("a decoder gave up")).await;
        assert_eq!(refused.unwrap_err(), "The image could not be read.");
        // The turn the panic held is free again: more than AT_ONCE still run.
        for _ in 0..AT_ONCE + 1 {
            make_copy(png.clone(), BOXES.to_vec(), None).await.unwrap();
        }
    }

    /// Not a test of behaviour: prints how long a full-screen picture takes.
    /// `cargo test -p rfwt-app --features ssr --locked -- --ignored --nocapture time_to`
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn time_to_make_and_verify_a_full_screen_copy() {
        use std::time::Instant;
        for (w, h) in [(1920u32, 1080u32), (3840, 2160)] {
            // Screenshot-like: flat panels and rows of small dark marks.
            let mut source = picture(w, h, 4, false, 0);
            let mut seed = 0x1234_5678u32;
            for y in 0..h {
                for x in 0..w {
                    let i = ((y * w + x) * 4) as usize;
                    let mut p = if y < 80 {
                        [30 + (x * 60 / w) as u8, 40, 90]
                    } else {
                        [255, 255, 255]
                    };
                    if y > 100 && y % 22 < 12 && x > 320 && x < w - 200 && x % 9 < 7 {
                        seed ^= seed << 13;
                        seed ^= seed >> 17;
                        seed ^= seed << 5;
                        if seed % 100 < 45 {
                            let g = (seed >> 8) as u8 % 90;
                            p = [g, g, g + 10];
                        }
                    }
                    source.data[i..i + 3].copy_from_slice(&p);
                    source.data[i + 3] = 255;
                }
            }
            let original = encode(&source).unwrap();
            let boxes = [
                Region {
                    x: 400,
                    y: 200,
                    w: 600,
                    h: 40,
                },
                Region {
                    x: 100,
                    y: 500,
                    w: 300,
                    h: 300,
                },
            ];
            let t = Instant::now();
            let made = make(&original, &boxes, Some((w, h))).unwrap();
            let make_time = t.elapsed();
            let t = Instant::now();
            verify(&original, &made.png, &boxes).unwrap();
            let verify_time = t.elapsed();
            // The slow path: a copy stored with other channels.
            let mut rgb = picture(w, h, 3, false, 0);
            let painted = decode_png(&made.png, "x").unwrap();
            let from = painted.data.as_chunks::<4>().0;
            for (to, from) in rgb.data.as_chunks_mut::<3>().0.iter_mut().zip(from) {
                *to = [from[0], from[1], from[2]];
            }
            let other = encode(&rgb).unwrap();
            let t = Instant::now();
            verify(&original, &other, &boxes).unwrap();
            let slow_time = t.elapsed();
            println!(
                "{w}x{h}: original {} bytes, copy {} bytes; make {make_time:?}, verify {verify_time:?}, verify pixel by pixel {slow_time:?}",
                original.len(),
                made.png.len()
            );
        }
    }
}
