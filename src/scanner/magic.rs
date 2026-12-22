//! Minimal magic-byte file type sniffing (no external libmagic).

use super::php;

// Sniff common image and file signatures from the first bytes.
pub fn sniff(data: &[u8]) -> &'static str {
    // Check known binary signatures first.
    let signature = sniff_signature(data);
    if signature != "unknown" {
        return signature;
    }
    // Report PHP when direct PHP markers are present in an otherwise unknown file.
    if php::has_php_evidence(data) {
        return "php";
    }
    // Report printable text files separately from unknown binary data.
    if is_probably_text(data) {
        return "text";
    }
    // Fallback when no known signature matches.
    "unknown"
}

// Sniff only known binary signatures (no content fallback scans).
pub fn sniff_signature(data: &[u8]) -> &'static str {
    // JPEG SOI marker followed by a marker prefix.
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return "jpeg";
    }
    // PNG signature.
    if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return "png";
    }
    // GIF87a or GIF89a header.
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return "gif";
    }
    // RIFF container with WEBP form type.
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return "webp";
    }
    // BMP header.
    if data.starts_with(b"BM") {
        return "bmp";
    }
    // TIFF little- or big-endian header.
    if data.starts_with(&[b'I', b'I', 0x2A, 0x00]) || data.starts_with(&[b'M', b'M', 0x00, 0x2A]) {
        return "tiff";
    }
    // ISO Base Media `ftyp` box: accept only HEIC/HEIF brands.
    if is_heic_brand(data) {
        return "heic";
    }
    // Document and executable signatures for context only.
    if data.starts_with(b"%PDF") {
        return "pdf";
    }
    if is_elf(data) {
        return "elf";
    }
    if data.starts_with(&[b'P', b'K', 0x03, 0x04]) {
        return "zip";
    }
    // Fallback for unknown or non-image binary formats.
    "unknown"
}

// Match the ELF signature at offset zero.
pub(super) fn is_elf(data: &[u8]) -> bool {
    // Accept the four-byte ELF magic regardless of class or architecture.
    data.starts_with(b"\x7fELF")
}

// Validate ftyp box and brand before labeling a file as HEIC/HEIF.
fn is_heic_brand(data: &[u8]) -> bool {
    // Need a complete ftyp box header and 4-byte major brand.
    if data.len() < 12 || &data[4..8] != b"ftyp" {
        return false;
    }
    // Only known HEIC/HEIF brands count; generic MP4 brands stay unknown.
    matches!(
        &data[8..12],
        b"heic"
            | b"heix"
            | b"hevc"
            | b"hevx"
            | b"heim"
            | b"heis"
            | b"hevm"
            | b"hevs"
            | b"mif1"
            | b"msf1"
    )
}

// Return true when bytes look like printable text rather than binary.
fn is_probably_text(data: &[u8]) -> bool {
    // Empty files count as text; inspect a bounded prefix to stay fast.
    if data.is_empty() {
        return true;
    }
    let sample = &data[..data.len().min(8192)];
    let mut text_bytes = 0usize;
    for &byte in sample {
        // NUL bytes are a strong binary indicator.
        if byte == 0 {
            return false;
        }
        // Count printable ASCII/UTF-8 bytes and common whitespace.
        if matches!(byte, b'\t' | b'\n' | b'\r') || (byte >= 0x20 && byte != 0x7f) {
            text_bytes += 1;
        }
    }
    // Require at least 85% text-like bytes.
    text_bytes * 100 >= sample.len() * 85
}

// Return true for raster image types relevant to polyglot checks.
pub fn is_image(kind: &str) -> bool {
    matches!(
        kind,
        "jpeg" | "png" | "gif" | "webp" | "bmp" | "tiff" | "heic"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_common_image_types() {
        // Recognizes each supported image header.
        assert_eq!(sniff(&[0xFF, 0xD8, 0xFF, 0xE0]), "jpeg");
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\nrest"), "png");
        assert_eq!(sniff(b"GIF89a"), "gif");
        assert_eq!(sniff(b"RIFF1234WEBPxxxx"), "webp");
        assert_eq!(sniff(b"BM1234"), "bmp");
        assert_eq!(sniff(b"II*\0"), "tiff");
        assert_eq!(sniff(b"\0\0\0\x18ftypheic"), "heic");
        assert_eq!(sniff_signature(b"\0\0\0\x18ftypisom"), "unknown");
    }

    #[test]
    fn classifies_non_images_text_php_and_unknown() {
        // Other formats, text, PHP, and random binary are distinguishable.
        assert_eq!(sniff(b"%PDF-1.7"), "pdf");
        assert_eq!(sniff(b"\x7fELF"), "elf");
        assert_eq!(sniff(b"PK\x03\x04"), "zip");
        assert_eq!(sniff(b"hello world\nplain text"), "text");
        assert_eq!(sniff(b"<?php echo 1;"), "php");
        assert_eq!(sniff(b"<?= $_GET['x'] ?>"), "php");
        assert_eq!(sniff(&[0x00, 0x01, 0xff, 0x88, 0x10]), "unknown");
        assert!(is_image("jpeg"));
        assert!(!is_image("pdf"));
    }
}
