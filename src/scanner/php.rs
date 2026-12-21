//! Built-in PHP and image-polyglot scanner.

use super::util;
use super::{magic, FileContext, Finding, Scanner};

// Dangerous tokens searched only when PHP content is present.
const DANGEROUS_TOKENS: &[&str] = &[
    "eval",
    "assert",
    "base64_decode",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "gzdeflate",
    "str_rot13",
    "strrev",
    "hex2bin",
    "convert_uu_decode",
    "urldecode",
    "rawurldecode",
    "shell_exec",
    "system",
    "passthru",
    "proc_open",
    "popen",
    "pcntl_exec",
    "create_function",
    "preg_replace",
    "call_user_func",
    "call_user_func_array",
    "array_map",
    "extract",
    "parse_str",
    "move_uploaded_file",
    "file_put_contents",
    "file_get_contents",
    "curl_exec",
    "fsockopen",
    "$_get",
    "$_post",
    "$_request",
    "$_cookie",
    "$_files",
    "$_server",
];

// Decode/decompress primitives commonly used in obfuscated PHP.
const OBFUSCATION_DECODE: &[&[u8]] = &[
    b"base64_decode",
    b"gzinflate",
    b"gzuncompress",
    b"gzdecode",
    b"gzdeflate",
    b"str_rot13",
    b"strrev",
    b"hex2bin",
    b"convert_uu_decode",
    b"urldecode",
    b"rawurldecode",
];

// Dynamic execution primitives commonly paired with decoding chains.
const OBFUSCATION_EXEC: &[&[u8]] = &[
    b"eval",
    b"assert",
    b"create_function",
    b"preg_replace",
    b"call_user_func",
];

// PHP scanner implementation.
pub struct PhpScanner;

impl Scanner for PhpScanner {
    // Scanner identifier used in config.
    fn name(&self) -> &'static str {
        "php"
    }

    // Inspect bytes for PHP tags, PHAR stub, image polyglot, and dangerous tokens.
    fn scan(&self, _ctx: &FileContext, data: &[u8]) -> Vec<Finding> {
        // Collect findings in deterministic order.
        let mut findings = Vec::new();

        // Detect standard <?php open tags with valid trailing delimiter.
        let has_php_tag = has_php_open_tag(data);
        if has_php_tag {
            findings.push(finding("php_open_tag"));
        }

        // Detect plausible <?= short echo code while ignoring binary noise.
        let has_short_echo = has_plausible_short_echo(data);
        if has_short_echo {
            findings.push(finding("php_short_echo"));
        }

        // Detect PHAR-style compiler halt stub.
        let has_phar = contains_ignore_ascii_case(data, b"__halt_compiler");
        if has_phar {
            findings.push(finding("phar_stub"));
        }

        // Flag executable PHP embedded inside a recognized image.
        let magic_kind = magic::sniff_signature(data);
        if magic::is_image(magic_kind) && (has_php_tag || has_short_echo || has_phar) {
            findings.push(finding("image_polyglot"));
        }

        // Scan dangerous tokens and obfuscation only when PHP markers were found.
        if has_php_tag || has_short_echo || has_phar {
            // Lowercase once for case-insensitive token matching.
            let lower = data.to_ascii_lowercase();
            for token in DANGEROUS_TOKENS {
                if util::contains(&lower, token.as_bytes()) {
                    findings.push(finding(&format!("dangerous_php_token:{token}")));
                }
            }
            // Detect common obfuscation chains without executing payloads.
            let decode_count = OBFUSCATION_DECODE
                .iter()
                .filter(|pattern| util::contains(&lower, pattern))
                .count();
            let has_exec = OBFUSCATION_EXEC
                .iter()
                .any(|pattern| util::contains(&lower, pattern));
            let hex_escapes = util::hex_escape_count(data);
            let chr_chain = util::count_occurrences(&lower, b"chr(", 8) >= 4;
            let long_b64 = util::longest_base64_run(data) >= 64;
            let obfuscated = (decode_count >= 1 && has_exec)
                || (decode_count >= 2 && (long_b64 || hex_escapes >= 4 || chr_chain))
                || (long_b64 && has_exec)
                || (hex_escapes >= 4 && has_exec)
                || (chr_chain && has_exec);
            if obfuscated {
                findings.push(finding("php_obfuscated"));
            }
        }

        findings
    }
}

// Return true when data contains direct PHP code markers (used by magic sniffing).
pub(crate) fn has_php_evidence(data: &[u8]) -> bool {
    // Any standard open tag, plausible short echo, or PHAR stub counts.
    has_php_open_tag(data)
        || has_plausible_short_echo(data)
        || contains_ignore_ascii_case(data, b"__halt_compiler")
}

// Build a PHP scanner finding with the scanner name filled in.
fn finding(code: &str) -> Finding {
    Finding {
        scanner: "php",
        code: code.to_string(),
    }
}

// Return true when data contains <?php followed by whitespace or EOF.
fn has_php_open_tag(data: &[u8]) -> bool {
    // Search every position for the case-insensitive tag.
    let needle = b"<?php";
    let mut offset = 0;
    while offset + needle.len() <= data.len() {
        // Compare the five-byte tag ignoring ASCII case.
        if data[offset..offset + needle.len()].eq_ignore_ascii_case(needle) {
            let next = offset + needle.len();
            // Valid tags end at EOF or whitespace after the tag.
            if next == data.len() || data[next].is_ascii_whitespace() {
                return true;
            }
        }
        offset += 1;
    }
    false
}

// Return true when data contains plausible <?= PHP code.
fn has_plausible_short_echo(data: &[u8]) -> bool {
    // Scan each literal <?= occurrence.
    let needle = b"<?=";
    let mut offset = 0;
    while offset + needle.len() <= data.len() {
        if &data[offset..offset + needle.len()] == needle {
            // Validate expression content after the tag.
            if is_plausible_short_echo(data, offset + needle.len()) {
                return true;
            }
        }
        offset += 1;
    }
    false
}

// Check whether bytes after <?= look like a PHP expression rather than binary noise.
fn is_plausible_short_echo(data: &[u8], start: usize) -> bool {
    // Limit inspection window to keep cost bounded.
    let end = (start + 512).min(data.len());
    let window = &data[start..end];

    // Prefer a closed short echo: expression followed by ?>.
    if let Some(close_rel) = find_subslice(window, b"?>") {
        let expr = &window[..close_rel];
        // Expression must be non-empty, short, printable, and single-tag.
        if !expr.is_empty()
            && expr.len() <= 256
            && is_printable_code(expr)
            && find_subslice(expr, b"<?").is_none()
        {
            // Require at least one code indicator to reject random text.
            return expr.iter().any(|b| {
                matches!(
                    b,
                    b'$' | b'(' | b')' | b'\'' | b'"' | b'`' | b'[' | b']' | b';'
                )
            });
        }
        // Closed candidate without indicators is not credible.
        return false;
    }

    // Unclosed short echo: require a printable run with function-call syntax.
    let mut run = 0;
    for &byte in window.iter().take(128) {
        // Stop at non-printable control bytes (allow tabs/newlines).
        if !(byte.is_ascii_graphic()
            || byte == b' '
            || byte == b'\t'
            || byte == b'\r'
            || byte == b'\n')
        {
            break;
        }
        run += 1;
    }
    if run < 6 {
        return false;
    }
    let slice = &window[..run];
    // Requires a call or variable plus expression punctuation.
    let has_call = slice
        .windows(2)
        .any(|pair| pair[0].is_ascii_alphabetic() && pair[1] == b'_')
        || find_subslice(slice, b"(").is_some();
    let has_value = slice
        .iter()
        .any(|b| matches!(b, b'$' | b'`' | b'\'' | b'"'));
    has_call && has_value
}

// Return true when all bytes are printable ASCII or whitespace.
fn is_printable_code(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
}

// Find the first occurrence of a byte slice.
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    // Linear scan; windows keeps bounds safe.
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ASCII case-insensitive substring search.
fn contains_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    // Check each window without allocating a lowercase copy.
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // Scanner test helper context.
    fn ctx() -> FileContext {
        FileContext {
            path: PathBuf::from("/test/file"),
            size: 0,
        }
    }

    // Run PHP scanner and return finding codes.
    fn scan(data: &[u8]) -> Vec<String> {
        PhpScanner
            .scan(&ctx(), data)
            .into_iter()
            .map(|f| f.code)
            .collect()
    }

    #[test]
    fn flags_standard_php_shell_and_tokens() {
        // Standard webshell gets open tag + dangerous tokens.
        let codes = scan(b"<?php system($_GET['c']); ?>");
        assert!(codes.contains(&"php_open_tag".to_string()));
        assert!(codes
            .iter()
            .any(|c| c.contains("dangerous_php_token:system")));
        assert!(codes
            .iter()
            .any(|c| c.contains("dangerous_php_token:$_get")));
    }

    #[test]
    fn flags_uppercase_php_tag_with_whitespace() {
        // PHP open tags are case-insensitive and need whitespace/EOF.
        assert!(scan(b"<?PHP\necho 1;").contains(&"php_open_tag".to_string()));
        assert!(scan(b"<?php").contains(&"php_open_tag".to_string()));
        assert!(scan(b"<?php/*no-delimiter*/").is_empty());
    }

    #[test]
    fn flags_plausible_short_echo_forms() {
        // Typical short echo shells are recognized.
        assert!(scan(b"<?= $_GET['x'] ?>").contains(&"php_short_echo".to_string()));
        assert!(scan(b"<?=`id`?>").contains(&"php_short_echo".to_string()));
        assert!(scan(b"<?=system($_GET[0])").contains(&"php_short_echo".to_string()));
    }

    #[test]
    fn ignores_random_binary_short_echo_noise() {
        // Random bytes containing <?= from real image scans do not trigger.
        let noise = b"\x89PNG\r\n\x1a\n<?=\x01r_*\x84\xc2\xe0<?=[&]j*7Qg<?=?>=>";
        assert!(scan(noise).is_empty());
        let text_noise = b"price<?=not really php stuff";
        assert!(scan(text_noise).is_empty());
    }

    #[test]
    fn flags_image_polyglot_with_php_payload() {
        // Image header plus appended PHP yields polyglot + open tag.
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE0, 0, 0];
        jpeg.extend_from_slice(b"<?php system($_POST['cmd']); ?>");
        let codes = scan(&jpeg);
        assert!(codes.contains(&"php_open_tag".to_string()));
        assert!(codes.contains(&"image_polyglot".to_string()));
        assert!(codes
            .iter()
            .any(|c| c.contains("dangerous_php_token:$_post")));
    }

    #[test]
    fn flags_image_polyglot_with_short_echo_payload() {
        // GIF header plus short echo code is flagged as polyglot.
        let mut gif = b"GIF89a".to_vec();
        gif.extend_from_slice(b"<?=`id`?>");
        let codes = scan(&gif);
        assert!(codes.contains(&"php_short_echo".to_string()));
        assert!(codes.contains(&"image_polyglot".to_string()));
    }

    #[test]
    fn plain_images_are_clean() {
        // Normal binary images without PHP produce no findings.
        assert!(scan(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]).is_empty());
        assert!(scan(b"\x89PNG\r\n\x1a\nsome compressed data <?= <?= bytes").is_empty());
        assert!(scan(b"GIF89a ordinary image payload").is_empty());
    }

    #[test]
    fn flags_phar_stub_and_dangerous_tokens() {
        // PHAR stub plus dangerous tokens is detected.
        let data = b"<?php __halt_compiler(); eval(base64_decode('eA=='));";
        let codes = scan(data);
        assert!(codes.contains(&"phar_stub".to_string()));
        assert!(codes.contains(&"php_open_tag".to_string()));
        assert!(codes.iter().any(|c| c.contains("dangerous_php_token:eval")));
        assert!(codes
            .iter()
            .any(|c| c.contains("dangerous_php_token:base64_decode")));
    }

    #[test]
    fn flags_obfuscated_php_chains() {
        // Nested rot13/inflate/base64 eval chain is flagged as obfuscated PHP.
        let codes = scan(b"<?php eval(str_rot13(gzinflate(str_rot13(base64_decode($x))))); ?>");
        assert!(codes.contains(&"php_obfuscated".to_string()));
        assert!(codes
            .iter()
            .any(|c| c.contains("dangerous_php_token:base64_decode")));
        assert!(codes
            .iter()
            .any(|c| c.contains("dangerous_php_token:gzinflate")));
        // Long base64 string with eval is also obfuscation evidence.
        let b64 = format!("<?php eval(base64_decode('{}')); ?>", "A".repeat(80));
        let b64_codes = scan(b64.as_bytes());
        assert!(b64_codes.contains(&"php_obfuscated".to_string()));
    }

    #[test]
    fn has_php_evidence_recognizes_tags() {
        // Shared helper used by magic sniffing recognizes standard markers.
        assert!(has_php_evidence(b"<?php echo 1;"));
        assert!(has_php_evidence(b"<?= $_GET['x'] ?>"));
        assert!(!has_php_evidence(b"plain text"));
    }

    #[test]
    fn scanner_name_is_php() {
        // Trait name matches config key.
        assert_eq!(PhpScanner.name(), "php");
    }
}
