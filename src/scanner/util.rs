//! Shared byte-scanning helpers for content scanners.

// Find the first occurrence of a byte slice.
pub fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    // Empty needle is trivially present at offset zero.
    if needle.is_empty() {
        return Some(0);
    }
    if needle.len() > haystack.len() {
        return None;
    }
    // Scan for the first byte, then verify the full needle.
    let mut offset = 0;
    let last = haystack.len() - needle.len();
    while offset <= last {
        if let Some(rel) = haystack[offset..=last].iter().position(|&b| b == needle[0]) {
            offset += rel;
            if &haystack[offset..offset + needle.len()] == needle {
                return Some(offset);
            }
            offset += 1;
        } else {
            break;
        }
    }
    None
}

// Return true when haystack contains needle.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

// Return true when any needle occurs in haystack.
pub fn contains_any(haystack: &[u8], needles: &[&[u8]]) -> bool {
    needles.iter().any(|needle| contains(haystack, needle))
}

// Count non-overlapping occurrences of needle, capped at limit.
pub fn count_occurrences(haystack: &[u8], needle: &[u8], limit: usize) -> usize {
    // Empty needles are ignored to avoid infinite loops.
    if needle.is_empty() || limit == 0 {
        return 0;
    }
    let mut count = 0;
    let mut offset = 0;
    while let Some(rel) = find(&haystack[offset..], needle) {
        count += 1;
        offset += rel + needle.len();
        if count >= limit || offset >= haystack.len() {
            break;
        }
    }
    count
}

// Trim leading ASCII whitespace from text-like bytes.
pub fn trim_ascii_start_text(line: &[u8]) -> &[u8] {
    // Remove spaces/tabs/CR/LF from the beginning.
    let mut i = 0;
    while i < line.len() && line[i].is_ascii_whitespace() {
        i += 1;
    }
    &line[i..]
}

// Trim leading ASCII spaces, tabs, and carriage returns.
pub fn trim_ascii_start(line: &[u8]) -> &[u8] {
    // Skip indentation characters before checking line prefixes.
    let mut i = 0;
    while i < line.len() && matches!(line[i], b' ' | b'\t' | b'\r') {
        i += 1;
    }
    &line[i..]
}

// Count backslash-x-NN hex escapes in a file.
pub fn hex_escape_count(data: &[u8]) -> usize {
    // Scan for `\x` followed by two hex digits.
    let mut count = 0;
    let mut i = 0;
    while i + 3 < data.len() {
        if data[i] == b'\\'
            && matches!(data[i + 1], b'x' | b'X')
            && data[i + 2].is_ascii_hexdigit()
            && data[i + 3].is_ascii_hexdigit()
        {
            count += 1;
            i += 4;
            continue;
        }
        i += 1;
    }
    count
}

// Return the longest run of base64-alphabet characters.
pub fn longest_base64_run(data: &[u8]) -> usize {
    // Track the current and best run length of base64 characters.
    let mut best = 0;
    let mut cur = 0;
    for &byte in data {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=') {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_counts_patterns() {
        // Basic substring helpers behave predictably.
        let hay = b"abc abc xabc";
        assert_eq!(find(hay, b"abc"), Some(0));
        assert_eq!(find(hay, b"xyz"), None);
        assert!(contains(hay, b"xabc"));
        assert!(contains_any(hay, &[b"no", b"xabc"]));
        assert_eq!(count_occurrences(hay, b"abc", 10), 3);
        assert_eq!(count_occurrences(hay, b"abc", 2), 2);
    }

    #[test]
    fn trims_lines_and_counts_escapes_and_base64() {
        // Line trimming removes leading whitespace only.
        assert_eq!(trim_ascii_start(b" \t\rhello"), b"hello");
        // Hex escapes require two valid digits.
        assert_eq!(hex_escape_count(br"\x41\x4a \xzz"), 2);
        // Longest base64 run ignores punctuation separators.
        assert_eq!(longest_base64_run(b"xx!QUJDREU=!yy"), 8);
    }
}
