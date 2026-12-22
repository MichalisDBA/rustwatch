//! Detect the ELF signature in the existing scan buffer.

use super::{magic, FileContext, Finding, Scanner};

// Built-in scanner for ELF files.
pub struct ElfScanner;

impl Scanner for ElfScanner {
    // Stable configuration name.
    fn name(&self) -> &'static str {
        "elf"
    }

    // Reuse signature detection regardless of filename or permissions.
    fn scan(&self, _ctx: &FileContext, data: &[u8]) -> Vec<Finding> {
        // Emit one finding only when the ELF signature starts at offset zero.
        if !magic::is_elf(data) {
            return Vec::new();
        }

        // Finding::label adds the scanner prefix.
        vec![Finding {
            scanner: self.name(),
            code: "binary_detected".to_string(),
        }]
    }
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

    // Run ELF scanner and return finding codes.
    fn scan(data: &[u8]) -> Vec<String> {
        ElfScanner
            .scan(&ctx(), data)
            .into_iter()
            .map(|finding| finding.code)
            .collect()
    }

    #[test]
    fn detects_elf_signature_and_class_bytes() {
        // Minimal and 32/64-bit ELF headers match without CPU filtering.
        assert_eq!(scan(b"\x7fELF"), vec!["binary_detected"]);
        assert_eq!(scan(b"\x7fELF\x01rest"), vec!["binary_detected"]);
        assert_eq!(scan(b"\x7fELF\x02rest"), vec!["binary_detected"]);
    }

    #[test]
    fn ignores_non_elf_and_shifted_signatures() {
        // Empty, partial, plain text, JPEG, and later-offset ELF stay quiet.
        assert!(scan(b"").is_empty());
        assert!(scan(b"\x7fEL").is_empty());
        assert!(scan(b"plain text").is_empty());
        assert!(scan(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10]).is_empty());
        assert!(scan(b"prefix\x7fELF").is_empty());
    }

    #[test]
    fn scanner_name_is_elf() {
        // Trait name matches config key and finding label prefix.
        assert_eq!(ElfScanner.name(), "elf");
        assert_eq!(
            ElfScanner.scan(&ctx(), b"\x7fELF")[0].label(),
            "elf:binary_detected"
        );
    }
}
