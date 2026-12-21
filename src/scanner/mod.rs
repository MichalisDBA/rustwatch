//! Content scanner trait, built-in registry, and scan helpers.

pub mod magic;
pub mod php;

use std::path::PathBuf;

// Context passed to content scanners for one file.
#[derive(Debug, Clone)]
pub struct FileContext {
    pub path: PathBuf,
    pub size: u64,
}

// One detection returned by a scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub scanner: &'static str,
    pub code: String,
}

impl Finding {
    // Stable label used in event reasons and logs.
    pub fn label(&self) -> String {
        format!("{}:{}", self.scanner, self.code)
    }
}

// Extensible content scanner interface.
pub trait Scanner: Send + Sync {
    // Unique scanner name used in config.
    fn name(&self) -> &'static str;

    // Inspect one completed file and return findings.
    fn scan(&self, ctx: &FileContext, data: &[u8]) -> Vec<Finding>;
}

// Built-in PHP scanner singleton.
static PHP_SCANNER: php::PhpScanner = php::PhpScanner;
// Registry of all compiled scanners.
static REGISTRY: [&'static dyn Scanner; 1] = [&PHP_SCANNER];
// Default scanner list when inspect_new_file_contents is enabled without explicit names.
pub const DEFAULT_SCANNERS: &[&str] = &["php"];

// Return all registered scanner names.
pub fn list_scanners() -> Vec<&'static str> {
    REGISTRY.iter().map(|scanner| scanner.name()).collect()
}

// Return whether a scanner name is registered.
pub fn is_known(name: &str) -> bool {
    REGISTRY.iter().any(|scanner| scanner.name() == name)
}

// Resolve configured names (or defaults) to registered scanners.
pub fn resolve(names: &[String]) -> Result<Vec<&'static dyn Scanner>, String> {
    // Empty config uses the default built-in list.
    let requested: Vec<&str> = if names.is_empty() {
        DEFAULT_SCANNERS.to_vec()
    } else {
        names.iter().map(String::as_str).collect()
    };
    // Map every requested name to its registered scanner.
    let mut resolved = Vec::with_capacity(requested.len());
    for name in requested {
        let scanner = REGISTRY
            .iter()
            .copied()
            .find(|scanner| scanner.name() == name)
            .ok_or_else(|| format!("unknown scanner '{name}'"))?;
        resolved.push(scanner);
    }
    Ok(resolved)
}

// Run configured scanners and deduplicate findings by code.
pub fn scan_files(
    names: &[String],
    ctx: &FileContext,
    data: &[u8],
) -> Result<Vec<Finding>, String> {
    // Resolve names first so config errors surface clearly.
    let scanners = resolve(names)?;
    let mut findings = Vec::new();
    // Collect findings from every scanner in order.
    for scanner in scanners {
        for finding in scanner.scan(ctx, data) {
            if !findings
                .iter()
                .any(|existing: &Finding| existing.code == finding.code)
            {
                findings.push(finding);
            }
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lists_and_resolves_php() {
        // Built-in registry exposes php and resolves defaults.
        assert_eq!(list_scanners(), vec!["php"]);
        assert!(is_known("php"));
        assert!(!is_known("missing"));
        let resolved = resolve(&[]).expect("default resolve");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].name(), "php");
        assert!(resolve(&["missing".to_string()]).is_err());
    }

    #[test]
    fn finding_label_includes_scanner() {
        // Finding labels are stable for logs and webhooks.
        let finding = Finding {
            scanner: "php",
            code: "php_open_tag".to_string(),
        };
        assert_eq!(finding.label(), "php:php_open_tag");
    }
}
