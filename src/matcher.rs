//! Filename and extension matcher for watch rules.

use std::collections::HashSet;
use std::path::Path;

// Precompiled filename matcher.
#[derive(Debug, Clone)]
pub struct PathMatcher {
    extensions: HashSet<String>,
    names: HashSet<String>,
}

impl PathMatcher {
    // Build a case-insensitive matcher from configured extensions and names.
    pub fn new(extensions: &[String], names: &[String]) -> Self {
        // Normalize extensions by trimming dots and lowercasing.
        let extensions = extensions
            .iter()
            .map(|ext| ext.trim().trim_start_matches('.').to_ascii_lowercase())
            .filter(|ext| !ext.is_empty())
            .collect();
        // Normalize exact filenames the same way.
        let names = names
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .filter(|name| !name.is_empty())
            .collect();
        Self { extensions, names }
    }

    // Return a match reason such as "extension:php" or "name:.user.ini".
    pub fn match_path(&self, path: &Path) -> Option<String> {
        // File name is required for any match.
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();

        // Exact filename matches take priority.
        if self.names.contains(&name) {
            return Some(format!("name:{name}"));
        }

        // Check suffix segments only; skip the leading stem component.
        for segment in name.split('.').skip(1) {
            if !segment.is_empty() && self.extensions.contains(segment) {
                return Some(format!("extension:{segment}"));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to build a matcher with php and .user.ini configured.
    fn matcher() -> PathMatcher {
        PathMatcher::new(
            &["php".to_string(), ".PHTML".to_string()],
            &[".user.ini".to_string(), ".htaccess".to_string()],
        )
    }

    #[test]
    fn matches_extension_case_insensitively() {
        // Standard and uppercase PHP extensions match.
        let m = matcher();
        assert_eq!(
            m.match_path(Path::new("/x/shell.php")).as_deref(),
            Some("extension:php")
        );
        assert_eq!(
            m.match_path(Path::new("/x/SHELL.PHP")).as_deref(),
            Some("extension:php")
        );
        assert_eq!(
            m.match_path(Path::new("/x/a.phtml")).as_deref(),
            Some("extension:phtml")
        );
    }

    #[test]
    fn matches_double_extension() {
        // Hidden PHP in an image name is caught.
        let m = matcher();
        assert_eq!(
            m.match_path(Path::new("/x/avatar.php.jpg")).as_deref(),
            Some("extension:php")
        );
    }

    #[test]
    fn matches_exact_names() {
        // Special config files match by lowercase name.
        let m = matcher();
        assert_eq!(
            m.match_path(Path::new("/x/.user.ini")).as_deref(),
            Some("name:.user.ini")
        );
        assert_eq!(
            m.match_path(Path::new("/x/.HTACCESS")).as_deref(),
            Some("name:.htaccess")
        );
    }

    #[test]
    fn ignores_normal_images_and_partial_words() {
        // Normal uploads, stem prefixes, and substrings are not extension matches.
        let m = matcher();
        assert!(m.match_path(Path::new("/x/photo.jpg")).is_none());
        assert!(m.match_path(Path::new("/x/php.jpg")).is_none());
        assert!(m.match_path(Path::new("/x/myphpfile.txt")).is_none());
        assert_eq!(
            m.match_path(Path::new("/x/archive.php.zip")).as_deref(),
            Some("extension:php")
        );
    }
}
