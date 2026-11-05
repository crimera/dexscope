//! Java-regex compatibility for the three regex-taking commands.
//!
//! Copyright (C) 2026 Cossale and Reseam contributors
//!
//! The Rust `regex` crate has no lookaround or back-references, which `java.util.regex` does. A
//! pattern is compiled with `regex` first, so existing behaviour is unchanged, and only a pattern
//! it rejects is retried with `fancy_regex`.

use crate::server::wire::Failure;

pub enum CompatRegex {
    Fast(regex::Regex),
    Fancy(fancy_regex::Regex),
}

impl CompatRegex {
    /// Compiles `pattern`. The error text is `Invalid regex '<pattern>': <fancy-regex error>`.
    pub fn new(pattern: &str, case_insensitive: bool) -> Result<Self, String> {
        let fast = regex::RegexBuilder::new(pattern).case_insensitive(case_insensitive).build();
        if let Ok(regex) = fast {
            return Ok(Self::Fast(regex));
        }
        // The builder's case flag only reaches delegated sub-expressions, so use an inline flag.
        // Parse the bare pattern first so an error position is not shifted by the prefix.
        let plain = fancy_regex::Regex::new(pattern);
        let fancy = match plain {
            Ok(_) if case_insensitive => fancy_regex::Regex::new(&format!("(?i){pattern}")),
            other => other,
        };
        match fancy {
            Ok(regex) => Ok(Self::Fancy(regex)),
            Err(error) => Err(format!("Invalid regex '{pattern}': {error}")),
        }
    }

    /// Java `Matcher.find()` semantics: a match anywhere in `text`. A pattern that exceeds the
    /// backtracking limit counts as no match.
    pub fn is_match(&self, text: &str) -> bool {
        match self {
            Self::Fast(regex) => regex.is_match(text),
            Self::Fancy(regex) => regex.is_match(text).unwrap_or(false),
        }
    }

    /// The byte range of the first match, if any.
    #[allow(dead_code)]
    pub fn find(&self, text: &str) -> Option<(usize, usize)> {
        match self {
            Self::Fast(regex) => regex.find(text).map(|m| (m.start(), m.end())),
            Self::Fancy(regex) => regex.find(text).ok().flatten().map(|m| (m.start(), m.end())),
        }
    }

    /// An `INVALID_REGEX` failure carrying the Kotlin recovery text.
    pub fn compile_or_invalid(pattern: &str, case_insensitive: bool, recovery: &str) -> Result<Self, Failure> {
        Self::new(pattern, case_insensitive).map_err(|message| Failure::new("INVALID_REGEX", message, recovery))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_pattern_uses_fast_engine() {
        assert!(matches!(CompatRegex::new("a.c", false), Ok(CompatRegex::Fast(_))));
    }

    #[test]
    fn lookaround_and_backreference_fall_back() {
        let look = CompatRegex::new("a(?=b)", false).unwrap();
        assert!(look.is_match("xab") && !look.is_match("xac"));
        let back = CompatRegex::new(r"(a)\1", true).unwrap();
        assert!(back.is_match("xAAa"));
        assert_eq!(back.find("xAAa"), Some((1, 3)));
    }

    #[test]
    fn invalid_pattern_reports() {
        let error = CompatRegex::new("([unclosed", false).err().unwrap();
        assert!(error.starts_with("Invalid regex '([unclosed': "));
    }
}
