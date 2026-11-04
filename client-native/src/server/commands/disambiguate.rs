//! Disambiguation report for an ambiguous `dry_run_fingerprint` result.
//!
//! Given the features of 2..=8 candidate methods, finds the features that separate one candidate from
//! all the others and renders copy-pasteable `dry-run` flags that would select only that candidate.
//! Copyright (C) 2026 Cossale and Reseam contributors, AGPL-3.0-or-later. The features are read from
//! DEX data through Reseam's reader in `dry_run.rs`; this module is pure logic over those features.
//!
//! Matching semantics follow the dry-run flags: `--string`, `--call` and `--field` are substring
//! tests, `--class` with a full `L...;` descriptor and `--name` are exact, `--called-by` is the exact
//! method reference (no subclass lookup, as in `xref`).

use std::collections::BTreeSet;

use serde_json::{Value, json};

pub const MAX_CANDIDATES: usize = 8;
const MAX_FLAGS_PER_CANDIDATE: usize = 2;
const MAX_FLAG_STRING: usize = 512;

/// Everything cheap to know about one candidate method.
#[derive(Clone, Debug, Default)]
pub struct Features {
    /// `Lcls;->name(params)ret`.
    pub id: String,
    pub class: String,
    pub name: String,
    pub return_type: String,
    pub parameters: Vec<String>,
    pub access: Vec<String>,
    pub strings: BTreeSet<String>,
    pub calls: BTreeSet<String>,
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
    pub callers: BTreeSet<String>,
}

impl Features {
    fn fields(&self) -> BTreeSet<&String> {
        self.reads.iter().chain(self.writes.iter()).collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FeatureKind {
    String,
    CalledBy,
    Call,
    Field,
    Class,
    Name,
    Access,
    Return,
    Param,
}

impl FeatureKind {
    fn wire(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::CalledBy => "called_by",
            Self::Call => "call",
            Self::Field => "field",
            Self::Class => "class",
            Self::Name => "name",
            Self::Access => "access",
            Self::Return => "return",
            Self::Param => "param",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Suggestion {
    pub kind: FeatureKind,
    pub flag: String,
}

#[derive(Clone, Debug)]
pub struct CandidateReport {
    pub features: Features,
    pub suggestions: Vec<Suggestion>,
}

#[derive(Clone, Debug)]
pub enum Report {
    /// 2..=8 candidates, analyzed.
    Candidates { candidates: Vec<CandidateReport>, differ: Vec<&'static str> },
    /// More than eight matches: nothing per candidate.
    TooMany { matches: usize, classes: usize, names: usize },
}

// ----------------------------------------------------------------------------

/// Single-quotes `text` for a POSIX shell unless it is made only of safe characters.
pub fn shell_quote(text: &str) -> String {
    let safe = !text.is_empty()
        && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | ':' | '-' | '@' | '+' | ','));
    if safe { text.to_string() } else { format!("'{}'", text.replace('\'', "'\\''")) }
}

fn is_framework(symbol: &str) -> bool {
    ["Ljava/", "Landroid/", "Lkotlin/", "Ljavax/", "Landroidx/"].iter().any(|prefix| symbol.starts_with(prefix))
}

/// X's symbols that no other candidate's symbol contains. Substring is the matching rule of
/// `--string`, `--call` and `--field`.
fn unique_substring<'a>(
    own: impl Iterator<Item = &'a String>,
    others: &[BTreeSet<&'a String>],
) -> Vec<&'a String> {
    own.filter(|candidate| {
        !candidate.is_empty()
            && candidate.encode_utf16().count() <= MAX_FLAG_STRING
            && !others.iter().any(|set| set.iter().any(|other| other.contains(candidate.as_str())))
    })
    .collect()
}

fn others_of<'a, T>(all: &'a [T], index: usize) -> impl Iterator<Item = &'a T> {
    all.iter().enumerate().filter(move |(i, _)| *i != index).map(|(_, item)| item)
}

/// Orders string flags: readable (4+ chars) first, then shorter first.
fn string_rank(text: &str) -> (bool, usize, String) {
    let length = text.encode_utf16().count();
    (length < 4, length, text.to_string())
}

/// Orders symbol flags: framework symbols first (stable across versions), then shorter first.
fn symbol_rank(text: &str) -> (bool, usize, String) {
    (!is_framework(text), text.len(), text.to_string())
}

fn suggestions_for(all: &[Features], index: usize) -> Vec<Suggestion> {
    let this = &all[index];
    let mut out: Vec<Suggestion> = Vec::new();

    let other_strings: Vec<BTreeSet<&String>> = others_of(all, index).map(|f| f.strings.iter().collect()).collect();
    let mut strings = unique_substring(this.strings.iter(), &other_strings);
    strings.sort_by_key(|s| string_rank(s));
    if let Some(text) = strings.first() {
        out.push(Suggestion { kind: FeatureKind::String, flag: format!("--string {}", shell_quote(text)) });
    }

    // A caller unique to this candidate: no other candidate is called by that exact method.
    let mut callers: Vec<&String> = this
        .callers
        .iter()
        .filter(|caller| !others_of(all, index).any(|other| other.callers.contains(*caller)))
        .collect();
    callers.sort_by_key(|c| (c.len(), (*c).clone()));
    if let Some(caller) = callers.first() {
        out.push(Suggestion { kind: FeatureKind::CalledBy, flag: format!("--called-by {}", shell_quote(caller)) });
    }

    let other_calls: Vec<BTreeSet<&String>> = others_of(all, index).map(|f| f.calls.iter().collect()).collect();
    let mut calls = unique_substring(this.calls.iter(), &other_calls);
    calls.sort_by_key(|c| symbol_rank(c));
    if let Some(call) = calls.first() {
        out.push(Suggestion { kind: FeatureKind::Call, flag: format!("--call {}", shell_quote(call)) });
    }

    let other_fields: Vec<BTreeSet<&String>> = others_of(all, index).map(Features::fields).collect();
    let mut fields = unique_substring(this.fields().into_iter(), &other_fields);
    fields.sort_by_key(|f| symbol_rank(f));
    if let Some(field) = fields.first() {
        out.push(Suggestion { kind: FeatureKind::Field, flag: format!("--field {}", shell_quote(field)) });
    }

    if others_of(all, index).all(|other| other.class != this.class) {
        out.push(Suggestion { kind: FeatureKind::Class, flag: format!("--class {}", shell_quote(&this.class)) });
    } else if others_of(all, index).all(|other| other.name != this.name) {
        out.push(Suggestion { kind: FeatureKind::Name, flag: format!("--name {}", shell_quote(&this.name)) });
    }

    if let Some(flag) = this
        .access
        .iter()
        .find(|flag| others_of(all, index).all(|other| !other.access.contains(*flag)))
    {
        out.push(Suggestion { kind: FeatureKind::Access, flag: format!("--access {}", shell_quote(flag)) });
    }

    if others_of(all, index).all(|other| other.return_type != this.return_type) {
        out.push(Suggestion { kind: FeatureKind::Return, flag: format!("--return {}", shell_quote(&this.return_type)) });
    }
    if !this.parameters.is_empty() && others_of(all, index).all(|other| other.parameters != this.parameters) {
        out.push(Suggestion {
            kind: FeatureKind::Param,
            flag: format!("--param {}", shell_quote(&this.parameters.join(","))),
        });
    }

    out.truncate(MAX_FLAGS_PER_CANDIDATE);
    out
}

fn kinds_that_differ(all: &[Features]) -> Vec<&'static str> {
    fn differs<T: PartialEq>(all: &[Features], get: impl Fn(&Features) -> T) -> bool {
        all.iter().skip(1).any(|f| get(f) != get(&all[0]))
    }
    let mut kinds = Vec::new();
    if differs(all, |f| f.callers.clone()) {
        kinds.push("callers");
    }
    if differs(all, |f| f.strings.clone()) {
        kinds.push("strings");
    }
    if differs(all, |f| f.calls.clone()) {
        kinds.push("calls");
    }
    if differs(all, |f| f.fields().into_iter().cloned().collect::<BTreeSet<String>>()) {
        kinds.push("fields");
    }
    if differs(all, |f| f.class.clone()) {
        kinds.push("class");
    }
    if differs(all, |f| f.name.clone()) {
        kinds.push("name");
    }
    if differs(all, |f| f.access.clone()) {
        kinds.push("access flags");
    }
    if differs(all, |f| (f.return_type.clone(), f.parameters.clone())) {
        kinds.push("signature");
    }
    kinds
}

/// Analyzes 2..=`MAX_CANDIDATES` candidates.
pub fn analyze(all: &[Features]) -> Report {
    let candidates = (0..all.len())
        .map(|index| CandidateReport { features: all[index].clone(), suggestions: suggestions_for(all, index) })
        .collect();
    Report::Candidates { candidates, differ: kinds_that_differ(all) }
}

// ----------------------------------------------------------------------------

fn plural(count: usize, word: &str) -> String {
    format!("{count} {word}{}", if count == 1 { "" } else { "s" })
}

/// The one-line description of a candidate: a field it reads and writes, caller count, a string it loads.
/// Items that separate the candidate are preferred over arbitrary ones.
fn describe(candidate: &CandidateReport) -> String {
    let f = &candidate.features;
    let pick = |set: &BTreeSet<String>, flag_kind: FeatureKind| -> Option<String> {
        let wanted = candidate
            .suggestions
            .iter()
            .find(|s| s.kind == flag_kind)
            .and_then(|s| set.iter().find(|item| s.flag.contains(item.as_str())));
        wanted.or_else(|| set.iter().next()).cloned()
    };
    let mut parts = Vec::new();
    if let Some(read) = pick(&f.reads, FeatureKind::Field) {
        parts.push(format!("reads {read}"));
    }
    if let Some(write) = pick(&f.writes, FeatureKind::Field) {
        parts.push(format!("writes {write}"));
    }
    parts.push(plural(f.callers.len(), "caller"));
    if let Some(text) = pick(&f.strings, FeatureKind::String) {
        parts.push(format!("loads \"{text}\""));
    }
    parts.join("   ")
}

pub fn render_compact(report: &Report) -> String {
    match report {
        Report::TooMany { matches, classes, names } => format!(
            "{matches} matches: narrow first\n  matches span {} and {}; add --string, --class or --call to narrow",
            if *classes == 1 { "1 class".to_string() } else { format!("{classes} classes") },
            plural(*names, "distinct name")
        ),
        Report::Candidates { candidates, differ } => {
            let mut text = format!("ambiguous: {} methods match", candidates.len());
            for candidate in candidates {
                text.push_str(&format!("\n  {}   {}", candidate.features.id, describe(candidate)));
            }
            if differ.is_empty() {
                text.push_str("\nthe candidates share every feature checked");
            } else {
                text.push_str(&format!("\nthey differ by: {}", differ.join(", ")));
            }
            for candidate in candidates {
                if candidate.suggestions.is_empty() {
                    text.push_str(&format!(
                        "\nto pick {}: no single distinguishing feature; add constraints or accept multiple matches",
                        candidate.features.id
                    ));
                } else {
                    let flags: Vec<&str> = candidate.suggestions.iter().map(|s| s.flag.as_str()).collect();
                    text.push_str(&format!("\nto pick {}: {}", candidate.features.id, flags.join("   or   ")));
                }
            }
            text
        }
    }
}

pub fn to_json(report: &Report) -> Value {
    match report {
        Report::TooMany { matches, classes, names } => json!({
            "matches": matches,
            "narrow_first": true,
            "distinct_classes": classes,
            "distinct_names": names,
            "hint": "add --string, --class or --call to narrow",
        }),
        Report::Candidates { candidates, differ } => {
            let items: Vec<Value> = candidates
                .iter()
                .map(|candidate| {
                    let f = &candidate.features;
                    let suggestions: Vec<Value> = candidate
                        .suggestions
                        .iter()
                        .map(|s| json!({"kind": s.kind.wire(), "flag": s.flag}))
                        .collect();
                    json!({
                        "method": f.id,
                        "callers": f.callers.len(),
                        "strings": f.strings.len(),
                        "calls": f.calls.len(),
                        "reads": f.reads,
                        "writes": f.writes,
                        "suggestions": suggestions,
                        "note": if candidate.suggestions.is_empty() {
                            Value::from("no single distinguishing feature; add constraints or accept multiple matches")
                        } else {
                            Value::Null
                        },
                    })
                })
                .collect();
            json!({"matches": candidates.len(), "differ_by": differ, "candidates": items})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    fn feat(id: &str, name: &str) -> Features {
        Features {
            id: format!("Lb7/r;->{id}()Z"),
            class: "Lb7/r;".into(),
            name: name.into(),
            return_type: "Z".into(),
            access: vec!["public".into()],
            ..Default::default()
        }
    }

    fn flags(report: &Report, index: usize) -> Vec<String> {
        let Report::Candidates { candidates, .. } = report else { panic!("expected candidates") };
        candidates[index].suggestions.iter().map(|s| s.flag.clone()).collect()
    }

    #[test]
    fn string_beats_called_by_and_must_be_unique() {
        let mut a = feat("c", "c");
        let mut b = feat("d", "d");
        a.strings = set(&["shared", "only_a"]);
        b.strings = set(&["shared", "trial_end"]);
        a.callers = set(&["Lm4/e;->h()V"]);
        b.callers = set(&["Lm4/e;->i()V"]);
        let report = analyze(&[a, b]);
        assert_eq!(flags(&report, 0)[0], "--string only_a");
        assert_eq!(flags(&report, 0)[1], "--called-by 'Lm4/e;->h()V'");
        assert_eq!(flags(&report, 1)[0], "--string trial_end");
    }

    #[test]
    fn substring_semantics_reject_strings_contained_elsewhere() {
        let mut a = feat("c", "c");
        let mut b = feat("d", "d");
        a.strings = set(&["trial"]);
        b.strings = set(&["trial_end"]);
        let report = analyze(&[a, b]);
        // "trial" is a substring of b's string, so --string trial would select both.
        assert!(!flags(&report, 0).iter().any(|f| f.starts_with("--string")));
        assert_eq!(flags(&report, 1)[0], "--string trial_end");
    }

    #[test]
    fn shared_callers_do_not_separate() {
        let mut a = feat("c", "c");
        let mut b = feat("d", "d");
        a.callers = set(&["Lx;->m()V", "Lx;->n()V"]);
        b.callers = set(&["Lx;->m()V"]);
        let report = analyze(&[a, b]);
        assert_eq!(flags(&report, 0)[0], "--called-by 'Lx;->n()V'");
        // b's callers are a subset of a's: no caller is unique to b.
        assert!(!flags(&report, 1).iter().any(|f| f.starts_with("--called-by")));
    }

    #[test]
    fn falls_through_calls_then_fields_then_name() {
        let mut a = feat("c", "c");
        let mut b = feat("d", "d");
        a.calls = set(&["Lapp/Foo;->x()V", "Ljava/lang/Object;->toString()Ljava/lang/String;"]);
        b.calls = set(&["Lapp/Foo;->y()V"]);
        a.reads = set(&["Lb7/r;->e:Z"]);
        b.writes = set(&["Lb7/r;->f:Z"]);
        let report = analyze(&[a, b]);
        let a_flags = flags(&report, 0);
        // Framework call is preferred over the app call.
        assert_eq!(a_flags[0], "--call 'Ljava/lang/Object;->toString()Ljava/lang/String;'");
        assert_eq!(a_flags[1], "--field 'Lb7/r;->e:Z'");
    }

    #[test]
    fn identical_candidates_have_no_distinguishing_feature() {
        let a = feat("c", "c");
        let mut b = feat("c2", "c");
        b.id = "Lb7/r;->c2()Z".into();
        let report = analyze(&[a, b]);
        assert!(flags(&report, 0).is_empty());
        let text = render_compact(&report);
        assert!(text.contains("no single distinguishing feature; add constraints or accept multiple matches"));
    }

    #[test]
    fn class_and_name_are_last_resort() {
        let mut a = feat("c", "c");
        let mut b = feat("d", "d");
        b.class = "Lb7/s;".into();
        b.id = "Lb7/s;->d()Z".into();
        assert_eq!(flags(&analyze(&[a.clone(), b.clone()]), 0), ["--class 'Lb7/r;'"]);
        b.class = a.class.clone();
        assert_eq!(flags(&analyze(&[a.clone(), b.clone()]), 0), ["--name c"]);
        a.access = vec!["public".into(), "final".into()];
        let f = flags(&analyze(&[a, b]), 0);
        assert_eq!(f, ["--name c", "--access final"]);
    }

    #[test]
    fn compact_format_matches_spec_shape() {
        let mut a = feat("c", "c");
        let mut b = feat("d", "d");
        a.reads = set(&["Lb7/r;->e:Z"]);
        b.reads = set(&["Lb7/r;->f:Z"]);
        a.callers = set(&["Lm4/e;->h(Lcom/lumen/notes/model/Note;)V", "Lq;->a()V", "Lq;->b()V"]);
        b.callers = set(&["Lq;->a()V"]);
        b.strings = set(&["trial_end"]);
        let text = render_compact(&analyze(&[a, b]));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "ambiguous: 2 methods match");
        assert_eq!(lines[1], "  Lb7/r;->c()Z   reads Lb7/r;->e:Z   3 callers");
        assert_eq!(lines[2], "  Lb7/r;->d()Z   reads Lb7/r;->f:Z   1 caller   loads \"trial_end\"");
        assert_eq!(lines[3], "they differ by: callers, strings, fields, name");
        assert!(lines[4].starts_with("to pick Lb7/r;->c()Z: --called-by "));
        assert_eq!(lines[5], "to pick Lb7/r;->d()Z: --string trial_end   or   --field 'Lb7/r;->f:Z'");
    }

    #[test]
    fn too_many_message() {
        let text = render_compact(&Report::TooMany { matches: 12, classes: 3, names: 5 });
        assert!(text.starts_with("12 matches: narrow first"));
    }

    #[test]
    fn quoting() {
        assert_eq!(shell_quote("trial_end"), "trial_end");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("a b"), "'a b'");
        assert_eq!(shell_quote("Lx;->m()V"), "'Lx;->m()V'");
    }
}
