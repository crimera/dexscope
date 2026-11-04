//! Handles (`@N`) for descriptors in compact output, and the `next:` hint.
//!
//! The daemon tags member and leading-class descriptors in compact output with
//! `@N `, remembers the descriptor in a table persisted beside the socket
//! (`<socket>.handles.tsv`, lines `N<TAB>descriptor`), and the client replaces
//! `@N` argv tokens with the stored descriptor before parsing arguments.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};

use regex::Regex;

/// Past this many entries no new handles are assigned (existing ones keep working).
pub const MAX_HANDLES: usize = 200_000;

const TYPE: &str = r"\[*(?:[VZBSCIJFD]|L[^\s;]+;)";

fn member_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!(r"L[^\s;]+;->[^\s(:;]+(?:\([^\s)]*\){TYPE}|:{TYPE})")).unwrap())
}

fn leading_class_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[\s│├└─]*(?:#\s+)?(?:(?:public|private|protected|final|abstract|static|synthetic|interface|class|enum|annotation)\s+)*(L[^\s;]+;)(?:\s|$)").unwrap())
}

/// True when `prefix` ends with `@<digits> `, i.e. the token after it is already tagged.
fn tagged_before(prefix: &str) -> bool {
    let Some(rest) = prefix.strip_suffix(' ') else { return false };
    let digits = rest.len() - rest.trim_end_matches(|c: char| c.is_ascii_digit()).len();
    digits > 0 && rest[..rest.len() - digits].ends_with('@')
}

/// Path of the handle table for a daemon socket.
pub fn table_path(socket: &Path) -> PathBuf {
    let mut path = socket.as_os_str().to_os_string();
    path.push(".handles.tsv");
    PathBuf::from(path)
}

/// Looks up handle `n` in the table beside `socket`. Used by the client.
pub fn resolve(socket: &Path, n: u64) -> Option<String> {
    let text = fs::read_to_string(table_path(socket)).ok()?;
    let prefix = format!("{n}\t");
    text.lines().rev().find_map(|line| line.strip_prefix(&prefix).map(str::to_string))
}

/// Replaces every argv token that is exactly `@<digits>` with its descriptor.
pub fn resolve_args(args: Vec<String>, sockets: &[PathBuf]) -> Result<Vec<String>, String> {
    args.into_iter()
        .map(|arg| {
            let Some(n) = arg.strip_prefix('@').filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
            else {
                return Ok(arg);
            };
            let found = n.parse::<u64>().ok().and_then(|id| sockets.iter().find_map(|s| resolve(s, id)));
            found.ok_or_else(|| {
                format!("unknown handle @{n} (handles come from earlier dexscope output on this daemon)")
            })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Method,
    Field,
    Class,
}

/// Builds the `next:` line for the first tagged token.
pub fn next_hint(kind: Kind, n: u64) -> String {
    match kind {
        Kind::Method => format!("next: inspect-method @{n} | xref @{n} --depth 3"),
        Kind::Field => format!("next: xref @{n} --kind field"),
        Kind::Class => format!("next: inspect-class @{n}"),
    }
}

struct Inner {
    by_descriptor: HashMap<String, u64>,
    next: u64,
    file: Option<PathBuf>,
}

pub struct Table {
    inner: Mutex<Inner>,
}

impl Table {
    /// Loads the table beside `socket` (continuing numbering) or starts empty.
    pub fn load(socket: &Path) -> Self {
        let file = table_path(socket);
        let mut by_descriptor = HashMap::new();
        let mut next = 1;
        if let Ok(text) = fs::read_to_string(&file) {
            for line in text.lines() {
                if let Some((n, descriptor)) = line.split_once('\t') {
                    if let Ok(n) = n.parse::<u64>() {
                        by_descriptor.insert(descriptor.to_string(), n);
                        next = next.max(n + 1);
                    }
                }
            }
        }
        Self { inner: Mutex::new(Inner { by_descriptor, next, file: Some(file) }) }
    }

    #[cfg(test)]
    fn in_memory() -> Self {
        Self { inner: Mutex::new(Inner { by_descriptor: HashMap::new(), next: 1, file: None }) }
    }

    /// Tags descriptors in `text` and appends a `next:` line. Returns `text` unchanged when nothing was tagged.
    pub fn annotate(&self, text: &str) -> String {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut fresh = String::new();
        let mut first: Option<(Kind, u64)> = None;
        let mut out = String::with_capacity(text.len() + text.len() / 8);
        for segment in text.split_inclusive('\n') {
            let (line, ending) = match segment.strip_suffix('\n') {
                Some(line) => (line, "\n"),
                None => (segment, ""),
            };
            annotate_line(&mut inner, line, &mut out, &mut first, &mut fresh);
            out.push_str(ending);
        }
        if !fresh.is_empty() {
            if let Some(path) = &inner.file {
                if let Ok(mut file) = OpenOptions::new().create(true).append(true).mode(0o600).open(path) {
                    let _ = file.write_all(fresh.as_bytes());
                }
            }
        }
        let Some((kind, n)) = first else { return text.to_string() };
        let last_line = out.trim_end_matches('\n').rsplit('\n').next().unwrap_or("");
        if !last_line.starts_with("next:") {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&next_hint(kind, n));
        }
        out
    }
}

impl Inner {
    fn handle(&mut self, descriptor: &str, fresh: &mut String) -> Option<u64> {
        if let Some(n) = self.by_descriptor.get(descriptor) {
            return Some(*n);
        }
        if self.by_descriptor.len() >= MAX_HANDLES {
            return None;
        }
        let n = self.next;
        self.next += 1;
        self.by_descriptor.insert(descriptor.to_string(), n);
        fresh.push_str(&format!("{n}\t{descriptor}\n"));
        Some(n)
    }
}

fn annotate_line(
    inner: &mut Inner,
    line: &str,
    out: &mut String,
    first: &mut Option<(Kind, u64)>,
    fresh: &mut String,
) {
    let mut spans: Vec<(usize, usize, Kind)> = Vec::new();
    if let Some(caps) = leading_class_re().captures(line) {
        let m = caps.get(1).unwrap();
        if !line[m.end()..].starts_with("->") {
            spans.push((m.start(), m.end(), Kind::Class));
        }
    }
    for m in member_re().find_iter(line) {
        let kind = if m.as_str().contains('(') { Kind::Method } else { Kind::Field };
        spans.push((m.start(), m.end(), kind));
    }
    let mut cursor = 0;
    for (start, end, kind) in spans {
        out.push_str(&line[cursor..start]);
        cursor = end;
        // A quoted descriptor is a copy-pasteable argument (e.g. `--called-by 'L..;->m()V'`); tagging it would break the paste.
        let quoted = line[..start].ends_with(['\'', '"']);
        if !quoted && !tagged_before(&line[..start]) {
            if let Some(n) = inner.handle(&line[start..end], fresh) {
                out.push_str(&format!("@{n} "));
                first.get_or_insert((kind, n));
            }
        }
        out.push_str(&line[start..end]);
    }
    out.push_str(&line[cursor..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "Lm4/e;->h(Lcom/lumen/notes/model/Note;)V";

    #[test]
    fn tags_members_not_nested_types() {
        let t = Table::in_memory();
        let out = t.annotate(&format!("  caller {M} at +4"));
        assert_eq!(out, format!("  caller @1 {M} at +4\nnext: inspect-method @1 | xref @1 --depth 3"));
    }

    #[test]
    fn quoted_descriptors_stay_pasteable() {
        let t = Table::in_memory();
        let out = t.annotate(&format!("to pick {M}: --called-by '{M}'"));
        assert_eq!(out, format!("to pick @1 {M}: --called-by '{M}'\nnext: inspect-method @1 | xref @1 --depth 3"));
    }

    #[test]
    fn fields_and_odd_class_names() {
        let t = Table::in_memory();
        let out = t.annotate("Lé/a-b$c1;->f:[Lx/Y;");
        assert!(out.starts_with("@1 Lé/a-b$c1;->f:[Lx/Y;"));
        assert!(out.ends_with("next: xref @1 --kind field"));
        let out = t.annotate("<clinit> Lq/R;-><clinit>()V");
        assert!(out.contains("@2 Lq/R;-><clinit>()V"));
    }

    #[test]
    fn leading_class_only() {
        let t = Table::in_memory();
        let out = t.annotate("│ ├─ Lfoo/Bar; extends Lbaz/Qux;\nuses Lfoo/Z;");
        assert!(out.starts_with("│ ├─ @1 Lfoo/Bar; extends Lbaz/Qux;\nuses Lfoo/Z;"));
        assert!(out.ends_with("next: inspect-class @1"));
        let out = t.annotate("public final class Lfoo/Q; extends Lbaz/Qux;");
        assert!(out.starts_with("public final class @2 Lfoo/Q; extends Lbaz/Qux;"));
        assert!(t.annotate("# class Lfoo/H; (public)").starts_with("# class @3 Lfoo/H;"));
        let out = t.annotate("Lfoo/Bar;->x:I");
        assert!(out.starts_with("@4 Lfoo/Bar;->x:I"));
    }

    #[test]
    fn dedupe_and_idempotence() {
        let t = Table::in_memory();
        let once = t.annotate(&format!("{M}\n{M}"));
        assert_eq!(once.matches("@1 Lm4").count(), 2);
        let twice = t.annotate(&once);
        assert_eq!(twice, once);
    }

    #[test]
    fn nothing_tagged_is_unchanged_and_existing_next_kept() {
        let t = Table::in_memory();
        assert_eq!(t.annotate("plain text"), "plain text");
        let out = t.annotate(&format!("{M}\nnext: something"));
        assert!(!out.contains("inspect-method"));
        assert!(out.ends_with("next: something"));
    }

    #[test]
    fn persists_and_resolves() {
        let dir = std::env::temp_dir().join(format!("dsx-handles-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("s.sock");
        Table::load(&sock).annotate(M);
        assert_eq!(resolve(&sock, 1).as_deref(), Some(M));
        let again = Table::load(&sock).annotate("Lz/Z;->a:I");
        assert_eq!(again.lines().next().unwrap(), "@2 Lz/Z;->a:I");
        let args = resolve_args(vec!["xref".into(), "@1".into(), "@x".into()], &[sock.clone()]).unwrap();
        assert_eq!(args, vec!["xref".to_string(), M.to_string(), "@x".to_string()]);
        assert!(resolve_args(vec!["@99".into()], &[sock]).unwrap_err().starts_with("unknown handle @99"));
        let _ = fs::remove_dir_all(dir);
    }
}
