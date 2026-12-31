use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{IsTerminal, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::time::{Duration, Instant};

mod dry_run_request;
mod server;

/// Set from the git tag by scripts/package-macos.sh.
const VERSION: &str = match option_env!("DEXSCOPE_VERSION") {
    Some(version) => version,
    None => "0.0.0-dev",
};
const DEFAULT_FALLBACK_SOCKET_NAME: &str = "dexscope.sock";
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 120;
/// For commands that rewrite or scan whole APKs.
const LONG_REQUEST_TIMEOUT_SECS: u64 = 600;
const DEFAULT_HOOK_PREFIX: &str = "Lapp/morphe/extension/";
const DEFAULT_STARTUP_TIMEOUT_SECS: u64 = 25;
const MAX_STACK_TEXT_CHARS: usize = 16 * 1024;
const MAX_DAEMON_RESPONSE_BYTES: usize = server::wire::MAX_RESPONSE_BYTES;

fn print_usage() {
    println!(
        r#"Usage: dexscope [--json] COMMAND [OPTIONS]

Commands:
  search-classes APK [--prefix PREFIX] [--query TEXT] [--super CLASS]
                 [--implements INTERFACE] [--limit N] [--table]
  search-classes [--apk APK ...] [--prefix PREFIX] [--query TEXT] [--super CLASS]
                 [--implements INTERFACE] [--limit N] [--table]
  inspect-class APK CLASS [--methods|--fields] [--filter TEXT] [--limit N]
  inspect-class [--apk APK ...] CLASS [--methods|--fields] [--filter TEXT] [--limit N] [--table]
  smali APK CLASS [--color auto|always|never] (alias: dump-class)
  smali --apk APK CLASS [--color auto|always|never]
      auto (default) highlights only on a terminal; redirected output remains plain smali
  manifest APK [--activities|--services|--receivers|--schemes|--package|--xml] [--table]
           [--action ACTION] [--scheme SCHEME] [--query TEXT]
  manifest [--apk APK ...] [--activities|--services|--receivers|--schemes|--package|--xml]
           [--action ACTION] [--scheme SCHEME] [--query TEXT]
  inspect-method APK METHOD [--around-offset OFFSET] [--limit N] [--all] [--out FILE] [--table]
  inspect-method [--apk APK ...] METHOD [--around-offset OFFSET] [--limit N] [--all] [--out FILE]
                 [-p|--pattern TEXT] [-C|--context N] [--filter TEXT] [--enum-cases]
  inspect-method APK METHOD --mode register_provider|sound [--at-index N]
                 [--at-offset OFFSET] [--exclude-registers vN,vM] [--simulate-alloc K] [--liveness]
  diff APK1 APK2 METHOD              (compare original vs patched methods)
  anchors APK (--string TEXT|--method METHOD|--int VALUE|--type CLASS) [--limit N] [--cursor N] [--table]
  anchors [--apk APK ...] (--string TEXT|--method METHOD|--int VALUE|--type CLASS) [--limit N] [--cursor N]
  find APK "TEXT" [--exact] [--limit N]
       UI text to code: matching @string resources, the XML that uses them, and the methods
       that load those ids (or const-string the text). Default is a case-insensitive substring;
       --exact is case-sensitive equality. --limit caps resource hits (default 20).
  find [--apk APK ...] "TEXT" [--exact] [--limit N]
  xref APK TARGET [--direction in|out] [--kind method|field|type|all|string]
       [--opcode OPCODE[,OPCODE...]] [--package PREFIX] [--offset OFFSET] [--limit N]
       [--depth N]   (caller tree, 2-6 levels with entry labels; method/field targets, direction in)
  xref [--apk APK ...] TARGET [--direction in|out] [--kind method|field|type|all|string]
       [--opcode OPCODE[,OPCODE...]] [--package PREFIX] [--offset OFFSET] [--limit N]
  check-stability TARGET APK [APK ...] [--kind string|type|method|integer]
  dry-run APK [APK ...] [--class CLASS] [--name NAME] [--return TYPE]
           [--param TYPE ...] [--string TEXT ...] [--access FLAG ...]
           [--opcode OPCODE ...] [--call METHOD ...] [--field FIELD ...]
           [--called-by METHOD ...] [--filter KEY=VALUE,... ...] [--fingerprint JSON|FILE]
           [--limit N] [--table] [--explain]
  registers APK METHOD [--param INDEX] [--value OVERRIDE]
           [--mode register_provider|sound] [--at-index N] [--at-offset OFFSET]
           [--exclude-registers vN,vM] [--simulate-alloc K] [--liveness]
  enum APK CLASS [--table]
  trace-arg APK METHOD (--at-offset OFFSET|--at-index N) --reg vN [--table]
  ctor-fields APK CLASS [--table]
  grep-insns APK --package PREFIX --pattern REGEX [--class-filter TEXT]
              [--method-name NAME] [--limit N] [--allow-broad] [--table]
  grep-insns [--apk APK ...] --package PREFIX --pattern REGEX
              [--class-filter TEXT] [--method-name NAME] [--limit N] [--allow-broad]
  data-class APK CLASS [--table]
  res APK QUERY [QUERY ...] [--table]
  res values APK RESOURCE [--flatten]
  res refs APK RESOURCE
  res search APK VALUE [--type TYPE]
  res values|refs|search [--apk APK ...] RESOURCE_OR_VALUE [--flatten] [--type TYPE]
  jadx APK CLASS [--limit N (10..10000)] [--line-start N] [--around-line N] [--around-method METHOD] [--table]
  verify-hook PATCHED_APK METHOD --expect REGEX [--expect REGEX ...] [--at-index N]
  stack APK [FILE|-]                 (reads stdin when FILE is omitted or '-'; companion to diff)
  color APK COLOR [--limit N] [--table]
  verify-method APK METHOD [--table]
  verify-class APK CLASS [--table]
  verify-diff APK1 APK2 [--table]
  churn APK -o OUT_APK --mode MODE[,MODE...] [--mode MODE ...] [--scope PREFIX ...]
        [--touched-from BASELINE_PATCHED_APK] [--seed N] [--repack-to PACKAGE] [--map FILE]
        (modes: names, members, repack, append-i, prepend-param, swap, hoist, decoy, nop;
         presets: strict = names,append-i,hoist,decoy; stress = strict,swap,prepend-param)
  hook-diff BASELINE_PATCHED_APK CHURNED_PATCHED_APK --map FILE [--hook-prefix PREFIX]
        [--exclude-hook PREFIX ...] [--limit N]   (exits 1 on missing calls, clobbered reads,
        or arguments with another origin)
  test-patch --patch FILE --apk APK
  index stats|list|verify|gc|prewarm
  daemon status|start|stop|restart|trim|logs [--tail N]
  ping
  server [--socket PATH] [--idle-timeout MINUTES] [--persistent]

inspect-method --all bypasses paging; --out FILE implies --all and writes the
listing instead of printing it. Offset options accept decimal or 0x-prefixed
hexadecimal DEX code-unit offsets."#
    );
}

fn print_server_usage() {
    println!("Usage: dexscope server [--socket PATH] [--idle-timeout MINUTES] [--max-cached-apks N] [--max-index-bytes BYTES] [--persistent]");
}

fn canonicalize_class_descriptor(raw: &str) -> String {
    let mut value = raw.trim();
    if let Some(stripped) = value.strip_suffix(".class") {
        value = stripped;
    }
    if value.starts_with('[') {
        return format!("[{}", canonicalize_class_descriptor(&value[1..]));
    }
    let primitives = [
        ("V", "V"), ("Z", "Z"), ("B", "B"), ("S", "S"), ("C", "C"), ("I", "I"),
        ("J", "J"), ("F", "F"), ("D", "D"), ("void", "V"), ("boolean", "Z"),
        ("byte", "B"), ("short", "S"), ("char", "C"), ("int", "I"), ("long", "J"),
        ("float", "F"), ("double", "D"),
    ];
    for (name, prim) in primitives {
        if value == name {
            return prim.to_string();
        }
    }
    let mut body = value;
    if body.starts_with('L') {
        body = &body[1..];
    }
    if let Some(stripped) = body.strip_suffix(';') {
        body = stripped;
    }
    let body = body.replace('\\', "/").replace('.', "/");
    let trimmed_body = body.trim_matches('/');
    format!("L{};", trimmed_body)
}

fn canonicalize_method_signature(raw: &str) -> String {
    let value = raw.trim();
    if let Some(sep) = value.find("->") {
        let defining = &value[..sep];
        let rest = &value[sep + 2..];
        if defining.is_empty() {
            return value.to_string();
        } else {
            return format!("{}->{}", canonicalize_class_descriptor(defining), rest);
        }
    }
    if let Some(paren) = value.find('(') {
        let prefix = &value[..paren];
        if let Some(dot) = prefix.rfind('.') {
            return format!(
                "{}->{}{}",
                canonicalize_class_descriptor(&prefix[..dot]),
                &prefix[dot + 1..],
                &value[paren..]
            );
        }
    }
    value.to_string()
}

fn canonicalize_target(raw: &str, kind: Option<&str>) -> String {
    match kind {
        Some("string") => raw.trim().to_string(),
        Some("type") => canonicalize_class_descriptor(raw),
        Some("method") | Some("field") => canonicalize_method_signature(raw),
        _ => {
            if raw.contains("->") {
                canonicalize_method_signature(raw)
            } else if raw.contains('.') && !raw.contains(' ') {
                canonicalize_class_descriptor(raw)
            } else {
                raw.trim().to_string()
            }
        }
    }
}

fn canonicalize_package_prefix(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('L')
        .trim_end_matches(';')
        .trim_matches('/')
        .replace('.', "/")
}

fn normalize_apk_path(value: &str) -> Result<String, String> {
    let val = value.trim();
    if val.is_empty() || val == "." || val == ".." {
        return Err("APK path must be a non-empty path other than '.' or '..'".to_string());
    }
    let path = Path::new(val);
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("cannot determine working directory: {}", e))?
            .join(path)
    };
    normalize_components(&abs_path)
}

fn normalize_components(path: &Path) -> Result<String, String> {
    let mut components = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                components.pop();
            }
            std::path::Component::Normal(part) => {
                components.push(part);
            }
            _ => {}
        }
    }
    let mut res = PathBuf::from("/");
    for c in components {
        res.push(c);
    }
    Ok(res.to_string_lossy().to_string())
}

fn socket_paths() -> Vec<PathBuf> {
    if let Ok(configured) = env::var("DEXSCOPE_SOCKET") {
        let trimmed = configured.trim();
        if !trimmed.is_empty() {
            return vec![PathBuf::from(trimmed)];
        }
    }
    let user = env::var("USER").unwrap_or_else(|_| "default".to_string());
    let dir = server::socket_dir();
    vec![
        dir.join(format!("dexscope-{}.sock", user)),
        dir.join(DEFAULT_FALLBACK_SOCKET_NAME),
    ]
}

struct OptionBag {
    positionals: Vec<String>,
    values: HashMap<String, String>,
    repeated_values: HashMap<String, Vec<String>>,
    flags: HashSet<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SmaliColorMode {
    Auto,
    Always,
    Never,
}

impl SmaliColorMode {
    fn should_color(self, stdout_is_terminal: bool) -> bool {
        match self {
            Self::Auto => stdout_is_terminal,
            Self::Always => true,
            Self::Never => false,
        }
    }
}

impl OptionBag {
    fn value(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(|s| s.as_str())
    }

    fn all_values(&self, name: &str) -> Vec<String> {
        self.repeated_values.get(name).cloned().unwrap_or_default()
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.contains(name)
    }
}

fn parse_options(
    tokens: &[String],
    value_options: &[&str],
    flag_options: &[&str],
) -> Result<OptionBag, String> {
    let mut positionals = Vec::new();
    let mut values = HashMap::new();
    let mut repeated_values: HashMap<String, Vec<String>> = HashMap::new();
    let mut flags = HashSet::new();

    let val_set: HashSet<&str> = value_options.iter().copied().collect();
    let flag_set: HashSet<&str> = flag_options.iter().copied().collect();

    let mut i = 0;
    let mut positional_only = false;
    while i < tokens.len() {
        let token = &tokens[i];
        if positional_only {
            positionals.push(token.clone());
            i += 1;
            continue;
        }
        if token == "--" {
            positional_only = true;
            i += 1;
            continue;
        }
        if token == "-" {
            positionals.push(token.clone());
            i += 1;
            continue;
        }
        if !token.starts_with('-') {
            positionals.push(token.clone());
            i += 1;
            continue;
        }

        let (name, inline_val) = if let Some(eq) = token.find('=') {
            (&token[..eq], Some(&token[eq + 1..]))
        } else {
            (token.as_str(), None)
        };

        if !val_set.contains(name) && !flag_set.contains(name) {
            return Err(format!("unknown option '{}'", name));
        }

        if flag_set.contains(name) {
            if inline_val.is_some() {
                return Err(format!("option '{}' does not take a value", name));
            }
            flags.insert(name.to_string());
            i += 1;
        } else {
            let val = if let Some(iv) = inline_val {
                iv.to_string()
            } else if i + 1 < tokens.len() {
                let next = &tokens[i + 1];
                if next.starts_with('-') && !is_signed_number(next) {
                    return Err(format!("option '{}' requires a value", name));
                }
                i += 1;
                next.clone()
            } else {
                return Err(format!("option '{}' requires a value", name));
            };

            values.insert(name.to_string(), val.clone());
            repeated_values
                .entry(name.to_string())
                .or_default()
                .push(val);
            i += 1;
        }
    }

    Ok(OptionBag {
        positionals,
        values,
        repeated_values,
        flags,
    })
}

fn is_signed_number(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let (_prefix, rest) = if s.starts_with('+') || s.starts_with('-') {
        (&s[..1], &s[1..])
    } else {
        return false;
    };
    if rest.starts_with("0x") || rest.starts_with("0X") {
        i64::from_str_radix(&rest[2..], 16).is_ok()
    } else {
        rest.parse::<i64>().is_ok()
    }
}

fn parse_smali_color_mode(tokens: &[String], json: bool) -> Result<SmaliColorMode, String> {
    let options = parse_options(tokens, &["--apk", "--apks", "--color"], &[])?;
    let values = options.all_values("--color");
    if values.len() > 1 {
        return Err("option '--color' may only be provided once".to_string());
    }
    let mode = match values.first().map(|value| value.to_lowercase()).as_deref() {
        None | Some("auto") => SmaliColorMode::Auto,
        Some("always") => SmaliColorMode::Always,
        Some("never") => SmaliColorMode::Never,
        _ => return Err("--color must be auto, always, or never".to_string()),
    };
    if json && mode == SmaliColorMode::Always {
        return Err("--color always cannot be combined with --json".to_string());
    }
    Ok(mode)
}

fn highlight_smali(source: &str) -> String {
    const RESET: &str = "\x1b[0m";
    const DIRECTIVE: &str = "\x1b[36m";
    const OPCODE: &str = "\x1b[32m";
    const STRING: &str = "\x1b[33m";
    const DESCRIPTOR: &str = "\x1b[35m";
    const REGISTER: &str = "\x1b[34m";
    const LABEL: &str = "\x1b[96m";
    const NUMBER: &str = "\x1b[31m";
    const COMMENT: &str = "\x1b[90m";

    if source.is_empty() {
        return source.to_string();
    }
    let chars: Vec<char> = source.chars().collect();
    let mut output = String::with_capacity(source.len() + source.len() / 4);
    let mut in_method = false;
    let mut line_start = 0;
    while line_start < chars.len() {
        let newline = chars[line_start..].iter().position(|character| *character == '\n')
            .map(|offset| line_start + offset);
        let line_end = newline.unwrap_or(chars.len());
        let mut first_start = line_start;
        while first_start < line_end && chars[first_start].is_whitespace() {
            first_start += 1;
        }
        let mut first_end = first_start;
        while first_end < line_end && !chars[first_end].is_whitespace() {
            first_end += 1;
        }
        let first_token: String = chars[first_start..first_end].iter().collect();
        let method_end = first_token == ".end" && next_word_chars(&chars, first_end, line_end) == "method";
        let opcode_range = if in_method
            && first_start < first_end
            && !first_token.starts_with('.')
            && !first_token.starts_with(':')
            && !first_token.starts_with('#')
        {
            Some((first_start, first_end))
        } else {
            None
        };

        let mut index = line_start;
        while index < line_end {
            if let Some((opcode_start, opcode_end)) = opcode_range {
                if index == opcode_start {
                    append_colored_chars(&mut output, &chars, opcode_start, opcode_end, OPCODE, RESET);
                    index = opcode_end;
                    continue;
                }
            }
            let character = chars[index];
            if character == '#' {
                append_colored_chars(&mut output, &chars, index, line_end, COMMENT, RESET);
                break;
            }
            if character == '"' || character == '\'' {
                let token_end = quoted_end_chars(&chars, index, line_end, character);
                append_colored_chars(&mut output, &chars, index, token_end, STRING, RESET);
                index = token_end;
                continue;
            }
            if character == '.' && index + 1 < line_end && chars[index + 1].is_alphabetic() {
                let token_end = identifier_end_chars(&chars, index + 1, line_end, true);
                append_colored_chars(&mut output, &chars, index, token_end, DIRECTIVE, RESET);
                index = token_end;
                continue;
            }
            if character == ':' && index + 1 < line_end && is_label_char(chars[index + 1]) {
                let token_end = label_end_chars(&chars, index + 1, line_end);
                append_colored_chars(&mut output, &chars, index, token_end, LABEL, RESET);
                index = token_end;
                continue;
            }
            if character == '[' || character == 'L' {
                if let Some(token_end) = descriptor_end_chars(&chars, index, line_end) {
                    append_colored_chars(&mut output, &chars, index, token_end, DESCRIPTOR, RESET);
                    index = token_end;
                    continue;
                }
            }
            if (character == 'v' || character == 'p')
                && (index == line_start || !is_identifier_char(chars[index - 1]))
            {
                if let Some(token_end) = register_end_chars(&chars, index, line_end) {
                    append_colored_chars(&mut output, &chars, index, token_end, REGISTER, RESET);
                    index = token_end;
                    continue;
                }
            }
            if character.is_ascii_digit()
                || ((character == '-' || character == '+') && index + 1 < line_end && chars[index + 1].is_ascii_digit())
                || (character == '.' && index + 1 < line_end && chars[index + 1].is_ascii_digit())
            {
                if let Some(token_end) = number_end_chars(&chars, index, line_end) {
                    append_colored_chars(&mut output, &chars, index, token_end, NUMBER, RESET);
                    index = token_end;
                    continue;
                }
            }
            output.push(character);
            index += 1;
        }
        if let Some(newline) = newline {
            output.push(chars[newline]);
        }
        if first_token == ".method" {
            in_method = true;
        }
        if method_end {
            in_method = false;
        }
        if newline.is_none() {
            break;
        }
        line_start = line_end + 1;
    }
    output
}

fn append_colored_chars(output: &mut String, source: &[char], start: usize, end: usize, color: &str, reset: &str) {
    output.push_str(color);
    output.extend(source[start..end].iter().copied());
    output.push_str(reset);
}

fn next_word_chars(source: &[char], start: usize, end: usize) -> String {
    let mut index = start;
    while index < end && source[index].is_whitespace() {
        index += 1;
    }
    let word_start = index;
    while index < end && !source[index].is_whitespace() {
        index += 1;
    }
    source[word_start..index].iter().copied().collect()
}

fn quoted_end_chars(source: &[char], start: usize, end: usize, quote: char) -> usize {
    let mut index = start + 1;
    let mut escaped = false;
    while index < end {
        let character = source[index];
        if !escaped && character == quote {
            return index + 1;
        }
        escaped = !escaped && character == '\\';
        if character != '\\' {
            escaped = false;
        }
        index += 1;
    }
    end
}

fn descriptor_end_chars(source: &[char], start: usize, end: usize) -> Option<usize> {
    let mut index = start;
    while index < end && source[index] == '[' {
        index += 1;
    }
    if index >= end {
        return None;
    }
    if "VZBSCIJFD".contains(source[index]) {
        return Some(index + 1);
    }
    if source[index] != 'L' {
        return None;
    }
    index += 1;
    let type_start = index;
    while index < end && source[index] != ';' && !source[index].is_whitespace() {
        index += 1;
    }
    if index > type_start && index < end && source[index] == ';' {
        Some(index + 1)
    } else {
        None
    }
}

fn register_end_chars(source: &[char], start: usize, end: usize) -> Option<usize> {
    let mut index = start + 1;
    if index >= end || !source[index].is_ascii_digit() {
        return None;
    }
    while index < end && source[index].is_ascii_digit() {
        index += 1;
    }
    if index < end && is_identifier_char(source[index]) {
        return None;
    }
    Some(index)
}

fn number_end_chars(source: &[char], start: usize, end: usize) -> Option<usize> {
    let mut index = start;
    if source[index] == '-' || source[index] == '+' {
        index += 1;
    }
    if index + 1 < end && source[index] == '0' && (source[index + 1] == 'x' || source[index + 1] == 'X') {
        index += 2;
        let digits_start = index;
        while index < end && source[index].is_ascii_hexdigit() {
            index += 1;
        }
        if index == digits_start {
            return None;
        }
        if index < end && (source[index] == 'L' || source[index] == 'l') {
            index += 1;
        }
        return if index == end || !is_identifier_char(source[index]) { Some(index) } else { None };
    }
    let integer_start = index;
    while index < end && source[index].is_ascii_digit() {
        index += 1;
    }
    let mut has_digits = index > integer_start;
    if index < end && source[index] == '.' {
        index += 1;
        let fraction_start = index;
        while index < end && source[index].is_ascii_digit() {
            index += 1;
        }
        has_digits |= index > fraction_start;
    }
    if !has_digits {
        return None;
    }
    if index < end && (source[index] == 'e' || source[index] == 'E') {
        let exponent = index;
        index += 1;
        if index < end && (source[index] == '-' || source[index] == '+') {
            index += 1;
        }
        let exponent_start = index;
        while index < end && source[index].is_ascii_digit() {
            index += 1;
        }
        if index == exponent_start {
            index = exponent;
        }
    }
    if index < end && "fFdDlL".contains(source[index]) {
        index += 1;
    }
    if index == end || !is_identifier_char(source[index]) { Some(index) } else { None }
}

fn label_end_chars(source: &[char], start: usize, end: usize) -> usize {
    let mut index = start;
    while index < end && is_label_char(source[index]) {
        index += 1;
    }
    index
}

fn identifier_end_chars(source: &[char], start: usize, end: usize, allow_hyphen: bool) -> usize {
    let mut index = start;
    while index < end && (is_identifier_char(source[index]) || (allow_hyphen && source[index] == '-')) {
        index += 1;
    }
    index
}

fn is_identifier_char(character: char) -> bool {
    character.is_alphanumeric() || character == '_' || character == '$'
}

fn is_label_char(character: char) -> bool {
    is_identifier_char(character) || character == '-' || character == '.'
}

fn collect_apk_options(opts: &OptionBag) -> Result<Vec<String>, String> {
    let singular = opts.all_values("--apk");
    let plural = opts.all_values("--apks");
    if !singular.is_empty() && !plural.is_empty() {
        return Err("provide APKs with --apk or --apks, not both".to_string());
    }
    let mut res = singular;
    res.extend(plural);
    Ok(res)
}

fn has_analysis_options(opts: &OptionBag) -> bool {
    ["--mode", "--at-index", "--at-offset", "--exclude-registers", "--simulate-alloc"]
        .iter()
        .any(|o| !opts.all_values(o).is_empty())
        || opts.flag("--liveness")
}

fn parse_non_negative_int(val: &str, option: &str) -> Result<i64, String> {
    match val.parse::<i64>() {
        Ok(n) if n >= 0 => Ok(n),
        _ => Err(format!("{} must be non-negative", option)),
    }
}

fn parse_offset(val: &str, option: &str) -> Result<i64, String> {
    let prefixed_hex = val.starts_with("0x") || val.starts_with("0X");
    let digits = if prefixed_hex { &val[2..] } else { val };
    let radix = if prefixed_hex {
        if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("{} must be a non-negative decimal or hexadecimal offset (use 0x prefix for hex)", option));
        }
        16
    } else if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
        10
    } else if !digits.is_empty()
        && digits.chars().any(|c| c.is_ascii_alphabetic())
        && digits.chars().all(|c| c.is_ascii_hexdigit())
    {
        // Preserve the historical bare-hex spelling for values such as 002e.
        16
    } else {
        return Err(format!("{} must be a non-negative decimal or hexadecimal offset (use 0x prefix for hex)", option));
    };
    i64::from_str_radix(digits, radix)
        .map_err(|_| format!("{} is out of range", option))
}

fn parse_physical_register(val: &str, option: &str) -> Result<i64, String> {
    match val.strip_prefix('v') {
        Some(num) if !num.is_empty() && num.chars().all(|c| c.is_ascii_digit()) => num
            .parse::<i64>()
            .map_err(|_| format!("{} register '{}' is out of range", option, val)),
        _ => Err(format!("{} values must be physical registers in vN form", option)),
    }
}

fn opt_int(val: Option<i64>) -> serde_json::Value {
    val.map(serde_json::Value::from).unwrap_or(serde_json::Value::Null)
}

fn build_register_analysis_args(
    opts: &OptionBag,
    method: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let mut args = serde_json::Map::new();
    args.insert("method".to_string(), serde_json::json!(method));
    if !has_analysis_options(opts) {
        return Ok(args);
    }
    let mode = opts.value("--mode").unwrap_or("sound");
    if mode != "register_provider" && mode != "sound" {
        return Err("--mode must be register_provider or sound".to_string());
    }
    let at_index = match opts.value("--at-index") {
        Some(v) => Some(parse_non_negative_int(v, "--at-index")?),
        None => None,
    };
    let at_offset = match opts.value("--at-offset") {
        Some(v) => Some(parse_offset(v, "--at-offset")?),
        None => None,
    };
    let mut excluded_raw = Vec::new();
    for entry in opts.all_values("--exclude-registers") {
        for part in entry.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                excluded_raw.push(trimmed.to_string());
            }
        }
    }
    let mut excluded = Vec::new();
    for reg in &excluded_raw {
        excluded.push(parse_physical_register(reg, "--exclude-registers")?);
    }
    let simulate_alloc = match opts.value("--simulate-alloc") {
        Some(v) => match v.parse::<i64>() {
            Ok(n) if n > 0 => Some(n),
            _ => return Err("--simulate-alloc must be at least 1".to_string()),
        },
        None => None,
    };
    if simulate_alloc.is_some() && mode != "register_provider" {
        return Err("--simulate-alloc requires --mode register_provider".to_string());
    }
    args.insert("mode".to_string(), serde_json::json!(mode));
    args.insert("at_index".to_string(), opt_int(at_index));
    args.insert("at_offset_code_units".to_string(), opt_int(at_offset));
    args.insert(
        "exclude_registers".to_string(),
        serde_json::Value::Array(excluded.into_iter().map(serde_json::Value::from).collect()),
    );
    args.insert(
        "exclude_registers_raw".to_string(),
        serde_json::Value::Array(excluded_raw.into_iter().map(serde_json::Value::String).collect()),
    );
    args.insert("simulate_alloc".to_string(), opt_int(simulate_alloc));
    args.insert("liveness".to_string(), serde_json::Value::Bool(opts.flag("--liveness")));
    Ok(args)
}

fn resolve_apks(opts: &OptionBag, expected_pos_when_no_apk: usize) -> Result<(Vec<String>, Vec<String>), String> {
    let apk_opts = collect_apk_options(opts)?;
    if apk_opts.is_empty() {
        if opts.positionals.len() < expected_pos_when_no_apk {
            return Err("requires APK".to_string());
        }
        let apk = normalize_apk_path(&opts.positionals[0])?;
        let remaining = opts.positionals[1..].to_vec();
        Ok((vec![apk], remaining))
    } else {
        let mut normalized = Vec::new();
        for a in apk_opts {
            normalized.push(normalize_apk_path(&a)?);
        }
        Ok((normalized, opts.positionals.clone()))
    }
}

fn make_request(
    cmd: &str,
    apks: Vec<String>,
    args: serde_json::Map<String, serde_json::Value>,
    json_output: bool,
) -> serde_json::Value {
    let mut req = serde_json::Map::new();
    req.insert("id".to_string(), serde_json::Value::String("1".to_string()));
    req.insert("cmd".to_string(), serde_json::Value::String(cmd.to_string()));
    req.insert(
        "format".to_string(),
        serde_json::Value::String(if json_output { "json" } else { "compact" }.to_string()),
    );

    let mut final_args = args;
    if apks.len() == 1 {
        req.insert("apk".to_string(), serde_json::Value::String(apks[0].clone()));
    } else if apks.len() > 1 {
        final_args.insert(
            "apks".to_string(),
            serde_json::Value::Array(apks.into_iter().map(serde_json::Value::String).collect()),
        );
    }
    req.insert("args".to_string(), serde_json::Value::Object(final_args));
    serde_json::Value::Object(req)
}

fn read_socket(path: &Path, request: &serde_json::Value, timeout: Duration) -> Result<String, String> {
    let payload = serde_json::to_string(request).map_err(|e| e.to_string())? + "\n";
    let mut stream = UnixStream::connect(path).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(timeout)).ok();
    stream
        .write_all(payload.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.shutdown(Shutdown::Write).ok();

    let mut res = Vec::new();
    stream
        .take(MAX_DAEMON_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut res)
        .map_err(|e| e.to_string())?;
    if res.len() > MAX_DAEMON_RESPONSE_BYTES {
        return Err(format!(
            "daemon response exceeds the maximum supported wire size of {MAX_DAEMON_RESPONSE_BYTES} bytes"
        ));
    }
    let text = String::from_utf8(res).map_err(|e| format!("non-UTF8 daemon output: {}", e))?;
    if text.trim().is_empty() {
        return Err("daemon returned empty response".to_string());
    }
    Ok(text)
}

fn socket_is_live(path: &Path) -> bool {
    UnixStream::connect(path).is_ok()
}

pub(crate) fn get_server_command() -> Option<Command> {
    if let Ok(bin) = env::var("DEXSCOPE_SERVER_BIN") {
        let p = PathBuf::from(bin.trim());
        if p.is_file() {
            return Some(Command::new(p));
        }
    }
    // Release archives ship dexscope-server beside this binary, which may be symlinked onto PATH.
    if let Ok(exe) = env::current_exe().and_then(fs::canonicalize) {
        let sibling = exe.with_file_name("dexscope-server");
        if sibling.is_file() {
            return Some(Command::new(sibling));
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let server_bin = PathBuf::from(&home).join(".local/bin/dexscope-server");
    if server_bin.is_file() {
        return Some(Command::new(server_bin));
    }
    let launcher_dir = PathBuf::from(&home).join(".cache/dexscope/launchers");
    if launcher_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&launcher_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().map_or(false, |ext| ext == "jar") {
                    let java_bin = env::var("JAVA_HOME")
                        .map(|h| PathBuf::from(h).join("bin/java"))
                        .unwrap_or_else(|_| PathBuf::from("java"));
                    let mut cmd = Command::new(java_bin);
                    cmd.arg("-jar").arg(p);
                    return Some(cmd);
                }
            }
        }
    }
    None
}

fn spawn_daemon() -> Result<(), String> {
    let exe = env::current_exe()
        .map_err(|e| format!("cannot locate dexscope executable to auto-start daemon: {}", e))?;
    let sock = socket_paths()[0].clone();
    let log = server::open_dexscope_log("daemon.log")
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());
    let mut cmd = Command::new(exe);
    cmd.arg("server")
        .arg("--socket")
        .arg(&sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(log);

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe extern "C" {
            fn setsid() -> i32;
        }
        unsafe {
            cmd.pre_exec(|| {
                setsid();
                Ok(())
            });
        }
    }

    cmd.spawn()
        .map_err(|e| format!("failed to spawn daemon: {}", e))?;

    let timeout_secs = env::var("DEXSCOPE_STARTUP_TIMEOUT")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_STARTUP_TIMEOUT_SECS);

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while Instant::now() < deadline {
        if socket_is_live(&sock) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Err("daemon did not open socket within startup timeout".to_string())
}

struct ClientResponse {
    ok: bool,
    body: String,
    error_detail: Option<String>,
}

fn decode_response(raw: &str) -> ClientResponse {
    let first_break = raw.find('\n');
    let (first_line, body) = match first_break {
        Some(idx) => (raw[..idx].trim_end_matches('\r'), &raw[idx + 1..]),
        None => (raw.trim_end_matches('\r'), ""),
    };

    if first_line.starts_with("OK ") || first_line.starts_with("ERR ") {
        let parts: Vec<&str> = first_line.split_whitespace().collect();
        if parts.len() >= 2 {
            if let Ok(code) = parts[1].parse::<i32>() {
                if code >= 400 {
                    let diag = if parts.len() > 2 {
                        parts[2..].join(" ")
                    } else if !body.trim().is_empty() {
                        body.trim().to_string()
                    } else {
                        format!("error status {}", code)
                    };
                    return ClientResponse {
                        ok: false,
                        body: body.to_string(),
                        error_detail: Some(diag),
                    };
                }
                return ClientResponse {
                    ok: true,
                    body: body.to_string(),
                    error_detail: None,
                };
            }
        }
    }

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
        if let Some(ok) = val.get("ok").and_then(|v| v.as_bool()) {
            if !ok {
                let diag = val
                    .get("error")
                    .and_then(|e| e.get("message"))
                    .and_then(|m| m.as_str())
                    .unwrap_or("daemon returned an error")
                    .to_string();
                return ClientResponse {
                    ok: false,
                    body: raw.trim().to_string(),
                    error_detail: Some(diag),
                };
            }
        }
    }

    ClientResponse {
        ok: true,
        body: raw.trim_end().to_string(),
        error_detail: None,
    }
}

fn execute_request(req: serde_json::Value, timeout: Duration) -> Result<ClientResponse, String> {
    for sp in socket_paths() {
        if let Ok(raw) = read_socket(&sp, &req, timeout) {
            return Ok(decode_response(&raw));
        }
    }
    // Try auto-spawning
    spawn_daemon()?;
    for sp in socket_paths() {
        if let Ok(raw) = read_socket(&sp, &req, timeout) {
            return Ok(decode_response(&raw));
        }
    }
    Err("daemon socket is unavailable".to_string())
}

fn run_server_passthrough(args: &[String]) {
    let mut cmd = get_server_command().unwrap_or_else(|| {
        eprintln!("dexscope: cannot find dexscope server launcher (expected ~/.local/bin/dexscope-server or cached jar)");
        exit(1);
    });
    cmd.arg("server").args(args);
    let status = cmd.status().unwrap_or_else(|e| {
        eprintln!("dexscope: failed to run server: {}", e);
        exit(1);
    });
    exit(status.code().unwrap_or(1));
}

fn run_daemon_command(tokens: &[String], json: bool) -> Result<(), String> {
    if tokens.is_empty() {
        return Err("daemon requires one of: status, start, stop, restart, trim, logs".to_string());
    }
    let action = tokens[0].to_lowercase().replace('_', "-");
    let opts = parse_options(&tokens[1..], &["--tail"], &[])?;

    if action == "logs" {
        let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let log_path = PathBuf::from(home).join(".dexscope/daemon.log");
        let tail_count = opts
            .value("--tail")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(200);
        if log_path.is_file() {
            let content = fs::read_to_string(&log_path).map_err(|e| e.to_string())?;
            let lines: Vec<&str> = content.lines().collect();
            let start = lines.len().saturating_sub(tail_count);
            let slice = &lines[start..];
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "log": slice.join("\n") })
                );
            } else {
                for l in slice {
                    println!("{}", l);
                }
            }
        }
        return Ok(());
    }

    let timeout = Duration::from_millis(1000);
    match action.as_str() {
        "status" => {
            let req = make_request("ping", vec![], serde_json::Map::new(), json);
            let live = socket_paths().iter().any(|p| socket_is_live(p));
            if !live {
                if json {
                    println!(r#"{{"status":"stopped"}}"#);
                } else {
                    println!("STOPPED");
                }
                return Ok(());
            }
            match execute_request(req, timeout) {
                Ok(resp) if resp.ok => {
                    if json {
                        println!("{}", resp.body);
                    } else {
                        println!("RUNNING");
                    }
                }
                _ => {
                    if json {
                        println!(r#"{{"status":"stopped"}}"#);
                    } else {
                        println!("STOPPED");
                    }
                }
            }
        }
        "stop" => {
            let req = make_request("shutdown", vec![], serde_json::Map::new(), json);
            match execute_request(req, timeout) {
                Ok(_) => {
                    if json {
                        println!(r#"{{"status":"stopped"}}"#);
                    } else {
                        println!("STOPPED");
                    }
                }
                Err(_) => {
                    if json {
                        println!(r#"{{"status":"stopped"}}"#);
                    } else {
                        println!("STOPPED");
                    }
                }
            }
        }
        "start" => {
            let live = socket_paths().iter().any(|p| socket_is_live(p));
            if !live {
                spawn_daemon()?;
            }
            if json {
                println!(r#"{{"status":"running"}}"#);
            } else {
                println!("RUNNING");
            }
        }
        "restart" => {
            let req = make_request("shutdown", vec![], serde_json::Map::new(), json);
            let _ = execute_request(req, timeout);
            std::thread::sleep(Duration::from_millis(200));
            spawn_daemon()?;
            if json {
                println!(r#"{{"status":"running"}}"#);
            } else {
                println!("RUNNING");
            }
        }
        "trim" | "clear-cache" => {
            let req = make_request("trim_cache", vec![], serde_json::Map::new(), json);
            let resp = execute_request(req, timeout)?;
            if resp.ok {
                if json {
                    println!(r#"{{"status":"cache_cleared"}}"#);
                } else {
                    println!("CACHE_CLEARED");
                }
            } else {
                return Err(resp.error_detail.unwrap_or(resp.body));
            }
        }
        _ => return Err(format!("unknown daemon action '{}'", action)),
    }
    Ok(())
}

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_usage();
        exit(0);
    }

    if raw_args[0] == "server" {
        let tokens = &raw_args[1..];
        if tokens.iter().any(|t| t == "--help" || t == "-h") {
            print_server_usage();
            exit(0);
        }
        if env::var("DEXSCOPE_JVM_SERVER").as_deref() == Ok("1") {
            run_server_passthrough(tokens);
            return;
        }
        exit(server::run(tokens));
    }

    let raw_args = match server::handles::resolve_args(raw_args, &socket_paths()) {
        Ok(args) => args,
        Err(error) => {
            eprintln!("dexscope: {}", error);
            exit(2);
        }
    };

    let mut json_output = false;
    let mut hints = env::var("DEXSCOPE_HINTS").map(|v| v.trim() != "0").unwrap_or(true);
    let mut filtered_args = Vec::new();
    for arg in raw_args {
        if arg == "--json" {
            json_output = true;
        } else if arg == "--no-hints" {
            hints = false;
        } else if arg == "--version" || arg == "-V" {
            println!("dexscope {}", VERSION);
            exit(0);
        } else if arg == "--help" || arg == "-h" {
            print_usage();
            exit(0);
        } else {
            filtered_args.push(arg);
        }
    }

    if filtered_args.is_empty() {
        print_usage();
        exit(0);
    }

    let command = match filtered_args[0].to_lowercase().replace('_', "-").as_str() {
        "dump-class" => "smali".to_string(),
        canonical => canonical.to_string(),
    };
    let tokens = &filtered_args[1..];

    if command == "daemon" {
        if let Err(e) = run_daemon_command(tokens, json_output) {
            eprintln!("dexscope: {}", e);
            exit(1);
        }
        return;
    }

    let smali_color_mode = if command == "smali" {
        match parse_smali_color_mode(tokens, json_output) {
            Ok(mode) => mode,
            Err(error) => {
                eprintln!("dexscope: {}", error);
                exit(2);
            }
        }
    } else {
        SmaliColorMode::Never
    };

    let (mut request_tokens, output_file) = if command == "inspect-method" {
        match extract_output_file(tokens) {
            Ok(result) => result,
            Err(error) => {
                eprintln!("dexscope: {}", error);
                exit(2);
            }
        }
    } else {
        (tokens.to_vec(), None)
    };
    if output_file.is_some() && !request_tokens.iter().any(|token| token == "--all") {
        request_tokens.push("--all".to_string());
    }

    let req_res = build_request(&command, &request_tokens, json_output);
    let req = match req_res {
        Ok(mut r) => {
            if hints && !json_output && output_file.is_none() && !matches!(command.as_str(), "smali" | "jadx" | "churn" | "hook-diff") {
                if let Some(args) = r.get_mut("args").and_then(|a| a.as_object_mut()) {
                    if args.get("type").and_then(|t| t.as_str()) != Some("xml") {
                        args.insert("hints".to_string(), serde_json::json!(true));
                    }
                }
            }
            r
        }
        Err(e) => {
            eprintln!("dexscope: {}", e);
            exit(2);
        }
    };

    let timeout_secs = if matches!(command.as_str(), "churn" | "hook-diff")
        || (command == "index" && request_tokens.first().map(|s| s.as_str()) == Some("prewarm"))
    {
        LONG_REQUEST_TIMEOUT_SECS
    } else {
        env::var("DEXSCOPE_REQUEST_TIMEOUT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS)
    };

    match execute_request(req, Duration::from_secs(timeout_secs)) {
        Ok(resp) => {
            if resp.ok {
                if let Some(path) = output_file.as_ref() {
                    if let Err(error) = fs::write(path, resp.body.as_bytes()) {
                        eprintln!("dexscope: cannot write inspect-method output to {}: {}", path.display(), error);
                        exit(1);
                    }
                    eprintln!("dexscope: wrote full inspect-method listing to {}", path.display());
                } else {
                    let output = if command == "smali"
                        && !json_output
                        && smali_color_mode.should_color(std::io::stdout().is_terminal())
                    {
                        highlight_smali(&resp.body)
                    } else {
                        resp.body.clone()
                    };
                    print!("{}", output);
                    if !output.ends_with('\n') {
                        println!();
                    }
                }
                if matches!(command.as_str(), "verify-method" | "verify-class" | "verify-diff") && is_verification_failed(&resp.body, json_output) {
                    exit(1);
                }
                if command == "verify-hook" && is_hook_failed(&resp.body, json_output) {
                    exit(1);
                }
                if matches!(command.as_str(), "churn" | "hook-diff") && is_churn_failed(&resp.body, json_output) {
                    exit(1);
                }
                exit(0);
            } else {
                if json_output {
                    println!("{}", resp.body);
                } else {
                    eprintln!("dexscope: {}", resp.error_detail.unwrap_or(resp.body));
                }
                exit(1);
            }
        }
        Err(e) => {
            eprintln!("dexscope: {}", e);
            exit(1);
        }
    }
}

fn extract_output_file(tokens: &[String]) -> Result<(Vec<String>, Option<PathBuf>), String> {
    let mut remaining = Vec::new();
    let mut output = None;
    let mut index = 0;
    while index < tokens.len() {
        let token = &tokens[index];
        if token == "--out" || token.starts_with("--out=") {
            if output.is_some() {
                return Err("option '--out' may only be provided once".to_string());
            }
            let value = if token == "--out" {
                index += 1;
                tokens.get(index).ok_or_else(|| "option '--out' requires a value".to_string())?
            } else {
                token.split_once('=').map(|(_, value)| value).unwrap_or("")
            };
            output = Some(normalize_output_path(value)?);
        } else {
            remaining.push(token.clone());
        }
        index += 1;
    }
    Ok((remaining, output))
}

fn normalize_output_path(value: &str) -> Result<PathBuf, String> {
    if value.trim().is_empty() || value.trim() == "." || value.trim() == ".." {
        return Err("output path must be a non-empty path other than '.' or '..'".to_string());
    }
    let path = Path::new(value);
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|error| format!("cannot determine working directory: {}", error))?
            .join(path)
    };
    normalize_components(&absolute).map(PathBuf::from)
}

fn is_hook_failed(body: &str, json: bool) -> bool {
    if json {
        return serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|root| root.get("result").cloned())
            .map(|result| match result {
                serde_json::Value::Array(items) => items.iter().any(|item| {
                    item.get("result").and_then(|nested| nested.get("passed")).and_then(|passed| passed.as_bool()) == Some(false)
                }),
                _ => result.get("passed").and_then(|passed| passed.as_bool()) == Some(false),
            })
            .unwrap_or(false);
    }
    body.lines().any(|line| line.starts_with("FAIL ") || line.contains("\tFAIL\t"))
}

fn read_stack_text(source: Option<&str>) -> Result<String, String> {
    let maximum_bytes = (MAX_STACK_TEXT_CHARS * 4 + 1) as u64;
    let mut text = String::new();
    match source {
        None | Some("-") => {
            std::io::stdin()
                .take(maximum_bytes)
                .read_to_string(&mut text)
                .map_err(|error| format!("cannot read stack trace from stdin: {}", error))?;
        }
        Some(path) => {
            let normalized = normalize_apk_path(path)?;
            let metadata = fs::metadata(&normalized)
                .map_err(|error| format!("cannot read stack trace from '{}': {}", path, error))?;
            if metadata.len() > maximum_bytes {
                return Err(format!("stack trace exceeds {} characters", MAX_STACK_TEXT_CHARS));
            }
            text = fs::read_to_string(&normalized)
                .map_err(|error| format!("cannot read stack trace from '{}': {}", path, error))?;
        }
    }
    if text.chars().count() > MAX_STACK_TEXT_CHARS || text.len() > maximum_bytes as usize - 1 {
        return Err(format!("stack trace exceeds {} characters", MAX_STACK_TEXT_CHARS));
    }
    Ok(text)
}

fn is_churn_failed(body: &str, json: bool) -> bool {
    if !json {
        return body.starts_with("FAILED:");
    }
    // An unreadable result must not pass a CI gate.
    serde_json::from_str::<serde_json::Value>(body)
        .map_or(true, |root| root["result"]["status"].as_str() != Some("OK"))
}

fn is_verification_failed(body: &str, json: bool) -> bool {
    if json {
        if let Ok(root) = serde_json::from_str::<serde_json::Value>(body) {
            let status = root.get("status").and_then(|s| s.as_str());
            let invalid_count = root.get("invalid_methods").and_then(|c| c.as_i64())
                .or_else(|| root.get("invalid_methods_count").and_then(|c| c.as_i64()))
                .unwrap_or(0);
            return status == Some("INVALID") || invalid_count > 0;
        }
    }
    body.starts_with("FAILED:") || body.contains(": INVALID") || body.lines().next().map(|l| l.contains("INVALID")).unwrap_or(false)
}

fn build_request(command: &str, tokens: &[String], json: bool) -> Result<serde_json::Value, String> {
    match command {
        "ping" => {
            if !tokens.is_empty() {
                return Err("ping does not take arguments".to_string());
            }
            Ok(make_request("ping", vec![], serde_json::Map::new(), json))
        }
        "search-classes" => {
            let opts = parse_options(
                tokens,
                &["--prefix", "--query", "--super", "--implements", "--limit", "--apk", "--apks"],
                &["--table"],
            )?;
            let (apks, _) = resolve_apks(&opts, 1)?;
            let mut args = serde_json::Map::new();
            if let Some(p) = opts.value("--prefix") {
                args.insert("package_filter".to_string(), serde_json::json!(canonicalize_package_prefix(p)));
            }
            if let Some(q) = opts.value("--query") {
                args.insert("query".to_string(), serde_json::json!(q));
            }
            if let Some(s) = opts.value("--super") {
                args.insert("superclass".to_string(), serde_json::json!(s));
            }
            if let Some(i) = opts.value("--implements") {
                args.insert("implements_interface".to_string(), serde_json::json!(i));
            }
            if let Some(l) = opts.value("--limit") {
                if let Ok(limit_num) = l.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(limit_num));
                }
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("search_classes", apks, args, json))
        }
        "inspect-class" => {
            let opts = parse_options(
                tokens,
                &["--filter", "--limit", "--apk", "--apks"],
                &["--methods", "--fields", "--table"],
            )?;
            if opts.flag("--methods") && opts.flag("--fields") {
                return Err("--methods and --fields are mutually exclusive".to_string());
            }
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let class_str = pos.last().ok_or_else(|| "inspect-class requires class".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("class".to_string(), serde_json::json!(canonicalize_class_descriptor(class_str)));
            args.insert("include_fields".to_string(), serde_json::json!(!opts.flag("--methods")));
            args.insert("include_methods".to_string(), serde_json::json!(!opts.flag("--fields")));
            if let Some(f) = opts.value("--filter") {
                args.insert("member_filter".to_string(), serde_json::json!(f));
            }
            if let Some(l) = opts.value("--limit") {
                if let Ok(limit_num) = l.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(limit_num));
                }
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("inspect_class", apks, args, json))
        }
        "smali" => {
            let opts = parse_options(tokens, &["--apk", "--apks", "--color"], &[])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            if apks.len() != 1 {
                return Err("smali accepts exactly one APK".to_string());
            }
            if pos.len() != 1 {
                return Err("smali requires exactly one class".to_string());
            }
            let mut args = serde_json::Map::new();
            args.insert(
                "class".to_string(),
                serde_json::json!(canonicalize_class_descriptor(&pos[0])),
            );
            Ok(make_request("smali", apks, args, json))
        }
        "manifest" => {
            let opts = parse_options(
                tokens,
                &["--action", "--scheme", "--query", "--apk", "--apks"],
                &["--activities", "--services", "--receivers", "--schemes", "--package", "--xml", "--table"],
            )?;
            let (apks, _) = resolve_apks(&opts, 1)?;
            let targets = ["activities", "services", "receivers", "schemes", "package", "xml"];
            let active_targets: Vec<&str> = targets.iter().copied().filter(|t| opts.flag(&format!("--{}", t))).collect();
            if active_targets.len() > 1 {
                return Err("manifest target options are mutually exclusive".to_string());
            }
            let mut args = serde_json::Map::new();
            if let Some(t) = active_targets.first() {
                args.insert("type".to_string(), serde_json::json!(t));
            }
            if let Some(a) = opts.value("--action") {
                args.insert("action".to_string(), serde_json::json!(a));
            }
            if let Some(s) = opts.value("--scheme") {
                args.insert("scheme".to_string(), serde_json::json!(s));
            }
            if let Some(q) = opts.value("--query") {
                args.insert("query".to_string(), serde_json::json!(q));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("manifest", apks, args, json))
        }
        "inspect-method" => {
            let opts = parse_options(
                tokens,
                &["--around-offset", "--limit", "-p", "--pattern", "--filter", "-C", "--context", "--mode", "--at-index", "--at-offset", "--exclude-registers", "--simulate-alloc", "--apk", "--apks"],
                &["--table", "--liveness", "--all", "--enum-cases"],
            )?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let method_str = pos.last().ok_or_else(|| "inspect-method requires method".to_string())?;
            let method = canonicalize_method_signature(method_str);
            if has_analysis_options(&opts) {
                if opts.flag("--all") {
                    return Err("--all cannot be combined with register analysis options".to_string());
                }
                let args = build_register_analysis_args(&opts, &method)?;
                return Ok(make_request("analyze_registers", apks, args, json));
            }
            let mut args = serde_json::Map::new();
            args.insert("method".to_string(), serde_json::json!(method));
            if let Some(o) = opts.value("--around-offset") {
                args.insert("around_offset".to_string(), serde_json::json!(parse_offset(o, "--around-offset")?));
            }
            if let Some(l) = opts.value("--limit") {
                if let Ok(limit_num) = l.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(limit_num));
                }
            }
            let pat = opts.value("-p").or_else(|| opts.value("--pattern")).or_else(|| opts.value("--filter"));
            if let Some(p) = pat {
                args.insert("pattern".to_string(), serde_json::json!(p));
                let ctx = opts.value("-C").or_else(|| opts.value("--context")).and_then(|v| v.parse::<i64>().ok()).unwrap_or(5);
                args.insert("context_lines".to_string(), serde_json::json!(ctx));
            }
            if opts.flag("--all") {
                args.insert("all".to_string(), serde_json::json!(true));
            }
            if opts.flag("--enum-cases") {
                args.insert("enum_cases".to_string(), serde_json::json!(true));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("inspect_method", apks, args, json))
        }
        "enum" => {
            let opts = parse_options(tokens, &["--apk", "--apks"], &["--table"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            if pos.len() != 1 {
                return Err("enum requires exactly one class".to_string());
            }
            let class = &pos[0];
            let mut args = serde_json::Map::new();
            args.insert("class".to_string(), serde_json::json!(canonicalize_class_descriptor(class)));
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("enum", apks, args, json))
        }
        "trace-arg" => {
            let opts = parse_options(
                tokens,
                &["--at-offset", "--at-index", "--reg", "--apk", "--apks"],
                &["--table"],
            )?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            if pos.len() != 1 {
                return Err("trace-arg requires exactly one method".to_string());
            }
            let method = &pos[0];
            let at_index = opts.value("--at-index")
                .map(|value| parse_non_negative_int(value, "--at-index"))
                .transpose()?;
            let at_offset = opts.value("--at-offset")
                .map(|value| parse_offset(value, "--at-offset"))
                .transpose()?;
            if at_index.is_some() == at_offset.is_some() {
                return Err("trace-arg requires exactly one of --at-offset or --at-index".to_string());
            }
            let register = opts.value("--reg")
                .ok_or_else(|| "trace-arg requires --reg vN".to_string())
                .and_then(|value| parse_physical_register(value, "--reg"))?;
            let mut args = serde_json::Map::new();
            args.insert("method".to_string(), serde_json::json!(canonicalize_method_signature(method)));
            args.insert("register".to_string(), serde_json::json!(register));
            if let Some(index) = at_index {
                args.insert("at_index".to_string(), serde_json::json!(index));
            }
            if let Some(offset) = at_offset {
                args.insert("at_offset_code_units".to_string(), serde_json::json!(offset));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("trace_arg", apks, args, json))
        }
        "ctor-fields" => {
            let opts = parse_options(tokens, &["--apk", "--apks"], &["--table"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            if pos.len() != 1 {
                return Err("ctor-fields requires exactly one class".to_string());
            }
            let class = &pos[0];
            let mut args = serde_json::Map::new();
            args.insert("class".to_string(), serde_json::json!(canonicalize_class_descriptor(class)));
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("ctor_fields", apks, args, json))
        }
        "grep-insns" => {
            let opts = parse_options(
                tokens,
                &["--package", "--class-filter", "--method-name", "--pattern", "--limit", "--apk", "--apks"],
                &["--allow-broad", "--table"],
            )?;
            let (apks, pos) = resolve_apks(&opts, 1)?;
            if !pos.is_empty() {
                return Err("grep-insns takes no positional arguments after APK".to_string());
            }
            let package = opts.value("--package")
                .ok_or_else(|| "grep-insns requires --package PREFIX".to_string())?;
            let pattern = opts.value("--pattern")
                .ok_or_else(|| "grep-insns requires --pattern REGEX".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("package_prefix".to_string(), serde_json::json!(canonicalize_package_prefix(package)));
            args.insert("pattern".to_string(), serde_json::json!(pattern));
            args.insert("allow_broad".to_string(), serde_json::json!(opts.flag("--allow-broad")));
            if let Some(filter) = opts.value("--class-filter") {
                args.insert("class_filter".to_string(), serde_json::json!(filter));
            }
            if let Some(name) = opts.value("--method-name") {
                args.insert("method_name".to_string(), serde_json::json!(name));
            }
            if let Some(limit) = opts.value("--limit") {
                let parsed = parse_non_negative_int(limit, "--limit")?;
                if parsed == 0 { return Err("--limit must be at least 1".to_string()); }
                args.insert("limit".to_string(), serde_json::json!(parsed));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("grep_insns", apks, args, json))
        }
        "diff" => {
            if tokens.len() < 3 {
                return Err("diff requires APK1, APK2, and method signature".to_string());
            }
            let apk1 = normalize_apk_path(&tokens[0])?;
            let apk2 = normalize_apk_path(&tokens[1])?;
            let method = canonicalize_method_signature(&tokens[2]);
            let mut args = serde_json::Map::new();
            args.insert("source_apk".to_string(), serde_json::json!(apk1));
            args.insert("target_apk".to_string(), serde_json::json!(apk2));
            args.insert("source_method".to_string(), serde_json::json!(method));
            args.insert("target_method".to_string(), serde_json::json!(method));
            Ok(make_request("diff_methods", vec![], args, json))
        }
        "anchors" => {
            let opts = parse_options(
                tokens,
                &["--string", "--method", "--int", "--type", "--limit", "--cursor", "--apk", "--apks"],
                &["--table"],
            )?;
            let (apks, _) = resolve_apks(&opts, 1)?;
            let kinds = [
                ("string", opts.value("--string")),
                ("method", opts.value("--method")),
                ("integer", opts.value("--int")),
                ("type", opts.value("--type")),
            ];
            let active_kinds: Vec<(&str, &str)> = kinds.iter().filter_map(|(k, v)| v.map(|val| (*k, val))).collect();
            if active_kinds.len() != 1 {
                return Err("anchors requires exactly one of --string, --method, --int, --type".to_string());
            }
            let (kind, val) = active_kinds[0];
            let mut args = serde_json::Map::new();
            args.insert("kind".to_string(), serde_json::json!(kind));
            let anchor_val = if kind == "type" {
                canonicalize_class_descriptor(val)
            } else if kind == "method" {
                canonicalize_method_signature(val)
            } else {
                val.to_string()
            };
            args.insert("anchor".to_string(), serde_json::json!(anchor_val));
            if let Some(l) = opts.value("--limit") {
                if let Ok(limit_num) = l.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(limit_num));
                }
            }
            if let Some(c) = opts.value("--cursor") {
                args.insert("cursor".to_string(), serde_json::json!(c));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("search_anchors", apks, args, json))
        }
        "find" => {
            let opts = parse_options(tokens, &["--limit", "--apk", "--apks"], &["--exact"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            if pos.len() != 1 {
                return Err("find requires APK and TEXT (quote text that contains spaces)".to_string());
            }
            let mut args = serde_json::Map::new();
            args.insert("text".to_string(), serde_json::json!(pos[0]));
            if opts.flag("--exact") {
                args.insert("exact".to_string(), serde_json::json!(true));
            }
            if let Some(l) = opts.value("--limit") {
                let limit_num = l.parse::<i64>().map_err(|_| "find --limit requires an integer".to_string())?;
                args.insert("limit".to_string(), serde_json::json!(limit_num));
            }
            Ok(make_request("find_text", apks, args, json))
        }
        "xref" => {
            let opts = parse_options(
                tokens,
                &["--direction", "--kind", "--opcode", "--package", "--offset", "--limit", "--depth", "--apk", "--apks"],
                &["--table"],
            )?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let target_str = pos.last().ok_or_else(|| "xref requires target".to_string())?;
            let direction = match opts.value("--direction").unwrap_or("in") {
                "in" | "incoming" => "incoming",
                "out" | "outgoing" => "outgoing",
                other => return Err(format!("invalid direction '{}', must be in or out", other)),
            };
            let kind = opts.value("--kind");
            let mut args = serde_json::Map::new();
            args.insert("target".to_string(), serde_json::json!(canonicalize_target(target_str, kind)));
            args.insert("direction".to_string(), serde_json::json!(direction));
            if let Some(k) = kind {
                args.insert("kind".to_string(), serde_json::json!(k));
            }
            if let Some(p) = opts.value("--package") {
                args.insert("package_filter".to_string(), serde_json::json!(canonicalize_package_prefix(p)));
            }
            if let Some(op) = opts.value("--opcode") {
                let opcodes: Vec<String> = op.split(',').map(|s| s.trim().to_string()).collect();
                args.insert("opcode_filter".to_string(), serde_json::json!(opcodes));
            }
            if let Some(o) = opts.value("--offset") {
                args.insert("offset".to_string(), serde_json::json!(parse_offset(o, "--offset")?));
            }
            if let Some(l) = opts.value("--limit") {
                if let Ok(limit_num) = l.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(limit_num));
                }
            }
            if let Some(d) = opts.value("--depth") {
                let depth = d
                    .parse::<i64>()
                    .ok()
                    .filter(|n| (1..=6).contains(n))
                    .ok_or_else(|| format!("invalid --depth '{}', must be an integer from 1 to 6", d))?;
                if depth > 1 && direction == "outgoing" {
                    return Err("--depth greater than 1 is only available with --direction in".to_string());
                }
                args.insert("depth".to_string(), serde_json::json!(depth));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("find_references", apks, args, json))
        }
        "check-stability" => {
            let opts = parse_options(tokens, &["--kind"], &[])?;
            if opts.positionals.len() < 2 {
                return Err("check-stability requires TARGET and at least one APK".to_string());
            }
            let target = &opts.positionals[0];
            let raw_apks = &opts.positionals[1..];
            let mut apks = Vec::new();
            for a in raw_apks {
                apks.push(normalize_apk_path(a)?);
            }
            let kind = opts.value("--kind").unwrap_or("string");
            let mut args = serde_json::Map::new();
            args.insert("anchor".to_string(), serde_json::json!(target));
            args.insert("kind".to_string(), serde_json::json!(kind));
            args.insert("apks".to_string(), serde_json::json!(apks));
            Ok(make_request("check_anchor_stability", vec![], args, json))
        }
        "dry-run" => {
            dry_run_request::check_token_limits(tokens)?;
            let opts = parse_options(tokens, dry_run_request::VALUE_OPTIONS, dry_run_request::FLAG_OPTIONS)?;
            dry_run_request::reject_repeated_flag(tokens, "--table")?;
            let apk_opts = collect_apk_options(&opts)?;
            let apks = if apk_opts.is_empty() {
                if opts.positionals.is_empty() {
                    return Err("dry-run requires at least one APK".to_string());
                }
                opts.positionals.clone()
            } else {
                if !opts.positionals.is_empty() {
                    return Err("dry-run takes APKs either positionally or with --apk, not both".to_string());
                }
                apk_opts
            };
            let mut args = dry_run_request::fingerprint_args(tokens, &opts)?;
            let apks = apks
                .iter()
                .map(|a| normalize_apk_path(a))
                .collect::<Result<Vec<_>, _>>()?;
            args.insert("apks".to_string(), serde_json::json!(apks));
            Ok(make_request("dry_run_fingerprint", vec![], args, json))
        }
        "registers" => {
            let opts = parse_options(tokens, &["--param", "--value", "--mode", "--at-index", "--at-offset", "--exclude-registers", "--simulate-alloc", "--apk", "--apks"], &["--liveness"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let method_str = pos.last().ok_or_else(|| "registers requires method".to_string())?;
            let mut args = build_register_analysis_args(&opts, &canonicalize_method_signature(method_str))?;
            if let Some(p) = opts.value("--param") {
                if let Ok(num) = p.parse::<i64>() {
                    args.insert("target_param_index".to_string(), serde_json::json!(num));
                }
            }
            if let Some(v) = opts.value("--value") {
                args.insert("override_value".to_string(), serde_json::json!(v));
            }
            Ok(make_request("analyze_registers", apks, args, json))
        }
        "data-class" => {
            let opts = parse_options(tokens, &["--apk", "--apks"], &["--table"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let class_str = pos.last().ok_or_else(|| "data-class requires class".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("class".to_string(), serde_json::json!(canonicalize_class_descriptor(class_str)));
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("introspect_data_class", apks, args, json))
        }
        "res" => {
            let operation = tokens.first().map(String::as_str).filter(|value| {
                matches!(*value, "values" | "refs" | "references" | "search")
            });
            let operation_tokens = if operation.is_some() { &tokens[1..] } else { tokens };
            let mut value_options = vec!["--apk", "--apks"];
            if operation == Some("search") {
                value_options.push("--type");
            }
            let opts = parse_options(
                operation_tokens,
                &value_options,
                &["--table", "--flatten"],
            )?;
            let (apks, queries) = resolve_apks(&opts, 2)?;
            if queries.is_empty() {
                return Err("res requires at least one query".to_string());
            }
            let mut args = serde_json::Map::new();
            if let Some(operation) = operation {
                if queries.len() != 1 {
                    return Err(format!("res {} requires exactly one resource or value", operation));
                }
                if opts.flag("--flatten") && operation != "values" {
                    return Err("--flatten is supported only by res values".to_string());
                }
                args.insert(
                    "operation".to_string(),
                    serde_json::json!(if operation == "references" { "references" } else { operation }),
                );
                match operation {
                    "search" => {
                        args.insert("value".to_string(), serde_json::json!(queries[0]));
                        if let Some(resource_type) = opts.value("--type") {
                            args.insert("type".to_string(), serde_json::json!(resource_type));
                        }
                    }
                    _ => {
                        args.insert("target".to_string(), serde_json::json!(queries[0]));
                    }
                };
                if opts.flag("--flatten") {
                    args.insert("flatten".to_string(), serde_json::Value::Bool(true));
                }
            } else {
                if opts.flag("--flatten") {
                    return Err("--flatten requires a res values operation".to_string());
                }
                args.insert("queries".to_string(), serde_json::json!(queries));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("resolve_resource", apks, args, json))
        }
        "color" => {
            let opts = parse_options(tokens, &["--limit"], &["--table"])?;
            if opts.positionals.len() != 2 {
                return Err("color requires APK and COLOR".to_string());
            }
            let apk = normalize_apk_path(&opts.positionals[0])?;
            let mut args = serde_json::Map::new();
            args.insert("color".to_string(), serde_json::json!(opts.positionals[1]));
            if let Some(limit) = opts.value("--limit") {
                if let Ok(limit_num) = limit.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(limit_num));
                }
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("search_color", vec![apk], args, json))
        }
        "jadx" => {
            let opts = parse_options(
                tokens,
                &["--limit", "--line-start", "--around-line", "--around-method", "--apk", "--apks"],
                &["--table"],
            )?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let class_str = pos.last().ok_or_else(|| "jadx requires class".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("class".to_string(), serde_json::json!(canonicalize_class_descriptor(class_str)));
            if let Some(l) = opts.value("--limit") {
                if let Ok(num) = l.parse::<i64>() {
                    args.insert("limit".to_string(), serde_json::json!(num));
                }
            }
            if let Some(ls) = opts.value("--line-start") {
                if let Ok(num) = ls.parse::<i64>() {
                    args.insert("line_start".to_string(), serde_json::json!(num));
                }
            }
            if let Some(al) = opts.value("--around-line") {
                if let Ok(num) = al.parse::<i64>() {
                    args.insert("around_line".to_string(), serde_json::json!(num));
                }
            }
            if let Some(am) = opts.value("--around-method") {
                args.insert("around_method".to_string(), serde_json::json!(am));
            }
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("jadx", apks, args, json))
        }
        "verify-method" => {
            let opts = parse_options(tokens, &["--apk", "--apks"], &["--table"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let method_str = pos.last().ok_or_else(|| "verify-method requires method".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("method".to_string(), serde_json::json!(canonicalize_method_signature(method_str)));
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("verify_method", apks, args, json))
        }
        "verify-hook" => {
            let opts = parse_options(
                tokens,
                &["--expect", "--at-index", "--apk", "--apks"],
                &[],
            )?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            if pos.len() != 1 {
                return Err("verify-hook requires APK and method".to_string());
            }
            let expectations = opts.all_values("--expect");
            if expectations.is_empty() {
                return Err("verify-hook requires at least one --expect".to_string());
            }
            let mut args = serde_json::Map::new();
            args.insert("method".to_string(), serde_json::json!(canonicalize_method_signature(&pos[0])));
            args.insert("expect".to_string(), serde_json::json!(expectations));
            if let Some(index) = opts.value("--at-index") {
                args.insert("at_index".to_string(), serde_json::json!(parse_non_negative_int(index, "--at-index")?));
            }
            Ok(make_request("verify_hook", apks, args, json))
        }
        "stack" => {
            let opts = parse_options(tokens, &["--apk", "--apks"], &[])?;
            let (apks, inputs) = resolve_apks(&opts, 1)?;
            if inputs.len() > 1 {
                return Err("stack accepts only one optional FILE|- argument".to_string());
            }
            let text = read_stack_text(inputs.first().map(String::as_str))?;
            let mut args = serde_json::Map::new();
            args.insert("stack_trace".to_string(), serde_json::json!(text));
            Ok(make_request("stack", apks, args, json))
        }
        "verify-class" => {
            let opts = parse_options(tokens, &["--apk", "--apks"], &["--table"])?;
            let (apks, pos) = resolve_apks(&opts, 2)?;
            let class_str = pos.last().ok_or_else(|| "verify-class requires class".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("class".to_string(), serde_json::json!(canonicalize_class_descriptor(class_str)));
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("verify_class", apks, args, json))
        }
        "verify-diff" => {
            let opts = parse_options(tokens, &[], &["--table"])?;
            if opts.positionals.len() != 2 {
                return Err("verify-diff requires source APK and target APK".to_string());
            }
            let source = normalize_apk_path(&opts.positionals[0])?;
            let target = normalize_apk_path(&opts.positionals[1])?;
            let mut args = serde_json::Map::new();
            args.insert("source_apk".to_string(), serde_json::json!(source));
            args.insert("target_apk".to_string(), serde_json::json!(target));
            if opts.flag("--table") {
                args.insert("table".to_string(), serde_json::json!(true));
            }
            Ok(make_request("verify_diff", vec![], args, json))
        }
        "churn" => {
            let opts = parse_options(
                tokens,
                &["-o", "--output", "--mode", "--scope", "--touched-from", "--seed", "--repack-to", "--map"],
                &[],
            )?;
            let [apk] = opts.positionals.as_slice() else {
                return Err("churn requires one APK".to_string());
            };
            let output = opts
                .value("-o")
                .or_else(|| opts.value("--output"))
                .ok_or_else(|| "churn requires -o OUT_APK".to_string())?;
            let modes: Vec<String> = opts
                .all_values("--mode")
                .iter()
                .flat_map(|value| value.split(','))
                .map(|mode| mode.trim().to_string())
                .filter(|mode| !mode.is_empty())
                .collect();
            if modes.is_empty() {
                return Err("churn requires at least one --mode".to_string());
            }
            let mut args = serde_json::Map::new();
            args.insert("output".to_string(), serde_json::json!(normalize_apk_path(output)?));
            args.insert("modes".to_string(), serde_json::json!(modes));
            args.insert("scopes".to_string(), serde_json::json!(opts.all_values("--scope")));
            if let Some(seed) = opts.value("--seed") {
                let seed = seed.parse::<i64>().map_err(|_| "--seed must be a 64-bit integer".to_string())?;
                args.insert("seed".to_string(), serde_json::json!(seed));
            }
            if let Some(patched) = opts.value("--touched-from") {
                args.insert("touched_from".to_string(), serde_json::json!(normalize_apk_path(patched)?));
            }
            if let Some(package) = opts.value("--repack-to") {
                args.insert("repack_to".to_string(), serde_json::json!(package));
            }
            if let Some(map) = opts.value("--map") {
                args.insert("map".to_string(), serde_json::json!(normalize_apk_path(map)?));
            }
            Ok(make_request("churn", vec![normalize_apk_path(apk)?], args, json))
        }
        "hook-diff" => {
            let opts = parse_options(tokens, &["--map", "--hook-prefix", "--exclude-hook", "--limit"], &[])?;
            let [baseline, churned] = opts.positionals.as_slice() else {
                return Err("hook-diff requires baseline-patched APK and churned-patched APK".to_string());
            };
            let map = opts.value("--map").ok_or_else(|| "hook-diff requires --map".to_string())?;
            let mut args = serde_json::Map::new();
            args.insert("baseline_apk".to_string(), serde_json::json!(normalize_apk_path(baseline)?));
            args.insert("churned_apk".to_string(), serde_json::json!(normalize_apk_path(churned)?));
            args.insert("map".to_string(), serde_json::json!(normalize_apk_path(map)?));
            args.insert(
                "hook_prefix".to_string(),
                serde_json::json!(opts.value("--hook-prefix").unwrap_or(DEFAULT_HOOK_PREFIX)),
            );
            args.insert("exclude_hooks".to_string(), serde_json::json!(opts.all_values("--exclude-hook")));
            if let Some(limit) = opts.value("--limit") {
                let limit = parse_non_negative_int(limit, "--limit")?;
                if limit == 0 {
                    return Err("--limit must be positive".to_string());
                }
                args.insert("limit".to_string(), serde_json::json!(limit));
            }
            Ok(make_request("hook_diff", vec![], args, json))
        }
        "test-patch" => {
            let opts = parse_options(tokens, &["--patch", "--apk"], &[])?;
            let patch = opts.value("--patch").ok_or_else(|| "test-patch requires --patch".to_string())?;
            let apk = opts.value("--apk").ok_or_else(|| "test-patch requires --apk".to_string())?;
            let norm_patch = normalize_apk_path(patch)?;
            let norm_apk = normalize_apk_path(apk)?;
            let mut args = serde_json::Map::new();
            args.insert("patch".to_string(), serde_json::json!(norm_patch));
            args.insert("apk".to_string(), serde_json::json!(norm_apk));
            Ok(make_request("test_patch", vec![], args, json))
        }
        "index" => {
            if tokens.is_empty() {
                return Err("index requires stats, list, verify, gc, or prewarm".to_string());
            }
            let subcommand = tokens[0].to_lowercase().replace('_', "-");
            let sub_tokens = &tokens[1..];
            match subcommand.as_str() {
                "stats" | "list" => {
                    let cmd_name = format!("index_{}", subcommand);
                    let opts = parse_options(sub_tokens, &["--apk"], &[])?;
                    let mut args = serde_json::Map::new();
                    if subcommand == "stats" {
                        if let Some(apk) = opts.value("--apk") {
                            args.insert("apk".to_string(), serde_json::json!(normalize_apk_path(apk)?));
                        }
                    }
                    Ok(make_request(&cmd_name, vec![], args, json))
                }
                "verify" => {
                    let opts = parse_options(sub_tokens, &["--apk", "--scope"], &[])?;
                    let mut args = serde_json::Map::new();
                    if let Some(apk) = opts.value("--apk") {
                        args.insert("apk".to_string(), serde_json::json!(normalize_apk_path(apk)?));
                    }
                    if let Some(scope) = opts.value("--scope") {
                        args.insert("scope".to_string(), serde_json::json!(scope));
                    }
                    Ok(make_request("index_verify", vec![], args, json))
                }
                "gc" => {
                    let opts = parse_options(sub_tokens, &[], &["--dry-run", "--legacy", "--stale-temp"])?;
                    let mut args = serde_json::Map::new();
                    args.insert("dry_run".to_string(), serde_json::json!(opts.flag("--dry-run")));
                    args.insert("legacy".to_string(), serde_json::json!(opts.flag("--legacy")));
                    args.insert("stale_temp".to_string(), serde_json::json!(opts.flag("--stale-temp")));
                    Ok(make_request("index_gc", vec![], args, json))
                }
                "prewarm" => {
                    let opts = parse_options(sub_tokens, &["--apk", "--scope"], &[])?;
                    let apk = opts.value("--apk").ok_or_else(|| "index prewarm requires --apk".to_string())?;
                    let scopes = opts.all_values("--scope");
                    let mut args = serde_json::Map::new();
                    args.insert("apk".to_string(), serde_json::json!(normalize_apk_path(apk)?));
                    args.insert("scopes".to_string(), serde_json::json!(scopes));
                    Ok(make_request("index_prewarm", vec![], args, json))
                }
                other => Err(format!("unknown index command '{}'", other)),
            }
        }
        other => Err(format!("unsupported command '{}'", other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tokens(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_string()).collect()
    }

    #[test]
    fn resource_detail_operations_build_explicit_wire_payloads() {
        let apk = "/tmp/sample.apk".to_string();
        let values = build_request(
            "res",
            &[
                "values".into(), apk.clone(), "style/Theme".into(), "--flatten".into(),
            ],
            true,
        )
        .unwrap();
        let values_args = values["args"].as_object().unwrap();
        assert_eq!(values_args["operation"], "values");
        assert_eq!(values_args["target"], "style/Theme");
        assert_eq!(values_args["flatten"], true);

        let search = build_request(
            "res",
            &[
                "search".into(), apk, "#ff0c1014".into(), "--type".into(), "color".into(),
            ],
            false,
        )
        .unwrap();
        let search_args = search["args"].as_object().unwrap();
        assert_eq!(search_args["operation"], "search");
        assert_eq!(search_args["value"], "#ff0c1014");
        assert_eq!(search_args["type"], "color");
    }

    #[test]
    fn resource_legacy_batch_keeps_queries_payload() {
        let request = build_request(
            "res",
            &["/tmp/sample.apk".into(), "0x7f060001".into(), "0x7f060002".into()],
            false,
        )
        .unwrap();
        let args = request["args"].as_object().unwrap();
        assert_eq!(args["queries"], serde_json::json!(["0x7f060001", "0x7f060002"]));
        assert!(args.get("operation").is_none());
    }


    #[test]
    fn offsets_accept_decimal_prefixed_hex_and_legacy_bare_hex() {
        assert_eq!(parse_offset("133", "--offset").unwrap(), 133);
        assert_eq!(parse_offset("0x85", "--around-offset").unwrap(), 133);
        assert_eq!(parse_offset("002e", "--at-offset").unwrap(), 46);
        assert!(parse_offset("garbage", "--offset").is_err());

        let request = build_request(
            "inspect-method",
            &[
                "/tmp/sample.apk".to_string(),
                "Lexample/Target;->run()V".to_string(),
                "--around-offset".to_string(),
                "garbage".to_string(),
            ],
            false,
        );
        assert!(request.unwrap_err().contains("decimal or hexadecimal offset"));
    }

    #[test]
    fn inspection_all_and_verify_hook_build_expected_wire_requests() {
        let inspection = build_request(
            "inspect-method",
            &[
                "/tmp/sample.apk".to_string(),
                "Lexample/Target;->run()V".to_string(),
                "--all".to_string(),
            ],
            false,
        )
        .unwrap();
        assert_eq!(inspection["args"]["all"], true);

        let hook = build_request(
            "verify-hook",
            &[
                "/tmp/sample.apk".to_string(),
                "Lexample/Target;->run()V".to_string(),
                "--expect".to_string(),
                "invoke-static".to_string(),
                "--expect".to_string(),
                "return-void".to_string(),
                "--at-index".to_string(),
                "3".to_string(),
            ],
            true,
        )
        .unwrap();
        assert_eq!(hook["cmd"], "verify_hook");
        assert_eq!(hook["args"]["expect"], serde_json::json!(["invoke-static", "return-void"]));
        assert_eq!(hook["args"]["at_index"], 3);
    }

    #[test]
    fn out_file_is_removed_from_inspection_arguments_and_normalized() {
        let (remaining, output) = extract_output_file(&[
            "sample.apk".to_string(),
            "Lexample/Target;->run()V".to_string(),
            "--out".to_string(),
            "listing.txt".to_string(),
        ])
        .unwrap();
        assert_eq!(remaining, vec!["sample.apk", "Lexample/Target;->run()V"]);
        assert!(output.unwrap().is_absolute());
    }

    #[test]
    fn inspection_commands_map_options_to_daemon_arguments() {
        let enum_request = build_request("enum", &tokens(&["app.apk", "fixture.Color", "--table"]), true).unwrap();
        assert_eq!(enum_request["cmd"], "enum");
        assert_eq!(enum_request["args"]["class"], "Lfixture/Color;");
        assert_eq!(enum_request["args"]["table"], true);

        let trace_request = build_request(
            "trace-arg",
            &tokens(&["app.apk", "fixture.Flow->trace()V", "--at-offset", "0x2a", "--reg", "v7"]),
            false,
        ).unwrap();
        assert_eq!(trace_request["cmd"], "trace_arg");
        assert_eq!(trace_request["args"]["at_offset_code_units"], 42);
        assert_eq!(trace_request["args"]["register"], 7);

        let constructor_request = build_request("ctor-fields", &tokens(&["app.apk", "fixture.Model"]), false).unwrap();
        assert_eq!(constructor_request["cmd"], "ctor_fields");
        assert_eq!(constructor_request["args"]["class"], "Lfixture/Model;");
    }

    #[test]
    fn inspect_method_and_scoped_search_options_are_forwarded() {
        let inspect_request = build_request(
            "inspect-method",
            &tokens(&["app.apk", "fixture.ColorSwitch->switchOn()V", "--enum-cases"]),
            false,
        ).unwrap();
        assert_eq!(inspect_request["cmd"], "inspect_method");
        assert_eq!(inspect_request["args"]["enum_cases"], true);

        let grep_request = build_request(
            "grep-insns",
            &tokens(&["app.apk", "--package", "fixture.", "--pattern", "ordinal\\(", "--method-name", "switchOn"]),
            true,
        ).unwrap();
        assert_eq!(grep_request["cmd"], "grep_insns");
        assert_eq!(grep_request["args"]["package_prefix"], "fixture/");
        assert_eq!(grep_request["args"]["method_name"], "switchOn");
    }

    #[test]
    fn churn_builds_a_sidecar_request() {
        let request = build_request(
            "churn",
            &tokens(&[
                "/tmp/app.apk", "-o", "/tmp/out.apk", "--mode", "names,prepend-param", "--mode", "hoist",
                "--scope", "Lcom/x/", "--seed", "-7", "--map", "/tmp/map.json",
                "--touched-from", "/tmp/patched.apk",
            ]),
            true,
        )
        .unwrap();
        assert_eq!(request["cmd"], "churn");
        assert_eq!(request["apk"], "/tmp/app.apk");
        assert_eq!(request["args"]["output"], "/tmp/out.apk");
        assert_eq!(request["args"]["modes"], serde_json::json!(["names", "prepend-param", "hoist"]));
        assert_eq!(request["args"]["scopes"], serde_json::json!(["Lcom/x/"]));
        assert_eq!(request["args"]["seed"], -7);
        assert_eq!(request["args"]["touched_from"], "/tmp/patched.apk");
        assert_eq!(request["args"]["map"], "/tmp/map.json");
        assert!(server::proxy::JVM_ONLY.contains(&"churn"));

        let error = |values: &[&str]| build_request("churn", &tokens(values), false).unwrap_err();
        assert!(error(&["/tmp/app.apk", "--mode", "names"]).contains("-o"));
        assert!(error(&["/tmp/app.apk", "-o", "/tmp/out.apk"]).contains("--mode"));
        assert!(error(&["/tmp/app.apk", "-o", "/tmp/o.apk", "--mode", "names", "--seed", "x"]).contains("--seed"));
    }

    #[test]
    fn hook_diff_builds_a_sidecar_request() {
        let request = build_request(
            "hook-diff",
            &tokens(&["/tmp/a.apk", "/tmp/b.apk", "--map", "/tmp/map.json", "--exclude-hook", "Lapp/one/"]),
            false,
        )
        .unwrap();
        assert_eq!(request["cmd"], "hook_diff");
        assert_eq!(request["args"]["baseline_apk"], "/tmp/a.apk");
        assert_eq!(request["args"]["churned_apk"], "/tmp/b.apk");
        assert_eq!(request["args"]["hook_prefix"], DEFAULT_HOOK_PREFIX);
        assert_eq!(request["args"]["exclude_hooks"], serde_json::json!(["Lapp/one/"]));
        assert!(server::proxy::JVM_ONLY.contains(&"hook_diff"));

        assert!(build_request("hook-diff", &tokens(&["/tmp/a.apk", "/tmp/b.apk"]), false).is_err());
        assert!(build_request("hook-diff", &tokens(&["/tmp/a.apk", "--map", "/tmp/m"]), false).is_err());
    }

    #[test]
    fn churn_failures_are_detected_in_both_formats() {
        assert!(is_churn_failed("FAILED: 1 missing hook call(s)", false));
        assert!(!is_churn_failed("OK: 0 missing hook call(s)", false));
        assert!(is_churn_failed(r#"{"status":200,"result":{"status":"REGRESSED"}}"#, true));
        assert!(!is_churn_failed(r#"{"status":200,"result":{"status":"OK"}}"#, true));
        assert!(is_churn_failed("not json", true));
    }

    #[test]
    fn new_commands_reject_unexpected_positionals() {
        assert!(build_request("enum", &tokens(&["app.apk", "fixture.Color", "extra"]), false).is_err());
        assert!(build_request(
            "trace-arg",
            &tokens(&["app.apk", "fixture.Flow->trace()V", "extra", "--at-index", "0", "--reg", "v0"]),
            false,
        ).is_err());
        assert!(build_request(
            "grep-insns",
            &tokens(&["app.apk", "extra", "--package", "fixture/test", "--pattern", "needle"]),
            false,
        ).is_err());
    }

    #[test]
    fn color_command_maps_color_limit_and_table() {
        let tokens = vec![
            "/tmp/colors.apk".to_string(),
            "#0C1014".to_string(),
            "--limit".to_string(),
            "12".to_string(),
            "--table".to_string(),
        ];
        let request = build_request("color", &tokens, true).expect("color request should parse");

        assert_eq!(request["cmd"], "search_color");
        assert_eq!(request["format"], "json");
        assert_eq!(request["apk"], "/tmp/colors.apk");
        assert_eq!(request["args"]["color"], "#0C1014");
        assert_eq!(request["args"]["limit"], 12);
        assert_eq!(request["args"]["table"], true);
    }
}
