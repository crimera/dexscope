//! Shared bytecode-anchor search for `search_anchors` and `check_anchor_stability`.
//!
//! Ports the in-memory path of `AnchorIndex.kt` and the query normalizers of
//! `V3PoolCodec` (`V3IndexFormat.kt`). Nothing is kept per APK: a query visits the
//! methods that reseam's resident postings name for a string or method reference,
//! and scans every method for type and literal queries. Hits come back in the order
//! the Kotlin buckets produce, so paging and first-occurrence choices agree.
//!
//! The indexed path (`SqliteIndexStore.withCompletedScopeOrElse`) is not ported. The
//! parity harness keeps the reference daemon on the in-memory path, so the native
//! answer does not depend on any cache state.

use std::collections::{HashMap, HashSet};

use reseam_dex::{DexError, DexFile, FillArrayPayloadData, Instruction, MethodIdx, MethodView, RefKey, RefQuery, StringIdx};

use super::opcodes::dexlib2_opcode_info;
use crate::server::apk::LoadedApk;
use crate::server::wire::{Failure, safe_message};

/// The anchor kinds `AnchorKind` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    String,
    Type,
    Method,
    Integer,
}

/// Opcode values the literal and payload rules name.
const CONST_WIDE_16: u16 = 0x16;
const CONST_WIDE_HIGH16: u16 = 0x19;
const ARRAY_PAYLOAD: u16 = 0x300;

/// dexlib2 mnemonics under `Opcodes.getDefault()`, by byte: the `Opcode.name` field the Kotlin
/// daemon prints (`CONST/4`, `CONST_WIDE/16`), uppercased with `-` mapped to `_`. Empty where undecodable.
const MNEMONICS: [&str; 256] = [
    "NOP", "MOVE", "MOVE/FROM16", "MOVE/16", "MOVE_WIDE", "MOVE_WIDE/FROM16", "MOVE_WIDE/16", "MOVE_OBJECT",
    "MOVE_OBJECT/FROM16", "MOVE_OBJECT/16", "MOVE_RESULT", "MOVE_RESULT_WIDE", "MOVE_RESULT_OBJECT", "MOVE_EXCEPTION", "RETURN_VOID", "RETURN",
    "RETURN_WIDE", "RETURN_OBJECT", "CONST/4", "CONST/16", "CONST", "CONST/HIGH16", "CONST_WIDE/16", "CONST_WIDE/32",
    "CONST_WIDE", "CONST_WIDE/HIGH16", "CONST_STRING", "CONST_STRING/JUMBO", "CONST_CLASS", "MONITOR_ENTER", "MONITOR_EXIT", "CHECK_CAST",
    "INSTANCE_OF", "ARRAY_LENGTH", "NEW_INSTANCE", "NEW_ARRAY", "FILLED_NEW_ARRAY", "FILLED_NEW_ARRAY/RANGE", "FILL_ARRAY_DATA", "THROW",
    "GOTO", "GOTO/16", "GOTO/32", "PACKED_SWITCH", "SPARSE_SWITCH", "CMPL_FLOAT", "CMPG_FLOAT", "CMPL_DOUBLE",
    "CMPG_DOUBLE", "CMP_LONG", "IF_EQ", "IF_NE", "IF_LT", "IF_GE", "IF_GT", "IF_LE",
    "IF_EQZ", "IF_NEZ", "IF_LTZ", "IF_GEZ", "IF_GTZ", "IF_LEZ", "", "",
    "", "", "", "", "AGET", "AGET_WIDE", "AGET_OBJECT", "AGET_BOOLEAN",
    "AGET_BYTE", "AGET_CHAR", "AGET_SHORT", "APUT", "APUT_WIDE", "APUT_OBJECT", "APUT_BOOLEAN", "APUT_BYTE",
    "APUT_CHAR", "APUT_SHORT", "IGET", "IGET_WIDE", "IGET_OBJECT", "IGET_BOOLEAN", "IGET_BYTE", "IGET_CHAR",
    "IGET_SHORT", "IPUT", "IPUT_WIDE", "IPUT_OBJECT", "IPUT_BOOLEAN", "IPUT_BYTE", "IPUT_CHAR", "IPUT_SHORT",
    "SGET", "SGET_WIDE", "SGET_OBJECT", "SGET_BOOLEAN", "SGET_BYTE", "SGET_CHAR", "SGET_SHORT", "SPUT",
    "SPUT_WIDE", "SPUT_OBJECT", "SPUT_BOOLEAN", "SPUT_BYTE", "SPUT_CHAR", "SPUT_SHORT", "INVOKE_VIRTUAL", "INVOKE_SUPER",
    "INVOKE_DIRECT", "INVOKE_STATIC", "INVOKE_INTERFACE", "", "INVOKE_VIRTUAL/RANGE", "INVOKE_SUPER/RANGE", "INVOKE_DIRECT/RANGE", "INVOKE_STATIC/RANGE",
    "INVOKE_INTERFACE/RANGE", "", "", "NEG_INT", "NOT_INT", "NEG_LONG", "NOT_LONG", "NEG_FLOAT",
    "NEG_DOUBLE", "INT_TO_LONG", "INT_TO_FLOAT", "INT_TO_DOUBLE", "LONG_TO_INT", "LONG_TO_FLOAT", "LONG_TO_DOUBLE", "FLOAT_TO_INT",
    "FLOAT_TO_LONG", "FLOAT_TO_DOUBLE", "DOUBLE_TO_INT", "DOUBLE_TO_LONG", "DOUBLE_TO_FLOAT", "INT_TO_BYTE", "INT_TO_CHAR", "INT_TO_SHORT",
    "ADD_INT", "SUB_INT", "MUL_INT", "DIV_INT", "REM_INT", "AND_INT", "OR_INT", "XOR_INT",
    "SHL_INT", "SHR_INT", "USHR_INT", "ADD_LONG", "SUB_LONG", "MUL_LONG", "DIV_LONG", "REM_LONG",
    "AND_LONG", "OR_LONG", "XOR_LONG", "SHL_LONG", "SHR_LONG", "USHR_LONG", "ADD_FLOAT", "SUB_FLOAT",
    "MUL_FLOAT", "DIV_FLOAT", "REM_FLOAT", "ADD_DOUBLE", "SUB_DOUBLE", "MUL_DOUBLE", "DIV_DOUBLE", "REM_DOUBLE",
    "ADD_INT/2ADDR", "SUB_INT/2ADDR", "MUL_INT/2ADDR", "DIV_INT/2ADDR", "REM_INT/2ADDR", "AND_INT/2ADDR", "OR_INT/2ADDR", "XOR_INT/2ADDR",
    "SHL_INT/2ADDR", "SHR_INT/2ADDR", "USHR_INT/2ADDR", "ADD_LONG/2ADDR", "SUB_LONG/2ADDR", "MUL_LONG/2ADDR", "DIV_LONG/2ADDR", "REM_LONG/2ADDR",
    "AND_LONG/2ADDR", "OR_LONG/2ADDR", "XOR_LONG/2ADDR", "SHL_LONG/2ADDR", "SHR_LONG/2ADDR", "USHR_LONG/2ADDR", "ADD_FLOAT/2ADDR", "SUB_FLOAT/2ADDR",
    "MUL_FLOAT/2ADDR", "DIV_FLOAT/2ADDR", "REM_FLOAT/2ADDR", "ADD_DOUBLE/2ADDR", "SUB_DOUBLE/2ADDR", "MUL_DOUBLE/2ADDR", "DIV_DOUBLE/2ADDR", "REM_DOUBLE/2ADDR",
    "ADD_INT/LIT16", "RSUB_INT", "MUL_INT/LIT16", "DIV_INT/LIT16", "REM_INT/LIT16", "AND_INT/LIT16", "OR_INT/LIT16", "XOR_INT/LIT16",
    "ADD_INT/LIT8", "RSUB_INT/LIT8", "MUL_INT/LIT8", "DIV_INT/LIT8", "REM_INT/LIT8", "AND_INT/LIT8", "OR_INT/LIT8", "XOR_INT/LIT8",
    "SHL_INT/LIT8", "SHR_INT/LIT8", "USHR_INT/LIT8", "IGET_VOLATILE", "IPUT_VOLATILE", "SGET_VOLATILE", "SPUT_VOLATILE", "IGET_OBJECT_VOLATILE",
    "IGET_WIDE_VOLATILE", "IPUT_WIDE_VOLATILE", "SGET_WIDE_VOLATILE", "SPUT_WIDE_VOLATILE", "", "THROW_VERIFICATION_ERROR", "EXECUTE_INLINE", "EXECUTE_INLINE/RANGE",
    "INVOKE_OBJECT_INIT/RANGE", "RETURN_VOID_BARRIER", "IGET_QUICK", "IGET_WIDE_QUICK", "IGET_OBJECT_QUICK", "IPUT_QUICK", "IPUT_WIDE_QUICK", "IPUT_OBJECT_QUICK",
    "INVOKE_VIRTUAL_QUICK", "INVOKE_VIRTUAL_QUICK/RANGE", "INVOKE_SUPER_QUICK", "INVOKE_SUPER_QUICK/RANGE", "IPUT_OBJECT_VOLATILE", "SGET_OBJECT_VOLATILE", "", "",
];

/// The mnemonic the Kotlin daemon prints for `opcode`, payload pseudo-opcodes included.
pub fn mnemonic(opcode: u16) -> Option<&'static str> {
    match opcode {
        0x100 => Some("PACKED_SWITCH_PAYLOAD"),
        0x200 => Some("SPARSE_SWITCH_PAYLOAD"),
        ARRAY_PAYLOAD => Some("ARRAY_PAYLOAD"),
        _ => MNEMONICS.get(usize::from(opcode)).copied().filter(|name| !name.is_empty()),
    }
}

/// One matching instruction, as the paged output shows it.
pub struct Match {
    pub class_descriptor: String,
    pub method: String,
    pub code_offset: u32,
    pub opcode: &'static str,
    /// The canonical hex literal, for integer anchors only.
    pub literal: Option<String>,
    /// The literal width in bits, for integer anchors only.
    pub width_bits: Option<u32>,
}

/// The first occurrence of a distinct (class, method) pair: `TargetCoordinate` in `CheckAnchorStability.kt`.
pub struct Target {
    pub class_descriptor: String,
    pub method_signature: String,
    pub code_offset: u32,
    pub opcode: &'static str,
}

/// One matching instruction. `group` is the alias or value whose bucket holds it.
#[derive(Clone, Copy)]
struct Hit {
    group: u32,
    /// Index into the query's method rows.
    method: u32,
    /// Code units from the start of the method body.
    offset: u32,
    opcode: u16,
    /// The literal, for integer anchors.
    value: i64,
    /// The literal width in bits, or 0 when the hit has none.
    bits: u8,
    /// The element index within a payload, so payload elements keep their order.
    seq: u32,
    /// The instruction index within the method body.
    index: u32,
}

/// A method with at least one hit, and the fields the ordering reads.
struct MethodRow {
    entry: u32,
    class: u32,
    class_type: String,
    signature: String,
    flags: u32,
}

/// What one method contributed. Its hits name the row by position once merged.
struct Found {
    row: MethodRow,
    hits: Vec<Hit>,
}

/// The facts of one instruction, read once per method.
struct Fact {
    opcode: Option<u16>,
    string: Option<u32>,
    type_ref: Option<u32>,
    method: Option<u32>,
    literal: Option<i64>,
}

/// What one DEX entry is searched for, and which methods are visited.
enum Plan {
    /// Methods that reference this string.
    Str { id: u32 },
    /// Every method; instructions whose type reference is listed. Sorted by type id.
    Types(Vec<(u32, u32)>),
    /// Methods that reference a listed method id, keeping those references. Sorted by method id.
    Methods(Vec<(u32, u32)>),
    /// Every method; literals equal to a listed value, and payload elements.
    Literals(Vec<i64>),
    /// Methods that reference any of these string ids (sorted). The hit value is the string id.
    StrSet(Vec<u32>),
}

impl Plan {
    fn query(&self) -> RefQuery {
        match self {
            Plan::Str { id } => RefQuery::any_of([RefKey::String(StringIdx(*id))]),
            Plan::Methods(ids) => RefQuery::any_of(ids.iter().map(|(id, _)| RefKey::Method(MethodIdx(*id)))),
            Plan::StrSet(ids) => RefQuery::any_of(ids.iter().map(|id| RefKey::String(StringIdx(*id)))),
            Plan::Types(_) | Plan::Literals(_) => RefQuery::default(),
        }
    }

    /// A cheap check on one instruction, before any offset or payload work.
    fn may_match(&self, fact: &Fact) -> bool {
        match self {
            Plan::Str { id } => fact.string == Some(*id),
            Plan::Types(types) => fact.type_ref.is_some_and(|id| lookup(types, id).is_some()),
            Plan::Methods(ids) => fact.method.is_some_and(|id| lookup(ids, id).is_some()),
            Plan::Literals(_) => fact.literal.is_some() || fact.opcode == Some(ARRAY_PAYLOAD),
            Plan::StrSet(ids) => fact.string.is_some_and(|id| ids.binary_search(&id).is_ok()),
        }
    }
}

fn lookup(sorted: &[(u32, u32)], id: u32) -> Option<u32> {
    sorted.binary_search_by_key(&id, |(key, _)| *key).ok().map(|index| sorted[index].1)
}

/// Every method hit, merged across DEX entries.
#[derive(Default)]
struct Gathered {
    methods: Vec<MethodRow>,
    hits: Vec<Hit>,
}

impl Gathered {
    fn push(&mut self, found: Found) {
        let method = self.methods.len() as u32;
        self.methods.push(found.row);
        self.hits.extend(found.hits.into_iter().map(|hit| Hit { method, ..hit }));
    }

    /// Orders the hits the way the Kotlin buckets do. `by_site` adds the final stable sort
    /// that `AnchorIndex` applies to integer and method-prefix results.
    fn finish(self, kind: Kind, by_site: bool) -> Matches {
        let Gathered { methods, mut hits } = self;
        hits.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| site_order(&methods, a, b)));
        if by_site {
            hits.sort_by(|a, b| {
                let (x, y) = (&methods[a.method as usize], &methods[b.method as usize]);
                let by_method = if a.method == b.method {
                    std::cmp::Ordering::Equal
                } else {
                    x.class_type.cmp(&y.class_type).then_with(|| x.signature.cmp(&y.signature))
                };
                by_method.then(a.offset.cmp(&b.offset))
            });
        }
        Matches { kind, methods, hits }
    }
}

/// The scan order of `AnchorIndex`: classes by descriptor, then namespace order, then methods by
/// signature and flags, then code offset and payload element.
fn site_order(methods: &[MethodRow], a: &Hit, b: &Hit) -> std::cmp::Ordering {
    let (x, y) = (&methods[a.method as usize], &methods[b.method as usize]);
    let by_method = if a.method == b.method {
        std::cmp::Ordering::Equal
    } else {
        x.class_type
            .cmp(&y.class_type)
            .then(x.entry.cmp(&y.entry))
            .then(x.class.cmp(&y.class))
            .then_with(|| x.signature.cmp(&y.signature))
            .then(x.flags.cmp(&y.flags))
    };
    by_method.then(a.offset.cmp(&b.offset)).then(a.seq.cmp(&b.seq))
}

/// The ordered matches of one query: the sequence `AnchorIndex.matches` returns.
pub struct Matches {
    kind: Kind,
    methods: Vec<MethodRow>,
    hits: Vec<Hit>,
}

impl Matches {
    pub fn len(&self) -> usize {
        self.hits.len()
    }

    /// Formats the matches at positions `start..end`, which the caller keeps within `len()`.
    pub fn page(&self, start: usize, end: usize) -> Vec<Match> {
        self.hits[start..end]
            .iter()
            .map(|hit| {
                let row = &self.methods[hit.method as usize];
                let integer = self.kind == Kind::Integer;
                Match {
                    class_descriptor: row.class_type.clone(),
                    method: row.signature.clone(),
                    code_offset: hit.offset,
                    opcode: mnemonic(hit.opcode).unwrap_or(""),
                    literal: integer.then(|| format_canonical_hex(hit.value)),
                    width_bits: (integer && hit.bits > 0).then_some(u32::from(hit.bits)),
                }
            })
            .collect()
    }

    /// The number of distinct (class, method) pairs in match order, and the first `keep` of them.
    pub fn distinct_targets(&self, keep: usize) -> (usize, Vec<Target>) {
        let mut seen: HashSet<(&str, &str)> = HashSet::new();
        let mut count = 0;
        let mut targets = Vec::new();
        for hit in &self.hits {
            let row = &self.methods[hit.method as usize];
            if seen.insert((row.class_type.as_str(), row.signature.as_str())) {
                count += 1;
                if targets.len() < keep {
                    targets.push(Target {
                        class_descriptor: row.class_type.clone(),
                        method_signature: row.signature.clone(),
                        code_offset: hit.offset,
                        opcode: mnemonic(hit.opcode).unwrap_or(""),
                    });
                }
            }
        }
        (count, targets)
    }
}

/// One matching instruction with its instruction index, for callers that print `[N]` sites.
pub struct Site {
    pub class_type: String,
    /// `name(params)ret`.
    pub signature: String,
    /// The instruction index within the method body.
    pub index: u32,
    /// The DEX entry that holds the method.
    pub entry: usize,
    /// The matched literal, or the string id for string-set searches.
    pub value: i64,
}

impl Matches {
    /// Every hit as a site, in match order.
    pub fn sites(&self) -> Vec<Site> {
        self.hits
            .iter()
            .map(|hit| {
                let row = &self.methods[hit.method as usize];
                Site {
                    class_type: row.class_type.clone(),
                    signature: row.signature.clone(),
                    index: hit.index,
                    entry: row.entry as usize,
                    value: hit.value,
                }
            })
            .collect()
    }
}

/// Every instruction whose integer literal equals one of `values`, ordered by site.
pub fn search_literals(loaded: &LoadedApk, values: &[i64]) -> Result<Vec<Site>, Failure> {
    let gathered = scan_all(loaded, None, |_, _| Some(Plan::Literals(values.to_vec())))?;
    Ok(gathered.finish(Kind::Integer, true).sites())
}

/// Every instruction that loads a DEX string accepted by `accept`, ordered by site. `value` is
/// the string id within the site's DEX entry.
pub fn search_string_set(loaded: &LoadedApk, accept: impl Fn(&str) -> bool) -> Result<Vec<Site>, Failure> {
    let gathered = scan_all(loaded, None, |_, dex| {
        let ids: Vec<u32> = dex
            .strings()
            .iter()
            .enumerate()
            .filter(|(_, text)| accept(text))
            .map(|(id, _)| id as u32)
            .collect();
        (!ids.is_empty()).then_some(Plan::StrSet(ids))
    })?;
    Ok(gathered.finish(Kind::String, true).sites())
}

/// `AnchorIndex.matches`: the ordered matches of `anchor` in `loaded`. `package` is the
/// package prefix with its leading `L` removed, and restricts the defining class of each hit.
pub fn search(loaded: &LoadedApk, kind: Kind, anchor: &str, package: Option<&str>) -> Result<Matches, Failure> {
    match kind {
        Kind::String => {
            let gathered = scan_all(loaded, package, |_, dex| {
                dex.strings().find(anchor).map(|id| Plan::Str { id: id.0 })
            })?;
            Ok(gathered.finish(kind, false))
        }
        Kind::Type => {
            let aliases = descriptor_aliases(anchor);
            let gathered = scan_all(loaded, package, |_, dex| {
                let mut types: Vec<(u32, u32)> = aliases
                    .iter()
                    .enumerate()
                    .filter_map(|(group, alias)| dex.find_type_idx(alias).map(|id| (id.0, group as u32)))
                    .collect();
                types.sort_unstable_by_key(|(id, _)| *id);
                (!types.is_empty()).then_some(Plan::Types(types))
            })?;
            Ok(gathered.finish(kind, false))
        }
        Kind::Integer => {
            let values = integer_query_values(anchor)?;
            let gathered = scan_all(loaded, package, |_, _| Some(Plan::Literals(values.clone())))?;
            Ok(gathered.finish(kind, true))
        }
        Kind::Method => method_matches(loaded, anchor, package),
    }
}

/// `AnchorIndex.matches` for methods: exact aliases first, then the canonical exact key, then
/// the structured prefix. Only the prefix path is sorted by site.
fn method_matches(loaded: &LoadedApk, anchor: &str, package: Option<&str>) -> Result<Matches, Failure> {
    let aliases = method_aliases(anchor);
    let alias_groups: HashMap<&str, u32> = aliases.iter().enumerate().map(|(i, a)| (a.as_str(), i as u32)).collect();
    let canonical = aliases.iter().find(|alias| alias.starts_with('L')).map_or(anchor, String::as_str);
    let predicate = method_predicate(canonical);
    // The canonical exact key is one of the aliases in practice, and its bucket was already empty
    // when the aliases were, so it is only looked up when it is not an alias.
    let needs_canonical = !alias_groups.contains_key(canonical);

    // One walk over each DEX's method ids serves all three passes.
    let candidates: Vec<MethodCandidates> = loaded
        .entries
        .iter()
        .map(|entry| method_candidates(&entry.dex, &alias_groups, canonical, predicate.as_ref(), needs_canonical))
        .collect();

    let exact = scan_all(loaded, package, |index, _| methods_plan(&candidates[index].exact))?;
    if !exact.hits.is_empty() {
        return Ok(exact.finish(Kind::Method, false));
    }
    if needs_canonical {
        let canonical_exact = scan_all(loaded, package, |index, _| methods_plan(&candidates[index].canonical))?;
        if !canonical_exact.hits.is_empty() {
            return Ok(canonical_exact.finish(Kind::Method, false));
        }
    }
    if predicate.is_none() {
        return Ok(Gathered::default().finish(Kind::Method, true));
    }
    let prefix = scan_all(loaded, package, |index, _| methods_plan(&candidates[index].prefix))?;
    Ok(prefix.finish(Kind::Method, true))
}

/// The method ids of one DEX entry that each method pass accepts, sorted by id, with their group.
#[derive(Default)]
struct MethodCandidates {
    exact: Vec<(u32, u32)>,
    canonical: Vec<(u32, u32)>,
    prefix: Vec<(u32, u32)>,
}

fn method_candidates(
    dex: &DexFile,
    alias_groups: &HashMap<&str, u32>,
    canonical: &str,
    predicate: Option<&Predicate>,
    needs_canonical: bool,
) -> MethodCandidates {
    let mut out = MethodCandidates::default();
    let mut signature = String::new();
    for index in 0..dex.methods().len() {
        let id = index as u32;
        push_reference_signature(dex, index, &mut signature);
        if let Some(group) = alias_groups.get(signature.as_str()) {
            out.exact.push((id, *group));
        }
        if needs_canonical && signature == canonical {
            out.canonical.push((id, 0));
        }
        if predicate.is_some_and(|predicate| predicate.matches(&signature)) {
            out.prefix.push((id, 0));
        }
    }
    out
}

fn methods_plan(ids: &[(u32, u32)]) -> Option<Plan> {
    (!ids.is_empty()).then(|| Plan::Methods(ids.to_vec()))
}

/// `Lclass;->name(params)return`: the signature a method reference is keyed by.
fn push_reference_signature(dex: &DexFile, index: usize, out: &mut String) {
    let id = dex.method_id(MethodIdx(index as u32));
    out.clear();
    out.push_str(&dex.type_descriptor(id.class));
    out.push_str("->");
    out.push_str(&dex.strings().get(id.name));
    let proto = dex.proto(id.proto);
    out.push('(');
    for param in &proto.parameters {
        out.push_str(&dex.type_descriptor(*param));
    }
    out.push(')');
    out.push_str(&dex.type_descriptor(proto.return_type));
}

/// The structured method predicate of `methodMatches`, over reference signatures.
enum Predicate {
    Contains(String),
    Prefix(String),
}

impl Predicate {
    fn matches(&self, signature: &str) -> bool {
        match self {
            Predicate::Contains(target) => signature.contains(target.as_str()),
            Predicate::Prefix(prefix) => signature.starts_with(prefix.as_str()),
        }
    }
}

fn method_predicate(anchor: &str) -> Option<Predicate> {
    if anchor.starts_with("->") {
        // A call-target-only anchor has no defining class. Include the opening parenthesis so
        // "->name" cannot match "->nameExtra".
        let target = if anchor.contains('(') { anchor.to_string() } else { format!("{anchor}(") };
        Some(Predicate::Contains(target))
    } else if !anchor.contains('(') {
        // A class-qualified method prefix must end at the method name. A prefix without "->" is
        // a class or reference prefix as it is.
        let prefix = if anchor.contains("->") { format!("{anchor}(") } else { anchor.to_string() };
        Some(Predicate::Prefix(prefix))
    } else if !anchor.ends_with(')') {
        Some(Predicate::Prefix(anchor.to_string()))
    } else {
        None
    }
}

/// Visits every DEX entry in namespace order, merging the hits of each plan. `plan_for` gets the
/// entry's index and DEX, and returns `None` to skip the entry.
fn scan_all(
    loaded: &LoadedApk,
    package: Option<&str>,
    plan_for: impl Fn(usize, &DexFile) -> Option<Plan>,
) -> Result<Gathered, Failure> {
    let mut gathered = Gathered::default();
    for (index, entry) in loaded.entries.iter().enumerate() {
        let Some(plan) = plan_for(index, &entry.dex) else { continue };
        let found = entry
            .dex
            .scan_methods_collect(&plan.query(), |view| scan_method(&entry.dex, index as u32, &plan, package, view))
            .map_err(|error| search_failed(&loaded.apk, &error))?;
        for method in found {
            gathered.push(method);
        }
    }
    Ok(gathered)
}

fn search_failed(apk: &str, error: &DexError) -> Failure {
    Failure::new(
        "SEARCH_FAILED",
        format!("Anchor search failed for APK '{apk}': {}", safe_message(&error.to_string())),
        "Retry once; if it persists, replace or re-obtain the APK.",
    )
    .retryable(true)
}

/// Collects the hits of one method, or `None` when it has none or its class is outside the package.
fn scan_method(
    dex: &DexFile,
    entry: u32,
    plan: &Plan,
    package: Option<&str>,
    view: &MethodView<'_>,
) -> reseam_dex::Result<Option<Found>> {
    let class_type = dex.type_descriptor(view.class_type);
    if package.is_some_and(|prefix| !strip_l(&class_type).starts_with(prefix)) {
        return Ok(None);
    }

    let mut facts = Vec::new();
    view.for_each_instruction(|insn| {
        facts.push(Fact {
            opcode: insn.opcode(),
            string: insn.string_ref().map(|id| id.0),
            type_ref: insn.type_ref().map(|id| id.0),
            method: insn.method_ref().map(|id| id.0),
            literal: insn.literal(),
        });
        true
    })?;
    if !facts.iter().any(|fact| plan.may_match(fact)) {
        return Ok(None);
    }

    let has_pseudo = facts.iter().any(|fact| fact.opcode.is_some_and(|op| op >= 0x100));
    let decoded = if has_pseudo {
        Some(dex.decode_method_at(view.class_idx, view.method_pos, view.kind)?)
    } else {
        None
    };
    let instructions: Option<&[Instruction]> =
        decoded.as_ref().and_then(|method| method.as_ref()?.code().map(|c| c.instructions()));
    if has_pseudo && instructions.is_none() {
        return Err(unverifiable_width(&class_type, view.method.0));
    }
    let offsets = code_offsets(&facts, instructions, &class_type, view.method.0)?;

    let mut hits = Vec::new();
    for (index, fact) in facts.iter().enumerate() {
        let offset = offsets[index];
        let opcode = fact.opcode.unwrap_or(0);
        match plan {
            Plan::Str { id } => {
                if fact.string == Some(*id) {
                    hits.push(plain_hit(0, offset, opcode));
                }
            }
            Plan::StrSet(ids) => {
                if let Some(id) = fact.string.filter(|id| ids.binary_search(id).is_ok()) {
                    hits.push(Hit { value: i64::from(id), ..plain_hit(0, offset, opcode) });
                }
            }
            Plan::Types(types) => {
                if let Some(group) = fact.type_ref.and_then(|id| lookup(types, id)) {
                    hits.push(plain_hit(group, offset, opcode));
                }
            }
            Plan::Methods(ids) => {
                if let Some(group) = fact.method.and_then(|id| lookup(ids, id)) {
                    hits.push(plain_hit(group, offset, opcode));
                }
            }
            Plan::Literals(values) => {
                if let Some(value) = fact.literal {
                    if let Some(group) = values.iter().position(|v| *v == value) {
                        // dexlib2 reads every `const-wide*` form as a wide literal, so it reports 64 bits.
                        let bits = if (CONST_WIDE_16..=CONST_WIDE_HIGH16).contains(&opcode) { 64 } else { 32 };
                        hits.push(Hit { group: group as u32, method: 0, offset, opcode, value, bits, seq: 0, index: 0 });
                    }
                }
                if let Some(Instruction::FillArrayDataPayload(payload)) = instructions.and_then(|list| list.get(index)) {
                    for (seq, element) in payload_values(payload).into_iter().enumerate() {
                        if let Some(group) = values.iter().position(|v| *v == element) {
                            hits.push(Hit {
                                group: group as u32,
                                method: 0,
                                offset,
                                opcode,
                                value: element,
                                bits: (payload.element_width * 8) as u8,
                                seq: seq as u32,
                                index: 0,
                            });
                        }
                    }
                }
            }
        }
    }
    if hits.is_empty() {
        return Ok(None);
    }
    for hit in &mut hits {
        hit.index = offsets.iter().position(|o| *o == hit.offset).unwrap_or(0) as u32;
    }

    let id = dex.method_id(view.method);
    let signature = format!("{}{}", dex.strings().get(id.name), dex.proto_descriptor(&dex.proto(id.proto)));
    Ok(Some(Found {
        row: MethodRow {
            entry,
            class: view.class_idx as u32,
            class_type: class_type.into_owned(),
            signature,
            flags: view.access_flags.bits(),
        },
        hits,
    }))
}

fn plain_hit(group: u32, offset: u32, opcode: u16) -> Hit {
    Hit { group, method: 0, offset, opcode, value: 0, bits: 0, seq: 0, index: 0 }
}

/// Code-unit offsets of each instruction. Fixed-width opcodes are sized from their format. A method
/// with payload pseudo-opcodes is decoded instead, because payload sizes come from its data.
fn code_offsets(
    facts: &[Fact],
    decoded: Option<&[Instruction]>,
    class_type: &str,
    method: u32,
) -> reseam_dex::Result<Vec<u32>> {
    let unknown = || unverifiable_width(class_type, method);
    let mut offsets = Vec::with_capacity(facts.len());
    let mut position = 0u32;
    for (index, fact) in facts.iter().enumerate() {
        offsets.push(position);
        let units = match decoded {
            Some(list) => list.get(index).ok_or_else(unknown)?.code_units(),
            None => {
                let opcode = fact.opcode.ok_or_else(unknown)?;
                let info = dexlib2_opcode_info(opcode).ok_or_else(unknown)?;
                info.format.width() as u32
            }
        };
        position = position.checked_add(units).ok_or_else(unknown)?;
    }
    if decoded.is_some_and(|list| list.len() != facts.len()) {
        return Err(unknown());
    }
    Ok(offsets)
}

/// The Kotlin width check: an opcode whose width cannot be verified fails the whole search.
fn unverifiable_width(class_type: &str, method: u32) -> DexError {
    DexError::Invalid {
        section: "anchor search",
        reason: format!("Could not verify the Dalvik width of an instruction in {class_type} (method {method})."),
    }
}

/// The elements of a fill-array payload, sign-extended as dexlib2 reports them.
fn payload_values(payload: &FillArrayPayloadData) -> Vec<i64> {
    let data = &payload.data;
    match payload.element_width {
        1 => data.iter().map(|byte| i64::from(*byte as i8)).collect(),
        2 => data.chunks_exact(2).map(|c| i64::from(i16::from_le_bytes([c[0], c[1]]))).collect(),
        4 => data.chunks_exact(4).map(|c| i64::from(i32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect(),
        8 => data
            .chunks_exact(8)
            .map(|c| i64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
            .collect(),
        _ => Vec::new(),
    }
}

fn strip_l(value: &str) -> &str {
    value.strip_prefix('L').unwrap_or(value)
}

/// Kotlin's `String.trim()`: Java whitespace, which includes the file separators.
pub fn kotlin_trim(value: &str) -> &str {
    value.trim_matches(|c: char| c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c))
}

/// `removePrefix("L")`, as applied to a package filter before a search.
pub fn strip_package_l(value: &str) -> &str {
    strip_l(value)
}

fn push_unique(out: &mut Vec<String>, value: String) {
    if !out.contains(&value) {
        out.push(value);
    }
}

/// `V3PoolCodec.descriptorAliases`: the descriptor spellings a type anchor matches, in order.
pub fn descriptor_aliases(raw: &str) -> Vec<String> {
    let value = kotlin_trim(raw);
    if let Some(inner) = value.strip_prefix('[') {
        let mut out = Vec::new();
        for alias in descriptor_aliases(inner) {
            push_unique(&mut out, format!("[{alias}"));
            push_unique(&mut out, alias);
        }
        return out;
    }
    let stripped = strip_l(value);
    let stripped = stripped.strip_suffix(';').unwrap_or(stripped);
    let body = stripped.replace('.', "/");
    if body.is_empty() {
        return vec![value.to_string()];
    }
    let dotted = body.replace('/', ".");
    let mut out = Vec::new();
    push_unique(&mut out, value.to_string());
    push_unique(&mut out, format!("L{body};"));
    push_unique(&mut out, body.clone());
    push_unique(&mut out, dotted.clone());
    push_unique(&mut out, format!("L{dotted};"));
    out
}

/// `V3PoolCodec.methodAliases`: the reference spellings a method anchor matches, in order.
pub fn method_aliases(raw: &str) -> Vec<String> {
    let value = kotlin_trim(raw);
    let Some(delimiter) = value.find("->").filter(|index| *index > 0) else {
        return vec![value.to_string()];
    };
    let member = &value[delimiter + 2..];
    let mut out = Vec::new();
    for defining in descriptor_aliases(&value[..delimiter]) {
        if defining.starts_with('L') && defining.ends_with(';') {
            push_unique(&mut out, format!("{defining}->{member}"));
        }
    }
    push_unique(&mut out, value.to_string());
    out
}

/// Matches `raw` against `prefix` ignoring ASCII case, and returns the rest.
fn strip_prefix_ci<'a>(raw: &'a str, prefix: &str) -> Option<&'a str> {
    let head = raw.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &raw[prefix.len()..])
}

fn is_eight_hex(raw: &str) -> bool {
    raw.len() == 8 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A `BigInteger(text, radix)`: an optional sign and digits. `None` where Java would throw or the
/// value leaves the `i128` range, which every caller treats as out of range.
fn parse_big(text: &str, radix: u32) -> Option<i128> {
    i128::from_str_radix(text, radix).ok()
}

fn invalid_integer(value: &str) -> Failure {
    Failure::new(
        "INVALID_ARGUMENT",
        format!("anchor '{value}' is not a valid signed 64-bit integer or hexadecimal literal."),
        "Provide a valid hex (e.g. '0x7f1402dc') or decimal integer.",
    )
}

/// `V3PoolCodec.canonicalInteger`: the signed 64-bit value an integer anchor denotes.
pub fn canonical_integer(value: &str) -> Result<i64, Failure> {
    let raw = kotlin_trim(value);
    let parsed: Option<i128> = if let Some(rest) = strip_prefix_ci(raw, "-0x") {
        parse_big(rest, 16).map(|magnitude| -magnitude).filter(|v| *v >= i128::from(i64::MIN))
    } else if let Some(rest) = strip_prefix_ci(raw, "0x") {
        parse_big(rest, 16).filter(|v| *v <= i128::from(u64::MAX)).map(|v| {
            if v <= i128::from(u32::MAX) { i128::from(v as i32) } else { v }
        })
    } else if is_eight_hex(raw) {
        // Bare 8-digit hex keeps the 32-bit sign extension, even when it looks decimal.
        u32::from_str_radix(raw, 16).ok().map(|v| i128::from(v as i32))
    } else {
        parse_big(raw, 10)
            .filter(|v| (i128::from(i64::MIN)..=i128::from(i64::MAX)).contains(v))
            .map(|v| if (0..=i128::from(u32::MAX)).contains(&v) { i128::from(v as i32) } else { v })
    };
    // `BigInteger.toLong()` keeps the low 64 bits.
    parsed.map(|v| v as i64).ok_or_else(|| invalid_integer(value))
}

/// `V3PoolCodec.integerQueryValues`: the keys an integer anchor matches. A 32-bit query also
/// matches its zero-extended form, because narrow literals sign-extend and wide ones may not.
pub fn integer_query_values(value: &str) -> Result<Vec<i64>, Failure> {
    let raw = kotlin_trim(value);
    let fits32 = if let Some(rest) = strip_prefix_ci(raw, "-0x") {
        parse_big(rest, 16).is_some_and(|magnitude| {
            let v = -magnitude;
            (i128::from(i32::MIN)..=i128::from(i32::MAX)).contains(&v)
        })
    } else if let Some(rest) = strip_prefix_ci(raw, "0x") {
        parse_big(rest, 16).is_some_and(|v| v <= i128::from(u32::MAX))
    } else if is_eight_hex(raw) {
        true
    } else {
        parse_big(raw, 10).is_some_and(|v| (i128::from(i32::MIN)..=i128::from(u32::MAX)).contains(&v))
    };
    let canonical = canonical_integer(value)?;
    if !fits32 {
        return Ok(vec![canonical]);
    }
    let signed = i64::from(canonical as i32);
    let zero_extended = signed & 0xffff_ffff;
    Ok(if zero_extended == signed { vec![signed] } else { vec![signed, zero_extended] })
}

/// `formatCanonicalHex`: `0x` plus the 64-bit two's complement, padded to 8 digits when it fits 32 bits.
pub fn format_canonical_hex(value: i64) -> String {
    let width = if (i64::from(i32::MIN)..=0xffff_ffff).contains(&value) { 8 } else { 16 };
    format!("0x{:0width$x}", value as u64, width = width)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_integers_follow_v3_pool_codec() {
        assert_eq!(canonical_integer("0x7f1402dc").unwrap(), 0x7f14_02dc);
        assert_eq!(canonical_integer("-1").unwrap(), -1);
        assert_eq!(canonical_integer("0xffffffff").unwrap(), -1);
        assert_eq!(canonical_integer("ffffffff").unwrap(), -1);
        // Eight bare digits are hex, even when they read as decimal.
        assert_eq!(canonical_integer("12345678").unwrap(), 0x1234_5678);
        // Decimal values in the unsigned 32-bit range sign-extend.
        assert_eq!(canonical_integer("3000000000").unwrap(), -1_294_967_296);
        assert_eq!(canonical_integer("0x100000000").unwrap(), 0x1_0000_0000);
        assert_eq!(canonical_integer("-0x80000000").unwrap(), -2_147_483_648);
        // The negative hex branch keeps all 64 bits: no 32-bit truncation.
        assert_eq!(canonical_integer("-0xffffffff").unwrap(), -4_294_967_295);
        assert_eq!(canonical_integer("  0x10  ").unwrap(), 16);
        for bad in ["", "0x", "zz", "9223372036854775808", "0x1ffffffffffffffff", "-0x8000000000000001"] {
            assert_eq!(canonical_integer(bad).unwrap_err().code, "INVALID_ARGUMENT", "{bad}");
        }
    }

    #[test]
    fn integer_queries_add_the_zero_extended_key_for_32_bit_values() {
        assert_eq!(integer_query_values("-1").unwrap(), vec![-1, 0xffff_ffff]);
        assert_eq!(integer_query_values("0x7f1402dc").unwrap(), vec![0x7f14_02dc]);
        assert_eq!(integer_query_values("0xffffffffffffffff").unwrap(), vec![-1]);
        assert_eq!(integer_query_values("3000000000").unwrap(), vec![-1_294_967_296, 3_000_000_000]);
        assert_eq!(integer_query_values("4294967296").unwrap(), vec![4_294_967_296]);
    }

    #[test]
    fn formats_canonical_hex_by_width() {
        assert_eq!(format_canonical_hex(1), "0x00000001");
        assert_eq!(format_canonical_hex(-1), "0xffffffffffffffff");
        assert_eq!(format_canonical_hex(0xffff_ffff), "0xffffffff");
        assert_eq!(format_canonical_hex(0x1_0000_0000), "0x0000000100000000");
    }

    #[test]
    fn descriptor_aliases_match_v3_order() {
        assert_eq!(descriptor_aliases("Lcom/Foo;"), ["Lcom/Foo;", "com/Foo", "com.Foo", "Lcom.Foo;"]);
        assert_eq!(
            descriptor_aliases("[Lcom/Foo;"),
            ["[Lcom/Foo;", "Lcom/Foo;", "[com/Foo", "com/Foo", "[com.Foo", "com.Foo", "[Lcom.Foo;", "Lcom.Foo;"]
        );
        assert_eq!(descriptor_aliases("L;"), ["L;"]);
    }

    #[test]
    fn method_aliases_qualify_the_defining_class() {
        assert_eq!(
            method_aliases("com.Foo->bar(I)V"),
            ["Lcom/Foo;->bar(I)V", "Lcom.Foo;->bar(I)V", "com.Foo->bar(I)V"]
        );
        assert_eq!(method_aliases("->bar(I)V"), ["->bar(I)V"]);
        assert_eq!(method_aliases("bar"), ["bar"]);
    }

    #[test]
    fn method_predicates_match_the_kotlin_branches() {
        let call_target = method_predicate("->name").unwrap();
        assert!(call_target.matches("Lfoo;->name(I)V"));
        assert!(!call_target.matches("Lfoo;->nameExtra(I)V"));

        let class_prefix = method_predicate("Lfoo;->name").unwrap();
        assert!(class_prefix.matches("Lfoo;->name(I)V"));
        assert!(!class_prefix.matches("Lfoo;->nameExtra(I)V"));

        // Only a complete signature, one ending in `)`, has no prefix predicate.
        assert!(method_predicate("Lfoo;->name(I)").is_none());
        assert!(matches!(method_predicate("Lfoo;->name(I)V"), Some(Predicate::Prefix(_))));
    }
}
