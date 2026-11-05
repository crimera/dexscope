//! `xref --depth N`: a breadth-first caller tree with entry-point labels.
//!
//! Copyright (C) 2026 Cossale and Reseam contributors. This file reads DEX files through the
//! `reseam-dex` crate and is licensed AGPL-3.0-or-later.
//!
//! The tree builder (`build`) is generic over a `Graph`, so cycles, repeated nodes and the node
//! limit are unit-tested on synthetic graphs. `ApkGraph` answers from a reverse call index built
//! once per APK (`LoadedApk::cached`): every invoke site of every DEX, sorted by callee id.

use std::collections::{HashMap, HashSet, VecDeque};

use reseam_dex::{DexFile, MethodIdx, RefQuery};
use serde_json::{Value, json};

use super::{
    Descriptor, RefId, RefKind, api20_hazard_opcode, class_descriptor, decode_code, exact_id, field_symbol, locate,
    method_symbol, rows,
};
use crate::server::apk::LoadedApk;
use crate::server::commands::opcodes::{self, ReferenceKind};
use crate::server::wire::{DispatchResult, Failure};

pub const MAX_DEPTH: i32 = 6;
pub const DEFAULT_LIMIT: i32 = 60;
/// The most edges taken from overridden or implemented methods for one node with no direct callers.
const MAX_VIA_EDGES: usize = 200;
const MAX_ANCESTORS: usize = 128;

// ---------------------------------------------------------------------------------------------
// Tree builder

/// One incoming edge: a caller method and the call site in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edge {
    pub caller: String,
    pub index: usize,
    pub opcode: String,
    pub via: Option<String>,
    /// `get` / `put` for field sites.
    pub access: Option<&'static str>,
}

pub trait Graph {
    fn callers(&self, node: &str) -> Vec<Edge>;
    fn entry(&self, node: &str) -> Option<&'static str>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flag {
    None,
    Cycle,
    SeeAbove,
}

#[derive(Debug)]
pub struct Node {
    pub method: String,
    pub index: Option<usize>,
    pub opcode: Option<String>,
    pub via: Option<String>,
    pub access: Option<&'static str>,
    pub label: Option<&'static str>,
    pub flag: Flag,
    pub children: Vec<usize>,
    depth: usize,
    parent: Option<usize>,
    had_callers: bool,
}

#[derive(Debug)]
pub struct Tree {
    pub nodes: Vec<Node>,
    pub truncated: usize,
    pub depth: usize,
}

impl Tree {
    pub fn paths(&self) -> usize {
        self.nodes.iter().skip(1).filter(|node| node.children.is_empty()).count()
    }
}

/// Builds the tree breadth-first. `limit` caps the total node count, the root included.
pub fn build(graph: &impl Graph, root: &str, depth: usize, limit: usize) -> Tree {
    let limit = limit.max(1);
    let mut nodes = vec![Node {
        method: root.to_string(),
        index: None,
        opcode: None,
        via: None,
        access: None,
        label: None,
        flag: Flag::None,
        children: Vec::new(),
        depth: 0,
        parent: None,
        had_callers: false,
    }];
    let mut expanded: HashSet<String> = HashSet::new();
    let mut queue = VecDeque::from([0usize]);
    let mut truncated = 0usize;
    while let Some(id) = queue.pop_front() {
        if nodes[id].depth >= depth {
            continue;
        }
        let method = nodes[id].method.clone();
        let mut ancestor = nodes[id].parent;
        let mut cycle = false;
        while let Some(a) = ancestor {
            if nodes[a].method == method {
                cycle = true;
                break;
            }
            ancestor = nodes[a].parent;
        }
        if cycle {
            nodes[id].flag = Flag::Cycle;
            continue;
        }
        if !expanded.insert(method.clone()) {
            nodes[id].flag = Flag::SeeAbove;
            continue;
        }
        let edges = graph.callers(&method);
        nodes[id].had_callers = !edges.is_empty();
        for edge in edges {
            if nodes.len() >= limit {
                truncated += 1;
                continue;
            }
            let child = nodes.len();
            let child_depth = nodes[id].depth + 1;
            nodes.push(Node {
                method: edge.caller,
                index: Some(edge.index),
                opcode: Some(edge.opcode),
                via: edge.via,
                access: edge.access,
                label: None,
                flag: Flag::None,
                children: Vec::new(),
                depth: child_depth,
                parent: Some(id),
                had_callers: false,
            });
            nodes[id].children.push(child);
            queue.push_back(child);
        }
    }
    for id in 1..nodes.len() {
        let entry = graph.entry(&nodes[id].method);
        let node = &nodes[id];
        let leaf = node.children.is_empty() && node.flag == Flag::None && node.depth < depth && !node.had_callers;
        nodes[id].label = entry.or(leaf.then_some("no callers"));
    }
    if nodes[0].children.is_empty() && !nodes[0].had_callers {
        nodes[0].label = Some("no callers");
    }
    Tree { nodes, truncated, depth }
}

fn node_line(node: &Node) -> String {
    let mut line = node.method.clone();
    if let (Some(index), Some(opcode)) = (node.index, &node.opcode) {
        line.push_str(&format!("  [{index}] {opcode}"));
    }
    if let Some(access) = node.access {
        line.push_str(&format!(" {access}"));
    }
    if let Some(via) = &node.via {
        line.push_str(&format!("  via {via}"));
    }
    if let Some(label) = node.label {
        if label == "no callers" {
            line.push_str("  no callers");
        } else {
            line.push_str(&format!("  entry: {label}"));
        }
    }
    match node.flag {
        Flag::Cycle => line.push_str("  (cycle)"),
        Flag::SeeAbove => line.push_str("  (see above)"),
        Flag::None => {}
    }
    line
}

pub fn render_compact(tree: &Tree) -> String {
    let mut out = format!(
        "callers of {}  depth {}, {} paths, {} nodes",
        tree.nodes[0].method,
        tree.depth,
        tree.paths(),
        tree.nodes.len()
    );
    if tree.truncated > 0 {
        out.push_str(&format!(" ({} truncated by --limit)", tree.truncated));
    }
    out.push('\n');
    out.push_str(&node_line(&tree.nodes[0]));
    render_children(tree, 0, "", &mut out);
    out
}

fn render_children(tree: &Tree, id: usize, prefix: &str, out: &mut String) {
    let children = &tree.nodes[id].children;
    for (position, &child) in children.iter().enumerate() {
        let last = position + 1 == children.len();
        out.push('\n');
        out.push_str(prefix);
        out.push_str(if last { "└─ " } else { "├─ " });
        out.push_str(&node_line(&tree.nodes[child]));
        let next = format!("{prefix}{}", if last { "   " } else { "│  " });
        render_children(tree, child, &next, out);
    }
}

fn node_json(tree: &Tree, id: usize) -> Value {
    let node = &tree.nodes[id];
    let mut object = serde_json::Map::new();
    object.insert("method".into(), json!(node.method));
    object.insert("index".into(), json!(node.index));
    object.insert("opcode".into(), json!(node.opcode));
    object.insert("label".into(), json!(node.label));
    object.insert("via".into(), json!(node.via));
    if let Some(access) = node.access {
        object.insert("access".into(), json!(access));
    }
    match node.flag {
        Flag::Cycle => {
            object.insert("cycle".into(), json!(true));
        }
        Flag::SeeAbove => {
            object.insert("see_above".into(), json!(true));
        }
        Flag::None => {}
    }
    object.insert("children".into(), Value::Array(node.children.iter().map(|&c| node_json(tree, c)).collect()));
    Value::Object(object)
}

pub fn render(tree: &Tree) -> DispatchResult {
    let structured = json!({
        "target": tree.nodes[0].method,
        "depth": tree.depth,
        "nodes": tree.nodes.len(),
        "truncated": tree.truncated,
        "tree": node_json(tree, 0),
    });
    DispatchResult::new(structured, render_compact(tree))
}

// ---------------------------------------------------------------------------------------------
// Entry-point classification

const LIFECYCLE_BASES: &[&str] = &[
    "Landroid/app/Activity;",
    "Landroid/app/Fragment;",
    "Landroid/app/DialogFragment;",
    "Landroid/app/Application;",
    "Landroid/app/Service;",
    "Landroid/app/IntentService;",
    "Landroidx/fragment/app/Fragment;",
    "Landroidx/fragment/app/DialogFragment;",
    "Landroidx/fragment/app/FragmentActivity;",
    "Landroidx/activity/ComponentActivity;",
    "Landroidx/core/app/ComponentActivity;",
    "Landroidx/appcompat/app/AppCompatActivity;",
    "Landroidx/core/app/JobIntentService;",
    "Landroid/support/v4/app/Fragment;",
    "Landroid/support/v4/app/FragmentActivity;",
    "Landroid/support/v7/app/AppCompatActivity;",
];

const LIFECYCLE_METHODS: &[&str] = &[
    "onCreate",
    "onStart",
    "onResume",
    "onPause",
    "onStop",
    "onDestroy",
    "onRestart",
    "onCreateView",
    "onViewCreated",
    "onDestroyView",
    "onActivityCreated",
    "onViewStateRestored",
    "onOptionsItemSelected",
    "onCreateOptionsMenu",
    "onPrepareOptionsMenu",
    "onContextItemSelected",
    "onNewIntent",
    "onActivityResult",
    "onRequestPermissionsResult",
    "onAttach",
    "onDetach",
    "onCreateDialog",
    "onSaveInstanceState",
    "onRestoreInstanceState",
    "onConfigurationChanged",
    "onBackPressed",
    "onHiddenChanged",
    "onLowMemory",
    "onTrimMemory",
    "onStartCommand",
    "onBind",
    "onUnbind",
    "onHandleIntent",
    "onTaskRemoved",
];

/// The entry-point kind of method `name` with descriptor `sig` in a class with these ancestors, if any.
pub fn classify(name: &str, sig: &str, ancestors: &[String]) -> Option<&'static str> {
    let has = |wanted: &str| ancestors.iter().any(|a| a == wanted);
    if name.starts_with("on")
        && ancestors.iter().any(|a| {
            (a.starts_with("Landroid/view/")
                || a.starts_with("Landroid/widget/")
                || a.starts_with("Landroid/content/DialogInterface$")
                || a.starts_with("Landroidx/")
                || a.starts_with("Lcom/google/android/material/"))
                && (a.contains("$On") || a.contains("$SimpleOn"))
                && a.ends_with("Listener;")
        })
    {
        return Some("click listener");
    }
    if LIFECYCLE_METHODS.contains(&name) && ancestors.iter().any(|a| LIFECYCLE_BASES.contains(&a.as_str())) {
        return Some("lifecycle");
    }
    if name == "onReceive" && has("Landroid/content/BroadcastReceiver;") {
        return Some("receiver");
    }
    if matches!(name, "query" | "insert" | "update" | "delete" | "call") && has("Landroid/content/ContentProvider;") {
        return Some("provider");
    }
    if (name == "run" && sig == "()V" && (has("Ljava/lang/Runnable;") || has("Ljava/util/TimerTask;")))
        || (name == "call" && has("Ljava/util/concurrent/Callable;"))
        || (name == "invoke" && ancestors.iter().any(|a| a.starts_with("Lkotlin/jvm/functions/Function")))
        || (name == "handleMessage" && (has("Landroid/os/Handler;") || has("Landroid/os/Handler$Callback;")))
    {
        return Some("callback");
    }
    None
}

// ---------------------------------------------------------------------------------------------
// Per-APK indexes

/// One invoke site: callee and caller are ids in the same DEX file.
#[derive(Clone, Copy)]
struct Site {
    callee: u32,
    caller: u32,
    index: u32,
    opcode: u16,
}

struct CallIndex {
    /// Per DEX entry, sorted by callee.
    sites: Vec<Vec<Site>>,
    hazard: bool,
}

struct CallIndexCell(Result<CallIndex, String>);

fn build_call_index(loaded: &LoadedApk) -> CallIndexCell {
    let mut sites = Vec::new();
    let mut hazard = false;
    for entry in &loaded.entries {
        let collected = entry.dex.scan_methods_collect(&RefQuery::default(), |view| {
            let mut found: Vec<Site> = Vec::new();
            let mut bad = false;
            let mut index = 0u32;
            view.for_each_instruction(|insn| {
                match insn.opcode() {
                    None => bad = true,
                    Some(op) => {
                        if api20_hazard_opcode(op) {
                            bad = true;
                        } else if let Some(method) = insn.method_ref()
                            && opcodes::dexlib2_opcode_info(op).is_some_and(|info| {
                                info.reference == ReferenceKind::Method && info.name.starts_with("INVOKE")
                            })
                        {
                            found.push(Site { callee: method.0, caller: view.method.0, index, opcode: op });
                        }
                    }
                }
                index += 1;
                true
            })?;
            Ok((!found.is_empty() || bad).then_some((found, bad)))
        });
        match collected {
            Ok(per_method) => {
                let mut all = Vec::new();
                for (found, bad) in per_method {
                    hazard |= bad;
                    all.extend(found);
                }
                all.sort_by_key(|site| (site.callee, site.caller, site.index));
                sites.push(all);
            }
            Err(error) => return CallIndexCell(Err(error.to_string())),
        }
    }
    CallIndexCell(Ok(CallIndex { sites, hazard }))
}

struct ClassInfo {
    superclass: Option<String>,
    interfaces: Vec<String>,
}

struct Hierarchy(HashMap<String, ClassInfo>);

fn build_hierarchy(loaded: &LoadedApk) -> Hierarchy {
    let mut map = HashMap::new();
    for class in loaded.classes() {
        let dex = loaded.dex(class);
        let name = class_descriptor(dex, class.index);
        if map.contains_key(&name) {
            continue;
        }
        let header = dex.classes().header(class.index);
        let superclass = header.superclass.map(|index| dex.type_descriptor(index).into_owned());
        let interfaces = dex
            .classes()
            .interfaces(class.index)
            .iter()
            .map(|index| dex.type_descriptor(*index).into_owned())
            .collect();
        map.insert(name, ClassInfo { superclass, interfaces });
    }
    Hierarchy(map)
}

impl Hierarchy {
    /// Superclasses then interfaces, transitively, nearest first. Types outside the APK appear by name only.
    fn ancestors(&self, class: &str) -> Vec<String> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut order: Vec<String> = Vec::new();
        let mut queue: VecDeque<&str> = VecDeque::from([class]);
        while let Some(current) = queue.pop_front() {
            let Some(info) = self.0.get(current) else { continue };
            for parent in info.superclass.iter().chain(info.interfaces.iter()) {
                if seen.insert(parent.as_str()) {
                    order.push(parent.clone());
                    queue.push_back(parent);
                    if order.len() >= MAX_ANCESTORS {
                        return order;
                    }
                }
            }
        }
        order
    }
}

// ---------------------------------------------------------------------------------------------
// The APK graph

struct ApkGraph<'a> {
    loaded: &'a LoadedApk,
    index: &'a CallIndex,
    hierarchy: &'a Hierarchy,
    field: Option<(String, Descriptor)>,
    apk: &'a str,
}

fn split_method(symbol: &str) -> Option<(&str, &str, &str)> {
    let (class, rest) = symbol.split_once("->")?;
    let open = rest.find('(')?;
    Some((class, &rest[..open], &rest[open..]))
}

fn find_method(dex: &DexFile, class: &str, name: &str, sig: &str) -> Option<MethodIdx> {
    let class = dex.find_type_idx(class)?;
    let name = dex.strings().find(name)?;
    dex.methods_of(class, Some(name)).find(|&m| dex.proto_descriptor(&dex.proto(dex.method_id(m).proto)) == sig)
}

fn first_site(best: &mut HashMap<String, Edge>, edge: Edge) {
    match best.get_mut(&edge.caller) {
        Some(existing) if existing.index <= edge.index => {}
        Some(existing) => *existing = edge,
        None => {
            best.insert(edge.caller.clone(), edge);
        }
    }
}

fn sorted(best: HashMap<String, Edge>) -> Vec<Edge> {
    let mut edges: Vec<Edge> = best.into_values().collect();
    edges.sort_by(|a, b| a.caller.cmp(&b.caller));
    edges
}

impl ApkGraph<'_> {
    fn direct(&self, symbol: &str) -> Vec<Edge> {
        let Some((class, name, sig)) = split_method(symbol) else { return Vec::new() };
        let mut best: HashMap<String, Edge> = HashMap::new();
        for (entry, loaded_entry) in self.loaded.entries.iter().enumerate() {
            let dex = &loaded_entry.dex;
            let Some(callee) = find_method(dex, class, name, sig) else { continue };
            let sites = &self.index.sites[entry];
            let start = sites.partition_point(|site| site.callee < callee.0);
            for site in sites[start..].iter().take_while(|site| site.callee == callee.0) {
                let info = opcodes::dexlib2_opcode_info(site.opcode);
                let opcode = info.map_or("?", |info| info.smali).to_string();
                let caller = method_symbol(dex, MethodIdx(site.caller));
                // `super.m()` inside an override of `m` only chains overrides together; it is not a caller.
                if opcode.starts_with("invoke-super")
                    && split_method(&caller).is_some_and(|(_, caller_name, caller_sig)| caller_name == name && caller_sig == sig)
                {
                    continue;
                }
                first_site(
                    &mut best,
                    Edge {
                        caller,
                        index: site.index as usize,
                        opcode,
                        via: None,
                        access: None,
                    },
                );
            }
        }
        sorted(best)
    }

    fn field_edges(&self, descriptor: &Descriptor) -> Vec<Edge> {
        let mut best: HashMap<String, Edge> = HashMap::new();
        for loaded_entry in &self.loaded.entries {
            let dex = &loaded_entry.dex;
            let Some(id) = exact_id(dex, descriptor) else { continue };
            let Ok(located) = locate(self.loaded, dex, id, self.apk) else { continue };
            for found in located {
                let Ok(Some(code)) = decode_code(dex, found.class_idx, found.position, found.kind, self.apk) else {
                    continue;
                };
                let caller = method_symbol(dex, found.method);
                let Ok(rows) = rows(&code) else { continue };
                for (index, row) in rows.iter().enumerate() {
                    let info = row.info;
                    if row.reference != Some(id) {
                        continue;
                    }
                    let access = if info.name.contains("GET") { "get" } else { "put" };
                    first_site(
                        &mut best,
                        Edge {
                            caller: caller.clone(),
                            index,
                            opcode: info.smali.to_string(),
                            via: None,
                            access: Some(access),
                        },
                    );
                }
            }
        }
        sorted(best)
    }
}

impl Graph for ApkGraph<'_> {
    fn callers(&self, node: &str) -> Vec<Edge> {
        if let Some((symbol, descriptor)) = &self.field
            && symbol == node
        {
            return self.field_edges(descriptor);
        }
        let direct = self.direct(node);
        if !direct.is_empty() {
            return direct;
        }
        // No direct callers: expand callers of the overridden or implemented method instead.
        let Some((class, name, sig)) = split_method(node) else { return Vec::new() };
        let mut edges = Vec::new();
        for ancestor in self.hierarchy.ancestors(class) {
            let via = format!("{ancestor}->{name}{sig}");
            for mut edge in self.direct(&via) {
                edge.via = Some(via.clone());
                edges.push(edge);
            }
            if edges.len() >= MAX_VIA_EDGES {
                edges.truncate(MAX_VIA_EDGES);
                break;
            }
        }
        edges
    }

    fn entry(&self, node: &str) -> Option<&'static str> {
        let (class, name, sig) = split_method(node)?;
        classify(name, sig, &self.hierarchy.ancestors(class))
    }
}

/// Answers `xref --depth N` (N >= 2) for a resolved incoming method or field target.
pub fn callers_tree(
    loaded: &LoadedApk,
    target: &Descriptor,
    depth: usize,
    limit: usize,
) -> Result<DispatchResult, Failure> {
    let cell = loaded.cached(build_call_index);
    let index = cell.0.as_ref().map_err(|message| {
        Failure::new(
            "REFERENCE_QUERY_FAILED",
            format!("Could not index the calls of APK '{}': {message}", loaded.apk),
            "Retry, or use xref without --depth.",
        )
    })?;
    if index.hazard {
        return Err(Failure::new(
            "UNSUPPORTED_ARGUMENT",
            "--depth is not available for this APK: it holds bytecode only the JVM daemon decodes, and the JVM does not support --depth.",
            "Use xref without --depth.",
        ));
    }
    let hierarchy = loaded.cached(build_hierarchy);
    let field = (target.kind == RefKind::Field).then(|| {
        let symbol = loaded
            .entries
            .iter()
            .find_map(|entry| match exact_id(&entry.dex, target) {
                Some(RefId::Field(field)) => Some(field_symbol(&entry.dex, field)),
                _ => None,
            })
            .unwrap_or_else(|| target.descriptor.clone());
        (symbol, target.clone())
    });
    let root = field.as_ref().map_or_else(|| target.descriptor.clone(), |(symbol, _)| symbol.clone());
    let graph = ApkGraph { loaded, index, hierarchy: &hierarchy, field, apk: &loaded.apk };
    Ok(render(&build(&graph, &root, depth, limit)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Synthetic {
        edges: HashMap<&'static str, Vec<&'static str>>,
        entries: HashMap<&'static str, &'static str>,
    }

    impl Graph for Synthetic {
        fn callers(&self, node: &str) -> Vec<Edge> {
            self.edges
                .get(node)
                .map(|callers| {
                    callers
                        .iter()
                        .enumerate()
                        .map(|(i, caller)| Edge {
                            caller: (*caller).to_string(),
                            index: i,
                            opcode: "invoke-static".into(),
                            via: None,
                            access: None,
                        })
                        .collect()
                })
                .unwrap_or_default()
        }

        fn entry(&self, node: &str) -> Option<&'static str> {
            self.entries.get(node).copied()
        }
    }

    fn graph(edges: &[(&'static str, &[&'static str])], entries: &[(&'static str, &'static str)]) -> Synthetic {
        Synthetic {
            edges: edges.iter().map(|(k, v)| (*k, v.to_vec())).collect(),
            entries: entries.iter().copied().collect(),
        }
    }

    #[test]
    fn labels_entries_and_leaves() {
        let g = graph(&[("T", &["A", "B"]), ("A", &["C"])], &[("C", "lifecycle")]);
        let tree = build(&g, "T", 3, 60);
        assert_eq!(tree.nodes.len(), 4);
        assert_eq!(tree.paths(), 2);
        let labels: Vec<_> = tree.nodes.iter().map(|n| (n.method.as_str(), n.label)).collect();
        assert_eq!(labels, [("T", None), ("A", None), ("B", Some("no callers")), ("C", Some("lifecycle"))]);
        let text = render_compact(&tree);
        assert!(text.contains("└─ B  [1] invoke-static  no callers"), "{text}");
        assert!(text.contains("C  [0] invoke-static  entry: lifecycle"), "{text}");
    }

    #[test]
    fn marks_cycles() {
        let g = graph(&[("T", &["A"]), ("A", &["B"]), ("B", &["A"])], &[]);
        let tree = build(&g, "T", 6, 60);
        let flags: Vec<_> = tree.nodes.iter().map(|n| n.flag).collect();
        assert_eq!(flags, [Flag::None, Flag::None, Flag::None, Flag::Cycle]);
        assert_eq!(tree.nodes[3].label, None);
    }

    #[test]
    fn repeated_nodes_are_not_re_expanded() {
        let g = graph(&[("T", &["A", "B"]), ("A", &["X"]), ("B", &["X"]), ("X", &["Y"])], &[]);
        let tree = build(&g, "T", 6, 60);
        // T, A, B, X (under A), X (under B, see above), Y
        assert_eq!(tree.nodes.len(), 6);
        let see_above: Vec<_> = tree.nodes.iter().filter(|n| n.flag == Flag::SeeAbove).collect();
        assert_eq!(see_above.len(), 1);
        assert!(see_above[0].children.is_empty());
    }

    #[test]
    fn limit_truncates_and_counts() {
        let g = graph(&[("T", &["A", "B", "C", "D"])], &[]);
        let tree = build(&g, "T", 2, 3);
        assert_eq!(tree.nodes.len(), 3);
        assert_eq!(tree.truncated, 2);
        assert!(render_compact(&tree).contains("(2 truncated by --limit)"));
        // A node whose callers were all cut by the limit is not labelled "no callers".
        let g = graph(&[("T", &["A"]), ("A", &["B"])], &[]);
        let tree = build(&g, "T", 3, 2);
        assert_eq!(tree.nodes[1].label, None);
        assert_eq!(tree.truncated, 1);
    }

    #[test]
    fn depth_bounds_expansion() {
        let g = graph(&[("T", &["A"]), ("A", &["B"]), ("B", &["C"])], &[]);
        let tree = build(&g, "T", 2, 60);
        assert_eq!(tree.nodes.len(), 3);
        assert_eq!(tree.nodes[2].label, None);
    }

    #[test]
    fn classifies_entry_points() {
        let anc = |names: &[&str]| names.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            classify("onClick", "(Landroid/view/View;)V", &anc(&["Landroid/view/View$OnClickListener;"])),
            Some("click listener")
        );
        assert_eq!(
            classify("onResume", "()V", &anc(&["La/b;", "Landroidx/fragment/app/Fragment;"])),
            Some("lifecycle")
        );
        assert_eq!(classify("onReceive", "()V", &anc(&["Landroid/content/BroadcastReceiver;"])), Some("receiver"));
        assert_eq!(classify("query", "()V", &anc(&["Landroid/content/ContentProvider;"])), Some("provider"));
        assert_eq!(classify("run", "()V", &anc(&["Ljava/lang/Runnable;"])), Some("callback"));
        assert_eq!(classify("invoke", "()V", &anc(&["Lkotlin/jvm/functions/Function1;"])), Some("callback"));
        assert_eq!(classify("onResume", "()V", &anc(&["Ljava/lang/Object;"])), None);
    }
}
