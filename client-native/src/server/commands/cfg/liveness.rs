//! `SoundLiveness.kt`: semantic backwards liveness and format-specific scratch-register safety.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use super::mapper::SoundInsn;

const FOUR_BIT_MAX: u32 = 15;
const EIGHT_BIT_MAX: u32 = 255;
const DEFAULT_FORMAT: &str = "noirrelevant";

/// The format classification recorded for one insertion edge (`SoundFormatCheck`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SoundFormatCheck {
    pub index: usize,
    pub format: String,
    pub bit_class: &'static str,
}

impl SoundFormatCheck {
    /// `registerBits`: 4 or 8 for the register-limited classes, otherwise `None`.
    pub(crate) fn register_bits(&self) -> Option<u32> {
        match self.bit_class {
            "4bit" => Some(4),
            "8bit" => Some(8),
            _ => None,
        }
    }

    /// `toMap()`.
    pub(crate) fn to_json(&self) -> Value {
        json!({"index": self.index, "format": self.format, "bit_class": self.bit_class})
    }
}

/// Safety information at one insertion edge, immediately before `index` (`SoundSafeAt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SoundSafeAt {
    pub index: usize,
    pub live_in: BTreeSet<u32>,
    pub live_out: BTreeSet<u32>,
    pub safe_registers_4bit: BTreeSet<u32>,
    pub safe_registers_8bit: BTreeSet<u32>,
    pub safe_wide_pairs: BTreeSet<(u32, u32)>,
    pub format_check: SoundFormatCheck,
}

/// Live register words before and after every instruction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LiveSets {
    pub live_in: Vec<BTreeSet<u32>>,
    pub live_out: Vec<BTreeSet<u32>>,
}

/// The converged sound liveness result (`SoundResult`). Vectors are indexed by instruction index;
/// [`SoundResult::safe_at`] also accepts the method-end edge, `index == instruction count`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SoundResult {
    pub register_count: u32,
    pub live_in: Vec<BTreeSet<u32>>,
    pub live_out: Vec<BTreeSet<u32>>,
    pub safe_registers_4bit: Vec<BTreeSet<u32>>,
    pub safe_registers_8bit: Vec<BTreeSet<u32>>,
    pub safe_wide_pairs: Vec<BTreeSet<(u32, u32)>>,
    pub format_checks: Vec<SoundFormatCheck>,
    pub excluded_registers: BTreeSet<u32>,
}

impl SoundResult {
    /// Safety data for insertion before `index`. The method-end edge is accepted as the
    /// empty-method and append-injection case. `Err` carries Kotlin's `require` message.
    pub(crate) fn safe_at(&self, index: usize) -> Result<SoundSafeAt, String> {
        if index > self.live_in.len() {
            return Err(format!("Insertion index {index} is outside 0..{}", self.live_in.len()));
        }
        if index < self.live_in.len() {
            return Ok(SoundSafeAt {
                index,
                live_in: self.live_in[index].clone(),
                live_out: self.live_out[index].clone(),
                safe_registers_4bit: self.safe_registers_4bit[index].clone(),
                safe_registers_8bit: self.safe_registers_8bit[index].clone(),
                safe_wide_pairs: self.safe_wide_pairs[index].clone(),
                format_check: self.format_checks[index].clone(),
            });
        }
        let empty = BTreeSet::new();
        Ok(SoundSafeAt {
            index,
            live_in: BTreeSet::new(),
            live_out: BTreeSet::new(),
            safe_registers_4bit: safe_registers(self.register_count, FOUR_BIT_MAX, &empty, &self.excluded_registers),
            safe_registers_8bit: safe_registers(self.register_count, EIGHT_BIT_MAX, &empty, &self.excluded_registers),
            safe_wide_pairs: safe_wide_pairs(self.register_count, &empty, &self.excluded_registers),
            format_check: SoundFormatCheck { index, format: DEFAULT_FORMAT.to_string(), bit_class: "unknown" },
        })
    }

    /// `toMap()`: only the sound-analysis keys, sets sorted, wide pairs as two-word arrays.
    pub(crate) fn to_json(&self) -> Value {
        let indexed = |sets: &[BTreeSet<u32>]| {
            let mut map = Map::new();
            for (index, registers) in sets.iter().enumerate() {
                map.insert(index.to_string(), json!(registers));
            }
            Value::Object(map)
        };
        let mut map = Map::new();
        map.insert("live_in".into(), indexed(&self.live_in));
        map.insert("live_out".into(), indexed(&self.live_out));
        map.insert("safe_registers_4bit".into(), json!(self.safe_registers_4bit));
        map.insert("safe_registers_8bit".into(), json!(self.safe_registers_8bit));
        let pairs: Vec<Vec<[u32; 2]>> = self
            .safe_wide_pairs
            .iter()
            .map(|pairs| pairs.iter().map(|(first, second)| [*first, *second]).collect())
            .collect();
        map.insert("safe_wide_pairs".into(), json!(pairs));
        map.insert(
            "format_checks".into(),
            Value::Array(self.format_checks.iter().map(SoundFormatCheck::to_json).collect()),
        );
        Value::Object(map)
    }
}

/// `semanticRegisters`: a wide pair with either word present contributes both.
fn semantic_registers(registers: &BTreeSet<u32>, wide_pairs: &[(u32, u32)]) -> BTreeSet<u32> {
    let mut result = registers.clone();
    if registers.is_empty() || wide_pairs.is_empty() {
        return result;
    }
    for (first, second) in wide_pairs {
        if registers.contains(first) || registers.contains(second) {
            result.insert(*first);
            result.insert(*second);
        }
    }
    result
}

fn safe_registers(
    register_count: u32,
    maximum: u32,
    live_in: &BTreeSet<u32>,
    excluded: &BTreeSet<u32>,
) -> BTreeSet<u32> {
    (0..register_count.min(maximum + 1))
        .filter(|register| !live_in.contains(register) && !excluded.contains(register))
        .collect()
}

fn safe_wide_pairs(register_count: u32, live_in: &BTreeSet<u32>, excluded: &BTreeSet<u32>) -> BTreeSet<(u32, u32)> {
    if register_count < 2 {
        return BTreeSet::new();
    }
    (0..register_count - 1)
        .map(|first| (first, first + 1))
        .filter(|(first, second)| {
            !live_in.contains(first)
                && !live_in.contains(second)
                && !excluded.contains(first)
                && !excluded.contains(second)
        })
        .collect()
}

/// `classifyFormat`: `4bit`, `8bit`, `range`, or `unknown` for a dexlib2 `Format` name.
pub(crate) fn classify_format(format: &str) -> &'static str {
    let lowered = format.trim().to_lowercase();
    let normalized = lowered.strip_prefix("format").unwrap_or(&lowered);
    match normalized {
        "12x" | "22c" | "22s" | "22t" | "35c" => "4bit",
        "21c" | "11x" | "21t" => "8bit",
        other if other.contains("/range") || other.ends_with("rc") || other.ends_with("range") => "range",
        _ => "unknown",
    }
}

/// Backwards liveness only: the converging fixpoint of `SoundLiveness.analyze` without the
/// scratch-safety tables. `Err` carries the `require` message for an out-of-range successor.
///
/// This is deliberately a fixpoint rather than a visit-once traversal: a back edge can add
/// liveness to an earlier instruction after it has been visited.
pub(crate) fn live_sets(insns: &[SoundInsn]) -> Result<LiveSets, String> {
    let count = insns.len();
    for (index, insn) in insns.iter().enumerate() {
        for successor in &insn.successors {
            if *successor > count {
                return Err(format!("Successor {successor} from instruction {index} is outside 0..{count}"));
            }
        }
    }
    let defs: Vec<BTreeSet<u32>> = insns.iter().map(|insn| semantic_registers(&insn.def, &insn.wide_pairs)).collect();
    let uses: Vec<BTreeSet<u32>> = insns.iter().map(|insn| semantic_registers(&insn.use_, &insn.wide_pairs)).collect();
    let mut live_in: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); count];
    let mut live_out: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); count];
    loop {
        let mut changed = false;
        for index in (0..count).rev() {
            let mut next_out = BTreeSet::new();
            for successor in &insns[index].successors {
                if *successor < count {
                    next_out.extend(live_in[*successor].iter().copied());
                }
            }
            let mut next_in = uses[index].clone();
            next_in.extend(next_out.iter().filter(|register| !defs[index].contains(register)).copied());
            if next_out != live_out[index] {
                live_out[index] = next_out;
                changed = true;
            }
            if next_in != live_in[index] {
                live_in[index] = next_in;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(LiveSets { live_in, live_out })
}

/// `SoundLiveness.analyze`: liveness plus the 4-bit, 8-bit, and wide-pair scratch tables.
/// `format_of` names the dexlib2 format of an instruction; `exclude_registers` are never safe.
pub(crate) fn analyze(
    register_count: u32,
    insns: &[SoundInsn],
    format_of: impl Fn(usize) -> String,
    exclude_registers: &[u32],
) -> Result<SoundResult, String> {
    let excluded: BTreeSet<u32> = exclude_registers.iter().copied().collect();
    let LiveSets { live_in, live_out } = live_sets(insns)?;
    let format_checks = (0..insns.len())
        .map(|index| {
            let format = format_of(index);
            let bit_class = classify_format(&format);
            SoundFormatCheck { index, format, bit_class }
        })
        .collect();
    let safe_registers_4bit = live_in.iter().map(|live| safe_registers(register_count, FOUR_BIT_MAX, live, &excluded)).collect();
    let safe_registers_8bit = live_in.iter().map(|live| safe_registers(register_count, EIGHT_BIT_MAX, live, &excluded)).collect();
    let safe_wide_pairs = live_in.iter().map(|live| safe_wide_pairs(register_count, live, &excluded)).collect();
    Ok(SoundResult {
        register_count,
        live_in,
        live_out,
        safe_registers_4bit,
        safe_registers_8bit,
        safe_wide_pairs,
        format_checks,
        excluded_registers: excluded,
    })
}
