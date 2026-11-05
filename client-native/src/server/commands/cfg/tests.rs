use std::collections::BTreeSet;

use reseam_dex::{CatchHandler, CodeItem, Instruction, MethodIdx, PackedSwitchData, RegList, TryItem, TypeIdx};

use super::*;

struct Stub(Vec<String>);

impl Pools for Stub {
    fn method_params(&self, _method: MethodIdx) -> Vec<String> {
        self.0.clone()
    }

    fn type_descriptor(&self, _ty: TypeIdx) -> String {
        "[J".to_string()
    }
}

fn code(registers: u16, instructions: Vec<Instruction>) -> CodeItem {
    CodeItem::new(registers, 0, 0, instructions).expect("a valid frame")
}

fn set(registers: &[u32]) -> BTreeSet<u32> {
    registers.iter().copied().collect()
}

fn map(code: &CodeItem, params: &[&str]) -> Result<SoundCfgMapping, String> {
    let body = Body::new(code).map_err(|_| "forward".to_string())?;
    to_sound_insns_with_formats(&body, &Stub(params.iter().map(|p| p.to_string()).collect()))
}

#[test]
fn straight_line_liveness_follows_uses() {
    let code = code(
        3,
        vec![
            Instruction::Const4 { dest: 0, value: 1 },
            Instruction::AddInt { dest: 1, a: 0, b: 0 },
            Instruction::Return { src: 1 },
        ],
    );
    let mapping = map(&code, &[]).unwrap();
    assert_eq!(mapping.insns[0].successors, vec![1]);
    assert_eq!(mapping.insns[2].successors, Vec::<usize>::new());
    assert_eq!(mapping.formats, vec!["Format11n", "Format23x", "Format11x"]);
    let live = live_sets(&mapping.insns).unwrap();
    assert_eq!(live.live_in, vec![set(&[]), set(&[0]), set(&[1])]);
    assert_eq!(live.live_out, vec![set(&[0]), set(&[1]), set(&[])]);
}

#[test]
fn a_back_edge_keeps_a_register_live_across_the_loop() {
    // 0: const/4 v1  1: const/4 v0  2: add-int v2,v0,v1  3: if-eqz v2 -> 1  4: return-void
    let code = code(
        3,
        vec![
            Instruction::Const4 { dest: 1, value: 1 },
            Instruction::Const4 { dest: 0, value: 0 },
            Instruction::AddInt { dest: 2, a: 0, b: 1 },
            Instruction::IfEqz { a: 2, offset: -3 },
            Instruction::ReturnVoid,
        ],
    );
    let mapping = map(&code, &[]).unwrap();
    assert_eq!(mapping.insns[3].successors, vec![1, 4]);
    let live = live_sets(&mapping.insns).unwrap();
    assert_eq!(live.live_in[3], set(&[1, 2]));
    assert_eq!(live.live_out[2], set(&[1, 2]));
    assert_eq!(live.live_in[1], set(&[1]));
}

#[test]
fn a_wide_definition_defines_both_words_and_a_wide_use_needs_both() {
    let code = code(
        6,
        vec![
            Instruction::ConstWide { dest: 0, value: 7 },
            Instruction::ConstWide { dest: 2, value: 9 },
            Instruction::AddLong { dest: 4, a: 0, b: 2 },
            Instruction::ReturnWide { src: 4 },
        ],
    );
    let mapping = map(&code, &[]).unwrap();
    assert_eq!(mapping.insns[0].def, set(&[0, 1]));
    assert_eq!(mapping.insns[0].wide_pairs, vec![(0, 1)]);
    assert_eq!(mapping.insns[2].def, set(&[4, 5]));
    assert_eq!(mapping.insns[2].use_, set(&[0, 1, 2, 3]));
    assert_eq!(mapping.insns[2].wide_pairs, vec![(4, 5), (0, 1), (2, 3)]);
    let live = live_sets(&mapping.insns).unwrap();
    assert_eq!(live.live_in[3], set(&[4, 5]));
    assert_eq!(live.live_in[2], set(&[0, 1, 2, 3]));
    assert_eq!(live.live_in[1], set(&[0, 1]));
}

#[test]
fn a_destination_register_read_by_its_own_instruction_is_not_a_use_except_for_2addr_and_check_cast() {
    let code = code(
        2,
        vec![
            Instruction::AddInt { dest: 0, a: 0, b: 1 },
            Instruction::AddInt2Addr { dest_a: 0, b: 1 },
            Instruction::Return { src: 0 },
        ],
    );
    let mapping = map(&code, &[]).unwrap();
    assert_eq!(mapping.insns[0].use_, set(&[1]));
    assert_eq!(mapping.insns[1].use_, set(&[0, 1]));
}

#[test]
fn every_instruction_in_a_try_range_reaches_its_handlers() {
    // 0: const/4 v0  1: throw v0  2: move-exception v1  3: return-void; try covers 0..2 -> handler 2.
    let mut item = code(
        2,
        vec![
            Instruction::Const4 { dest: 0, value: 1 },
            Instruction::Throw { exception: 0 },
            Instruction::MoveException { dest: 1 },
            Instruction::ReturnVoid,
        ],
    );
    item.set_exception_handlers(
        vec![TryItem { start_addr: 0, insn_count: 2, handler_idx: 0 }],
        vec![CatchHandler { typed_catches: Vec::new(), catch_all_addr: Some(2) }],
    )
    .unwrap();
    let mapping = map(&item, &[]).unwrap();
    assert_eq!(mapping.insns[0].successors, vec![1, 2]);
    assert_eq!(mapping.insns[1].successors, vec![2]);
    assert_eq!(mapping.insns[2].successors, vec![3]);
}

#[test]
fn a_packed_switch_reaches_its_fallthrough_and_cases_and_a_payload_has_no_successors() {
    let payload = PackedSwitchData { first_key: 0, targets: vec![4] };
    let code = code(
        1,
        vec![
            Instruction::PackedSwitch { test: 0, payload_offset: 5 },
            Instruction::ReturnVoid,
            Instruction::ReturnVoid,
            Instruction::PackedSwitchPayload(Box::new(payload)),
        ],
    );
    // Offsets: switch 0 (3 units), return 3, return 4, payload 5; the case target 0 + 4 is instruction 2.
    let mapping = map(&code, &[]).unwrap();
    assert_eq!(mapping.insns[0].successors, vec![1, 2]);
    assert!(mapping.insns[3].successors.is_empty());
}

#[test]
fn a_branch_to_no_instruction_reports_kotlin_s_message() {
    let code = code(1, vec![Instruction::Goto { offset: 5 }, Instruction::ReturnVoid]);
    assert_eq!(map(&code, &[]).unwrap_err(), "No instruction at code-unit offset 5");
    let code = code_with_switch_to_non_payload();
    assert_eq!(map(&code, &[]).unwrap_err(), "Switch at index 0 targets return-void, not a switch payload");
}

fn code_with_switch_to_non_payload() -> CodeItem {
    code(
        1,
        vec![Instruction::PackedSwitch { test: 0, payload_offset: 3 }, Instruction::ReturnVoid],
    )
}

#[test]
fn invoke_arguments_of_long_and_double_parameters_are_wide_uses() {
    let item = code(
        6,
        vec![
            Instruction::InvokeStatic { method: MethodIdx(0), args: RegList::from([0, 1, 2]) },
            Instruction::ReturnVoid,
        ],
    );
    let mapping = map(&item, &["I", "J"]).unwrap();
    assert_eq!(mapping.insns[0].use_, set(&[0, 1, 2]));
    assert_eq!(mapping.insns[0].wide_pairs, vec![(1, 2)]);

    let item = code(
        6,
        vec![
            Instruction::InvokeVirtual { method: MethodIdx(0), args: RegList::from([5, 0, 1]) },
            Instruction::ReturnVoid,
        ],
    );
    let body = Body::new(&item).unwrap();
    assert_eq!(wide_value_starts(&body, &Stub(vec!["J".to_string()]), 0), vec![0]);
    assert!(wide_value_starts(&body, &Stub(vec!["I".to_string()]), 0).is_empty());
}

#[test]
fn filled_new_array_of_long_takes_every_other_register_as_wide() {
    let item = code(
        6,
        vec![
            Instruction::FilledNewArray { type_: TypeIdx(0), args: RegList::from([0, 1, 2, 3]) },
            Instruction::ReturnVoid,
        ],
    );
    let body = Body::new(&item).unwrap();
    assert_eq!(wide_value_starts(&body, &Stub(Vec::new()), 0), vec![0, 2]);
}

#[test]
fn an_odex_range_instruction_is_reframed_under_the_api20_table() {
    // 0xf1 is `return-void-barrier` to dexlib2 (one unit); 0xf2 00 is `iget-quick v0, v0` with a field offset.
    let item = code(
        2,
        vec![
            Instruction::Raw { code_units: vec![0x00f1_u16].into_boxed_slice() },
            Instruction::Raw { code_units: vec![0x00f2_u16, 0x0004_u16].into_boxed_slice() },
            Instruction::ReturnVoid,
        ],
    );
    let body = Body::new(&item).expect("API-20 view");
    assert_eq!(body.len(), 3);
    assert_eq!(body.name(0), "RETURN_VOID_BARRIER");
    assert_eq!(body.name(1), "IGET_QUICK");
    assert_eq!(body.registers_of(1), vec![0, 0]);
    assert_eq!(body.offsets(), &[0, 1, 3]);
}

#[test]
fn scratch_safety_respects_liveness_exclusions_and_the_method_end() {
    let code = code(
        20,
        vec![
            Instruction::Const4 { dest: 3, value: 0 },
            Instruction::Return { src: 3 },
        ],
    );
    let mapping = map(&code, &[]).unwrap();
    let result = analyze(20, &mapping.insns, |index| mapping.formats[index].to_string(), &[5]).unwrap();
    let at = result.safe_at(1).unwrap();
    assert_eq!(at.live_in, set(&[3]));
    assert!(!at.safe_registers_4bit.contains(&3));
    assert!(!at.safe_registers_4bit.contains(&5));
    assert!(at.safe_registers_4bit.contains(&4));
    assert_eq!(at.safe_registers_4bit.iter().max(), Some(&15));
    assert_eq!(at.safe_registers_8bit.iter().max(), Some(&19));
    assert!(!at.safe_wide_pairs.contains(&(2, 3)) && !at.safe_wide_pairs.contains(&(3, 4)));
    assert!(at.safe_wide_pairs.contains(&(6, 7)) && !at.safe_wide_pairs.contains(&(4, 5)));
    assert_eq!(at.format_check.format, "Format11x");
    assert_eq!(at.format_check.bit_class, "8bit");
    assert_eq!(at.format_check.register_bits(), Some(8));

    let end = result.safe_at(2).unwrap();
    assert!(end.live_in.is_empty());
    assert_eq!(end.format_check.format, "noirrelevant");
    assert_eq!(end.format_check.bit_class, "unknown");
    assert!(end.safe_registers_4bit.contains(&3) && !end.safe_registers_4bit.contains(&5));
    assert_eq!(result.safe_at(3).unwrap_err(), "Insertion index 3 is outside 0..2");
}

#[test]
fn a_successor_outside_the_method_is_rejected() {
    let insns = vec![SoundInsn { successors: vec![5], ..SoundInsn::default() }];
    assert_eq!(live_sets(&insns).unwrap_err(), "Successor 5 from instruction 0 is outside 0..1");
}

#[test]
fn format_classes_follow_the_kotlin_table() {
    assert_eq!(classify_format("Format12x"), "4bit");
    assert_eq!(classify_format("Format35c"), "4bit");
    assert_eq!(classify_format("Format21c"), "8bit");
    assert_eq!(classify_format("Format11x"), "8bit");
    assert_eq!(classify_format("Format3rc"), "range");
    assert_eq!(classify_format("Format4rcc"), "unknown");
    assert_eq!(classify_format("Format10x"), "unknown");
}

#[test]
fn sound_result_json_uses_sorted_sets_and_indexed_maps() {
    let code = code(3, vec![Instruction::Const4 { dest: 0, value: 1 }, Instruction::Return { src: 0 }]);
    let mapping = map(&code, &[]).unwrap();
    let result = analyze(3, &mapping.insns, |index| mapping.formats[index].to_string(), &[]).unwrap();
    let json = result.to_json();
    assert_eq!(json["live_in"]["1"], serde_json::json!([0]));
    assert_eq!(json["safe_wide_pairs"][0], serde_json::json!([[0, 1], [1, 2]]));
    assert_eq!(json["format_checks"][1]["bit_class"], "8bit");
}
