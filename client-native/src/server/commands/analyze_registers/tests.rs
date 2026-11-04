use serde_json::json;

use super::legacy::{format_constant, format_signed_hex, parse_integer_literal};
use super::provider::{ProviderInsn, emulate};
use super::{parse_list, parse_token};

#[test]
fn integer_literals_follow_the_kotlin_parser() {
    assert_eq!(parse_integer_literal("0x10"), Some(16));
    assert_eq!(parse_integer_literal("-0X10"), Some(-16));
    assert_eq!(parse_integer_literal("+7"), Some(7));
    assert_eq!(parse_integer_literal("0x"), None);
    assert_eq!(parse_integer_literal("-"), None);
    assert_eq!(parse_integer_literal("abc"), None);
    assert_eq!(parse_integer_literal("9223372036854775807"), Some(i64::MAX));
    assert_eq!(parse_integer_literal("9223372036854775808"), None);
    assert_eq!(parse_integer_literal("-0x8000000000000000"), Some(i64::MIN));
    assert_eq!(parse_integer_literal("-0x8000000000000001"), None);
    assert_eq!(parse_integer_literal(&format!("0x{}", "f".repeat(70))), None);
}

#[test]
fn constants_pick_the_narrowest_encoding() {
    assert_eq!(format_constant(0, 7, false), "const/4 v0, 0x7");
    assert_eq!(format_constant(0, -9, false), "const/16 v0, -0x9");
    assert_eq!(format_constant(16, 1, false), "const/16 v16, 0x1");
    assert_eq!(format_constant(300, 1, false), "const v300, 0x1");
    assert_eq!(format_constant(3, 0x1_0000_0000, true), "const-wide v3, 0x100000000");
    assert_eq!(format_signed_hex(i64::MIN), "-0x8000000000000000");
}

#[test]
fn register_tokens_follow_the_daemon_rules() {
    assert_eq!(parse_token("v12", "x", false).unwrap(), 12);
    assert_eq!(parse_token("12", "x", true).unwrap(), 12);
    assert!(parse_token("12", "x", false).is_err());
    assert!(parse_token("v", "x", true).is_err());
    assert!(parse_token("v2147483648", "x", true).unwrap_err().message.contains("out of range"));
    let list = parse_list(&[json!("v1, 2"), json!(3)], "exclude_registers", true).unwrap();
    assert_eq!(list, vec![1, 2, 3]);
    assert!(parse_list(&[json!(1.5)], "exclude_registers", true).is_err());
}

fn insn(registers: &[u32], write: Option<u32>) -> ProviderInsn {
    ProviderInsn {
        is_return_or_throw: false,
        is_switch: false,
        is_goto: false,
        is_conditional: false,
        branch_offset: 0,
        code_units: 1,
        registers_used: registers.to_vec(),
        write_register: write,
        is_payload: false,
    }
}

#[test]
fn provider_collects_written_then_free_registers() {
    let mut ret = insn(&[], None);
    ret.is_return_or_throw = true;
    let insns = vec![insn(&[0], Some(0)), insn(&[1, 2], Some(2)), ret];
    let result = emulate(5, &insns, 0, 2, &[], "m").unwrap().to_json();
    assert_eq!(result["constructor"]["candidate_queue"], json!([0, 2]));
    assert_eq!(result["status"], json!("SUCCESS"));
    // Asking for three exhausts the two-entry queue only after the scan runs to the return.
    let result = emulate(5, &insns, 0, 3, &[], "m").unwrap().to_json();
    assert_eq!(result["constructor"]["candidate_queue"], json!([0, 2, 3, 4]));
}

#[test]
fn provider_reports_a_branch_at_instruction_zero() {
    let mut goto = insn(&[], None);
    goto.is_goto = true;
    let result = emulate(2, &[goto], 0, 1, &[], "m").unwrap().to_json();
    assert_eq!(result["status"], json!("CONSTRUCTOR_FAILED"));
    assert_eq!(result["constructor"]["exception"]["message"], json!("Invalid index: 0"));
}
