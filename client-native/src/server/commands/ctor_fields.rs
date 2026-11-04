//! `ctor_fields`: which constructor parameters initialize which fields.
//!
//! Ports `ConstructorFields.kt` and `dispatchConstructorFields`. For every `iput*` into a field of
//! the class itself, the receiver register must trace back to the constructor's `this`, and the value
//! register's reaching definitions name the parameters it came from. Kotlin runs a full `trace` per
//! register; here each constructor's graph is built once, on the first `iput` that needs it, and
//! shared by its traces (a constructor without such an `iput` never builds one, as in Kotlin).

use reseam_dex::DexFile;
use serde_json::{Value, json};

use super::cfg::Body;
use super::opcodes::ReferenceKind;
use super::trace_arg::{
    Facts, Prepared, canonical_signature, check_register, class_descriptor_argument, decode_slot, is_wide_type,
    method_name, method_slots, prepare, reaching,
};
use crate::server::Ctx;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, trim_trailing_newline};

/// `ctor_fields`.
pub fn ctor_fields(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let descriptor = class_descriptor_argument(args)?;
    if !descriptor.starts_with('L') || !descriptor.ends_with(';') {
        return Err(Failure::new("INVALID_ARGUMENT", "class must be a class descriptor.", "Use Lpackage/Class; syntax."));
    }
    let loaded = ctx.repo.load(&apk)?;
    let class = match loaded.find_classes(&descriptor) {
        [] => {
            return Err(Failure::new(
                "CLASS_NOT_FOUND",
                format!("Class '{descriptor}' was not found."),
                "Use an exact class descriptor.",
            ));
        }
        [class] => *class,
        _ => {
            return Err(Failure::new(
                "CLASS_AMBIGUOUS",
                format!("Class '{descriptor}' has multiple definitions."),
                "Use an APK with one definition.",
            ));
        }
    };
    let dex = loaded.dex(class);

    // `<init>` methods that have code, sorted by canonical signature (stable, UTF-16 order).
    let mut constructors = Vec::new();
    for slot in method_slots(dex, class)? {
        if method_name(dex, slot.method) != "<init>" {
            continue;
        }
        let encoded = decode_slot(dex, class, &slot)?;
        if let Some(code) = encoded.code {
            constructors.push((canonical_signature(dex, slot.method), slot, code));
        }
    }
    constructors.sort_by(|left, right| left.0.encode_utf16().cmp(right.0.encode_utf16()));
    if constructors.is_empty() {
        return Err(Failure::new(
            "CONSTRUCTORS_NOT_FOUND",
            format!("No concrete constructors were found in '{descriptor}'."),
            "Choose a class with constructor bytecode.",
        ));
    }

    let mut mapped = Vec::with_capacity(constructors.len());
    for (_, slot, code) in &constructors {
        let facts = Facts::of(dex, slot, code);
        let body = Body::new(code)?;
        mapped.push(map_constructor(dex, &descriptor, &facts, &body)?);
    }
    Ok(DispatchResult::new(structured(&descriptor, &mapped), compact(&descriptor, &mapped)))
}

struct Parameter {
    index: usize,
    alias: String,
    register: i64,
    width: i64,
    descriptor: String,
    fields: Vec<String>,
}

struct Constructor {
    signature: String,
    parameters: Vec<Parameter>,
}

struct Layout {
    index: usize,
    alias: i64,
    register: i64,
    width: i64,
    descriptor: String,
}

/// `mapConstructor`.
fn map_constructor(dex: &DexFile, class_descriptor: &str, facts: &Facts, body: &Body) -> Result<Constructor, Failure> {
    let first_parameter_register = i64::from(facts.register_count) - i64::from(facts.parameter_registers());
    let mut register = first_parameter_register + i64::from(!facts.is_static);
    let mut alias = i64::from(!facts.is_static);
    let mut layouts = Vec::with_capacity(facts.parameters.len());
    for (index, descriptor) in facts.parameters.iter().enumerate() {
        let width = if is_wide_type(descriptor) { 2 } else { 1 };
        layouts.push(Layout { index, alias, register, width, descriptor: descriptor.clone() });
        register += width;
        alias += width;
    }

    let mut fields_by_parameter: Vec<Vec<String>> = vec![Vec::new(); layouts.len()];
    let mut prepared: Option<Prepared> = None;
    for index in 0..body.len() {
        if !body.name(index).starts_with("IPUT") || !body.is_two_register(index) {
            continue;
        }
        let info = body.info(index);
        if info.reference != ReferenceKind::Field {
            continue;
        }
        let Some(field) = body.instruction(index).field_ref() else {
            continue;
        };
        let id = dex.field_id(field);
        if dex.type_descriptor(id.class) != class_descriptor {
            continue;
        }
        let registers = body.registers_of(index);
        let (value_register, object_register) = (registers[0], registers[1]);

        check_register(facts, object_register as i32)?;
        if prepared.is_none() {
            prepared = Some(prepare(body, dex, class_descriptor, facts)?);
        }
        let prepared = prepared.as_ref().unwrap_or_else(|| unreachable!("prepared above"));
        let object_origins = reaching(prepared, dex, facts, index, object_register).definitions;
        if !object_origins.iter().any(|origin| origin.source_kind == "parameter" && origin.parameter_index == Some(-1)) {
            continue;
        }

        check_register(facts, value_register as i32)?;
        let value_origins = reaching(prepared, dex, facts, index, value_register).definitions;
        let mut parameter_indices: Vec<i64> = Vec::new();
        for origin in &value_origins {
            if let Some(parameter) = origin.parameter_index
                && parameter >= 0
                && (parameter as usize) < layouts.len()
                && !parameter_indices.contains(&parameter)
            {
                parameter_indices.push(parameter);
            }
        }
        let field_text = format!("{}:{}", dex.strings().get(id.name), dex.type_descriptor(id.type_));
        for parameter in parameter_indices {
            let list = &mut fields_by_parameter[parameter as usize];
            if !list.contains(&field_text) {
                list.push(field_text.clone());
            }
        }
    }

    let parameters = layouts
        .into_iter()
        .map(|layout| {
            let alias_end = layout.alias + layout.width - 1;
            let alias = if layout.width == 1 {
                format!("p{}", layout.alias)
            } else {
                format!("p{}..p{alias_end}", layout.alias)
            };
            let mut fields = std::mem::take(&mut fields_by_parameter[layout.index]);
            fields.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
            Parameter {
                index: layout.index,
                alias,
                register: layout.register,
                width: layout.width,
                descriptor: layout.descriptor,
                fields,
            }
        })
        .collect();
    Ok(Constructor { signature: facts.signature.clone(), parameters })
}

/// `Result.toMap()`.
fn structured(class_descriptor: &str, constructors: &[Constructor]) -> Value {
    let constructors: Vec<Value> = constructors
        .iter()
        .map(|constructor| {
            let parameters: Vec<Value> = constructor
                .parameters
                .iter()
                .map(|parameter| {
                    json!({
                        "index": parameter.index,
                        "alias": parameter.alias,
                        "register": parameter.register,
                        "width": parameter.width,
                        "descriptor": parameter.descriptor,
                        "fields": parameter.fields,
                    })
                })
                .collect();
            json!({"signature": constructor.signature, "parameters": parameters})
        })
        .collect();
    json!({"class": class_descriptor, "constructors": constructors})
}

/// The compact rendering from `dispatchConstructorFields`.
fn compact(class_descriptor: &str, constructors: &[Constructor]) -> String {
    let mut out = String::new();
    for (index, constructor) in constructors.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        out.push_str(&format!("# constructor {class_descriptor}->{}\n", constructor.signature));
        for parameter in &constructor.parameters {
            let fields = if parameter.fields.is_empty() {
                "<unmapped>".to_string()
            } else {
                parameter.fields.join(", ")
            };
            out.push_str(&format!("{}:{} -> {fields}\n", parameter.alias, parameter.descriptor));
        }
    }
    trim_trailing_newline(out)
}
