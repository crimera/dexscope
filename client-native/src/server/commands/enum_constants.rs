//! `enum` (`inspect_enum`): the constants of an enum class, by ordinal.
//!
//! Ports `EnumInspection.kt` and `dispatchEnum`. Names and ordinals come from the arguments of the
//! enum constructor calls in `<clinit>`, not from field names, so obfuscated enums resolve. The
//! walk is linear over the initializer's instructions with a tiny register-value model, exactly as
//! `EnumConstantIndex.constants` does; only the requested class's `<clinit>` is decoded.
//!
//! Forwarded to the JVM daemon: a `<clinit>` whose bytecode holds an opcode the API-20 table decodes
//! differently from reseam, and a class or body that fails to decode.

use std::collections::HashMap;

use reseam_dex::{AccessFlags, DexFile, EncodedField};
use serde_json::{Value, json};

use super::cfg::Body;
use super::disasm::internal_error;
use super::opcodes::ReferenceKind;
use super::trace_arg::{class_descriptor_argument, decode_slot, kotlin_is_whitespace, method_name, method_slots};
use crate::server::Ctx;
use crate::server::apk::ClassRef;
use crate::server::wire::{Args, CommandResult, DispatchResult, Failure, safe_message};

const ENUM_DESCRIPTOR: &str = "Ljava/lang/Enum;";

/// `enum`.
pub fn enum_constants(ctx: &Ctx, args: &Args) -> CommandResult {
    let apk = args.required_string(&["apk"])?;
    let descriptor = class_descriptor_argument(args)?;
    if !is_class_descriptor(&descriptor) {
        return Err(invalid("class must be a class descriptor."));
    }
    let loaded = ctx.repo.load(&apk)?;
    let class = match loaded.find_classes(&descriptor) {
        [] => {
            return Err(Failure::new(
                "CLASS_NOT_FOUND",
                format!("Class '{descriptor}' was not found in APK '{apk}'."),
                "Use search-classes to find the exact class descriptor.",
            ));
        }
        [class] => *class,
        _ => {
            return Err(Failure::new(
                "CLASS_AMBIGUOUS",
                format!("Class '{descriptor}' appears in multiple DEX entries."),
                "Use an APK with one definition for the requested class.",
            ));
        }
    };
    let dex = loaded.dex(class);
    let superclass = dex.classes().header(class.index).superclass.map(|ty| dex.type_descriptor(ty).into_owned());
    if superclass.as_deref() != Some(ENUM_DESCRIPTOR) {
        return Err(Failure::new(
            "NOT_ENUM",
            format!("Class '{descriptor}' does not directly extend java.lang.Enum."),
            "Provide an enum class descriptor.",
        ));
    }

    let constants = constants(dex, class, &descriptor)?;
    if constants.is_empty() {
        return Err(Failure::new(
            "ENUM_CONSTANTS_NOT_FOUND",
            format!("No enum constants could be resolved from '{descriptor}' initialization."),
            "Use an APK that retains enum names, ordinals, and static constant assignments in <clinit>.",
        ));
    }
    let structured = json!({
        "class": descriptor,
        "constants": constants
            .iter()
            .map(|constant| json!({"ordinal": constant.ordinal, "name": constant.name, "field": constant.field}))
            .collect::<Vec<Value>>(),
    });
    let compact = constants
        .iter()
        .map(|constant| format!("{}\t{}\t{}", constant.ordinal, constant.name, constant.field))
        .collect::<Vec<_>>()
        .join("\n");
    let compact = if compact.is_empty() { "NO_CONSTANTS".to_string() } else { compact };
    Ok(DispatchResult::new(structured, compact))
}

fn is_class_descriptor(value: &str) -> bool {
    value.starts_with('L') && value.ends_with(';') && value.chars().count() > 2 && !value.chars().any(kotlin_is_whitespace)
}

fn invalid(message: &str) -> Failure {
    Failure::new(
        "INVALID_ARGUMENT",
        message,
        "Provide an APK path and class descriptor such as Lcom/example/Mode;.",
    )
}

#[derive(Clone)]
pub(super) struct EnumConstant {
    pub ordinal: i32,
    pub name: String,
    pub field: String,
}

#[derive(Clone)]
struct Data {
    ordinal: i32,
    name: String,
}

#[derive(Clone)]
enum Tracked {
    Str(String),
    Int(i32),
    /// An instance of the enum class, keyed into the `objects` table.
    Object(usize),
}

/// The class's fields, static then instance, without decoding any method.
fn class_fields(dex: &DexFile, class: ClassRef) -> Result<Vec<EncodedField>, Failure> {
    if let Some(resident) = dex.classes().resident(class.index) {
        return Ok(resident.class_data.as_deref().map_or_else(Vec::new, |data| {
            data.static_fields.iter().chain(&data.instance_fields).cloned().collect()
        }));
    }
    let skeleton = dex.class_skeleton(class.index).map_err(|error| {
        // Uncaught in the JVM: dexlib2 throws while listing the class's fields.
        internal_error(&format!("Could not read DEX class data: {}", safe_message(&error.to_string())))
    })?;
    Ok(skeleton.map_or_else(Vec::new, |skeleton| {
        skeleton.static_fields.into_iter().chain(skeleton.instance_fields).collect()
    }))
}

/// `EnumConstantIndex.constants(classDef)` for a class that directly extends `java.lang.Enum`.
pub(super) fn constants(dex: &DexFile, class: ClassRef, descriptor: &str) -> Result<Vec<EnumConstant>, Failure> {
    let static_enum_fields: Vec<String> = class_fields(dex, class)?
        .into_iter()
        .filter_map(|field| {
            let id = dex.field_id(field.field);
            (dex.type_descriptor(id.type_) == descriptor && field.access_flags.bits() & AccessFlags::STATIC.bits() != 0)
                .then(|| dex.strings().get(id.name).into_owned())
        })
        .collect();
    if static_enum_fields.is_empty() {
        return Ok(Vec::new());
    }

    let slots = method_slots(dex, class)?;
    let mut initializers = slots.iter().filter(|slot| method_name(dex, slot.method) == "<clinit>");
    let (Some(slot), None) = (initializers.next(), initializers.next()) else {
        return Ok(Vec::new());
    };
    let encoded = decode_slot(dex, class, slot)?;
    let Some(code) = encoded.code else {
        return Ok(Vec::new());
    };
    let body = Body::new(&code)?;

    let mut values: HashMap<u32, Tracked> = HashMap::new();
    let mut objects: HashMap<usize, Data> = HashMap::new();
    let mut assigned: Vec<(String, Data)> = Vec::new();
    let mut next_object_id = 0usize;
    let mut pending_factory: Option<Data> = None;

    for index in 0..body.len() {
        let name = body.name(index);
        let info = body.info(index);
        let instruction = body.instruction(index);
        let operands = body.registers_of(index);
        let destination = if name.starts_with("NEW_INSTANCE")
            || name.starts_with("CONST")
            || name.starts_with("SGET")
            || name.starts_with("MOVE")
        {
            operands.first().copied()
        } else {
            None
        };
        let factory = pending_factory.take();
        let copied = if name.starts_with("MOVE") && body.is_two_register(index) {
            values.get(&operands[1]).cloned()
        } else if name == "MOVE_RESULT_OBJECT" {
            factory.map(|data| {
                let id = next_object_id;
                next_object_id += 1;
                objects.insert(id, data);
                Tracked::Object(id)
            })
        } else {
            None
        };
        if let Some(destination) = destination {
            values.remove(&destination);
            if body.sets_wide_register(index) {
                values.remove(&(destination + 1));
            }
            if let Some(copied) = copied {
                values.insert(destination, copied);
            }
        }

        if let Some(destination) = destination {
            if name == "NEW_INSTANCE" {
                let ty = body.type_ref(index).map(|ty| dex.type_descriptor(ty));
                if ty.as_deref() == Some(descriptor) {
                    let id = next_object_id;
                    next_object_id += 1;
                    values.insert(destination, Tracked::Object(id));
                }
            } else if name == "CONST_STRING" || name == "CONST_STRING_JUMBO" {
                if let Some(string) = instruction.string_ref() {
                    values.insert(destination, Tracked::Str(dex.strings().get(string).into_owned()));
                }
            } else if name.starts_with("CONST") && is_narrow_literal(name) {
                if let Some(literal) = instruction.literal() {
                    values.insert(destination, Tracked::Int(literal as i32));
                }
            }
            // `sget` of an enum field only matters as a value that is none of the above.
        }

        if info.reference == ReferenceKind::Method && name.starts_with("INVOKE") {
            if let Some(method) = body.method_ref(index) {
                let id = dex.method_id(method);
                let parameters: Vec<String> = dex
                    .proto(id.proto)
                    .parameters
                    .iter()
                    .map(|ty| dex.type_descriptor(*ty).into_owned())
                    .collect();
                let arguments = invoke_argument_starts(name, &operands, &parameters);
                let is_constructor = dex.strings().get(id.name) == "<init>"
                    && parameters.len() >= 2
                    && parameters[0] == "Ljava/lang/String;"
                    && parameters[1] == "I";
                if is_constructor && arguments.len() >= 3 {
                    let receiver = match values.get(&arguments[0]) {
                        Some(Tracked::Object(id)) => Some(*id),
                        _ => None,
                    };
                    let constant_name = match values.get(&arguments[1]) {
                        Some(Tracked::Str(value)) => Some(value.clone()),
                        _ => None,
                    };
                    let ordinal = match values.get(&arguments[2]) {
                        Some(Tracked::Int(value)) => Some(*value),
                        _ => None,
                    };
                    if let (Some(receiver), Some(name), Some(ordinal)) = (receiver, constant_name, ordinal) {
                        objects.insert(receiver, Data { ordinal, name });
                    }
                } else if dex.type_descriptor(dex.proto(id.proto).return_type) == descriptor
                    && name.starts_with("INVOKE_STATIC")
                {
                    pending_factory = factory_constant(&parameters, &arguments, &values);
                }
            }
        }

        if name.starts_with("SPUT") && !operands.is_empty() && info.reference == ReferenceKind::Field {
            if let Some(field) = body.field_ref(index) {
                let id = dex.field_id(field);
                let field_name = dex.strings().get(id.name);
                let data = match values.get(&operands[0]) {
                    Some(Tracked::Object(object)) => objects.get(object),
                    _ => None,
                };
                if let Some(data) = data
                    && dex.type_descriptor(id.class) == descriptor
                    && dex.type_descriptor(id.type_) == descriptor
                    && static_enum_fields.iter().any(|candidate| candidate == &field_name)
                {
                    let field_name = field_name.into_owned();
                    match assigned.iter_mut().find(|(existing, _)| *existing == field_name) {
                        Some(slot) => slot.1 = data.clone(),
                        None => assigned.push((field_name, data.clone())),
                    }
                }
            }
        }
    }

    let mut result: Vec<EnumConstant> = assigned
        .into_iter()
        .filter(|(_, data)| data.ordinal >= 0)
        .map(|(field, data)| EnumConstant { ordinal: data.ordinal, name: data.name, field })
        .collect();
    result.sort_by_key(|constant| constant.ordinal);
    Ok(result)
}

/// Whether an opcode's dexlib2 instruction implements `NarrowLiteralInstruction`: formats 11n, 21s,
/// 31i, and 21ih. That includes `const-wide/16` and `const-wide/32`, which share formats 21s and 31i.
pub(super) fn is_narrow_literal(name: &str) -> bool {
    matches!(name, "CONST_4" | "CONST_16" | "CONST" | "CONST_HIGH16" | "CONST_WIDE_16" | "CONST_WIDE_32")
}

/// `factoryConstant`: a static factory that takes the enum's name and ordinal as `String`, then `int`.
fn factory_constant(parameters: &[String], arguments: &[u32], values: &HashMap<u32, Tracked>) -> Option<Data> {
    let name_index = parameters.iter().position(|ty| ty == "Ljava/lang/String;")?;
    let ordinal_index = parameters.iter().enumerate().find(|(index, ty)| *index > name_index && *ty == "I")?.0;
    let name = match arguments.get(name_index).and_then(|register| values.get(register)) {
        Some(Tracked::Str(value)) => value.clone(),
        _ => return None,
    };
    let ordinal = match arguments.get(ordinal_index).and_then(|register| values.get(register)) {
        Some(Tracked::Int(value)) => *value,
        _ => return None,
    };
    Some(Data { ordinal, name })
}

/// `invokeArgumentStarts`: the first register of the receiver and of each argument. A missing
/// register is skipped, not padded, as in Kotlin.
pub(super) fn invoke_argument_starts(name: &str, registers: &[u32], parameters: &[String]) -> Vec<u32> {
    let is_static = name.starts_with("INVOKE_STATIC");
    let mut cursor = if is_static { 0 } else { 1 };
    let mut result = Vec::with_capacity(parameters.len() + 1);
    if !is_static && let Some(receiver) = registers.first() {
        result.push(*receiver);
    }
    for parameter in parameters {
        if let Some(register) = registers.get(cursor) {
            result.push(*register);
        }
        cursor += if parameter == "J" || parameter == "D" { 2 } else { 1 };
    }
    result
}
