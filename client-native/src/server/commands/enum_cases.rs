//! `EnumCaseResolver` of `EnumInspection.kt`: the enum constant name of each case of a switch, for
//! `inspect_method --enum-cases`.
//!
//! The switch register is traced back through `move`s to either `Enum.ordinal()` (a direct ordinal
//! switch, or a trivial helper that returns one) or a read of a javac `$SwitchMap$...` array, whose
//! `<clinit>` is walked to pair each case value with the enum constant it maps. Constant names come
//! from [`enum_constants`](super::enum_constants), the same constructor-argument walk the `enum`
//! command uses, so obfuscated enums resolve. Every class and method is looked up across the whole APK
//! and must be defined exactly once, as `classesByType[...].singleOrNull()` requires.

use std::collections::HashMap;

use reseam_dex::DexFile;

use super::cfg::sets_register;
use super::disasm::{Insn, Literal, MethodEntry, Regs, class_methods, decode_lenient};
use super::enum_constants::{EnumConstant, constants as enum_constants_of, invoke_argument_starts, is_narrow_literal};
use super::opcodes::{Format, ReferenceKind};
use crate::server::apk::{ClassRef, LoadedApk};
use crate::server::wire::Failure;

const ENUM_DESCRIPTOR: &str = "Ljava/lang/Enum;";
const MAX_ORIGIN_DEPTH: u32 = 8;

/// A field reference by name, as `FieldReference` identifies it.
#[derive(Clone, PartialEq, Eq)]
struct FieldKey {
    class: String,
    name: String,
    ty: String,
}

impl FieldKey {
    fn text(&self) -> String {
        format!("{}->{}:{}", self.class, self.name, self.ty)
    }
}

/// A method reference by name, as `MethodReference` identifies it.
struct MethodKey {
    class: String,
    name: String,
    parameters: Vec<String>,
    return_type: String,
}

enum Origin {
    EnumOrdinal(String),
    SwitchMap(FieldKey),
}

#[derive(Clone)]
enum MapValue {
    Array(usize),
    Int(i32),
    EnumField(EnumConstant),
    EnumOrdinal(EnumConstant),
}

/// The method being traced: its DEX, its pool entry, and the facts the register model needs.
#[derive(Clone, Copy)]
struct Subject<'a> {
    dex: &'a DexFile,
    entry: &'a MethodEntry,
    register_count: i64,
}

pub(crate) struct Resolver<'l> {
    loaded: &'l LoadedApk,
    constants: HashMap<String, Vec<EnumConstant>>,
    switch_maps: HashMap<String, Vec<(i32, String)>>,
}

/// `Regs` as `SoundCfgMapper.registersOf` lists them.
fn registers_of(insn: &Insn<'_>) -> Vec<u32> {
    match insn.regs {
        Regs::None => Vec::new(),
        Regs::List { regs, len } => regs[..usize::from(len)].iter().map(|register| u32::from(*register)).collect(),
        Regs::Range { start, count } => (start..start + count).collect(),
    }
}

fn is_two_register(insn: &Insn<'_>) -> bool {
    matches!(
        insn.info.format,
        Format::F12x | Format::F22b | Format::F22c | Format::F22cs | Format::F22s | Format::F22t | Format::F22x
            | Format::F23x | Format::F32x
    )
}

fn is_payload(insn: &Insn<'_>) -> bool {
    matches!(insn.info.format, Format::ArrayPayload | Format::PackedSwitchPayload | Format::SparseSwitchPayload)
}

fn defines(insn: &Insn<'_>, register: u32) -> bool {
    sets_register(insn.info.name) && registers_of(insn).first() == Some(&register)
}

fn previous_executable(ins: &[Insn<'_>], from: usize) -> Option<usize> {
    (0..from).rev().find(|index| !is_payload(&ins[*index]))
}

fn wide(descriptor: &str) -> bool {
    descriptor == "J" || descriptor == "D"
}

fn field_key(dex: &DexFile, index: u32) -> Option<FieldKey> {
    if index as usize >= dex.fields().len() {
        return None;
    }
    let id = dex.field_id(reseam_dex::FieldIdx(index));
    Some(FieldKey {
        class: dex.type_descriptor(id.class).into_owned(),
        name: dex.strings().get(id.name).into_owned(),
        ty: dex.type_descriptor(id.type_).into_owned(),
    })
}

fn method_key(dex: &DexFile, index: u32) -> Option<MethodKey> {
    if index as usize >= dex.methods().len() {
        return None;
    }
    let id = dex.method_id(reseam_dex::MethodIdx(index));
    let proto = dex.proto(id.proto);
    Some(MethodKey {
        class: dex.type_descriptor(id.class).into_owned(),
        name: dex.strings().get(id.name).into_owned(),
        parameters: proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect(),
        return_type: dex.type_descriptor(proto.return_type).into_owned(),
    })
}

/// The method an instruction's reference names, when that reference is a method.
fn method_reference(dex: &DexFile, insn: &Insn<'_>) -> Option<MethodKey> {
    let reference = insn.reference.filter(|reference| reference.kind == ReferenceKind::Method)?;
    method_key(dex, reference.index)
}

fn field_reference(dex: &DexFile, insn: &Insn<'_>) -> Option<FieldKey> {
    let reference = insn.reference.filter(|reference| reference.kind == ReferenceKind::Field)?;
    field_key(dex, reference.index)
}

fn type_reference(dex: &DexFile, insn: &Insn<'_>) -> Option<String> {
    let reference = insn.reference.filter(|reference| reference.kind == ReferenceKind::Type)?;
    ((reference.index as usize) < dex.types().len())
        .then(|| dex.type_descriptor(reseam_dex::TypeIdx(reference.index)).into_owned())
}

/// `invokeArgumentStarts` over the argument registers of `insn`.
fn argument_starts(insn: &Insn<'_>, reference: &MethodKey) -> Vec<u32> {
    invoke_argument_starts(insn.info.name, &registers_of(insn), &reference.parameters)
}

impl<'l> Resolver<'l> {
    pub(crate) fn new(loaded: &'l LoadedApk) -> Self {
        Self { loaded, constants: HashMap::new(), switch_maps: HashMap::new() }
    }

    /// `classesByType[descriptor]?.singleOrNull()`.
    fn single_class(&self, descriptor: &str) -> Option<ClassRef> {
        match self.loaded.find_classes(descriptor) {
            [class] => Some(*class),
            _ => None,
        }
    }

    fn is_enum(&self, descriptor: &str) -> bool {
        let Some(class) = self.single_class(descriptor) else { return false };
        let dex = self.loaded.dex(class);
        dex.classes().header(class.index).superclass.map(|ty| dex.type_descriptor(ty).into_owned()).as_deref()
            == Some(ENUM_DESCRIPTOR)
    }

    /// `EnumConstantIndex.constants(descriptor)`.
    fn constants(&mut self, descriptor: &str) -> Result<Vec<EnumConstant>, Failure> {
        if let Some(cached) = self.constants.get(descriptor) {
            return Ok(cached.clone());
        }
        let result = match self.single_class(descriptor) {
            Some(class) if self.is_enum(descriptor) => enum_constants_of(self.loaded.dex(class), class, descriptor)?,
            _ => Vec::new(),
        };
        self.constants.insert(descriptor.to_string(), result.clone());
        Ok(result)
    }

    /// `namesForSwitch`: case value to enum constant name, for the switch at `switch_index`.
    pub(crate) fn names_for_switch(
        &mut self,
        dex: &DexFile,
        entry: &MethodEntry,
        class: &str,
        ins: &[Insn<'_>],
        switch_index: usize,
    ) -> Result<Vec<(i32, String)>, Failure> {
        let register_count = self.register_count(dex, entry);
        let subject = Subject { dex, entry, register_count };
        let Some(switch) = ins.get(switch_index) else { return Ok(Vec::new()) };
        let Some(register) = registers_of(switch).first().copied() else { return Ok(Vec::new()) };
        if !matches!(switch.regs, Regs::List { len: 1, .. }) {
            return Ok(Vec::new());
        }
        match self.integer_origin(subject, class, ins, switch_index, register, 0)? {
            Some(Origin::EnumOrdinal(descriptor)) => {
                Ok(self.constants(&descriptor)?.into_iter().map(|constant| (constant.ordinal, constant.name)).collect())
            }
            Some(Origin::SwitchMap(field)) => self.switch_map_names(&field),
            None => Ok(Vec::new()),
        }
    }

    fn register_count(&self, dex: &DexFile, entry: &MethodEntry) -> i64 {
        dex.raw_buffer()
            .and_then(|buf| buf.get(entry.code_off as usize..entry.code_off as usize + 2))
            .map_or(0, |bytes| i64::from(u16::from_le_bytes([bytes[0], bytes[1]])))
    }

    fn integer_origin(
        &mut self,
        subject: Subject<'_>,
        class: &str,
        ins: &[Insn<'_>],
        before: usize,
        register: u32,
        depth: u32,
    ) -> Result<Option<Origin>, Failure> {
        if depth > MAX_ORIGIN_DEPTH {
            return Ok(None);
        }
        let dex = subject.dex;
        for index in (0..before).rev() {
            let insn = &ins[index];
            if !defines(insn, register) {
                continue;
            }
            let name = insn.info.name;
            if name.starts_with("MOVE") && is_two_register(insn) {
                let source = registers_of(insn)[1];
                return self.integer_origin(subject, class, ins, index, source, depth + 1);
            }
            if name == "MOVE_RESULT" {
                let Some(call_index) = previous_executable(ins, index) else { return Ok(None) };
                let call = &ins[call_index];
                let Some(reference) = method_reference(dex, call) else { return Ok(None) };
                if reference.name == "ordinal"
                    && reference.return_type == "I"
                    && reference.parameters.is_empty()
                    && !call.info.name.starts_with("INVOKE_STATIC")
                {
                    let Some(receiver) = registers_of(call).first().copied() else { return Ok(None) };
                    let enum_type = self.infer_type(subject, class, ins, call_index, receiver, depth + 1, &mut Vec::new());
                    return Ok(enum_type.filter(|ty| self.is_enum(ty)).map(Origin::EnumOrdinal));
                } else if reference.return_type == "I" {
                    let helper = self.ordinal_type_from_helper(&reference, depth + 1)?;
                    let mut input = None;
                    for argument in argument_starts(call, &reference) {
                        let found = self.infer_type(subject, class, ins, call_index, argument, depth + 1, &mut Vec::new());
                        if let Some(ty) = found
                            && self.is_enum(&ty)
                        {
                            input = Some(ty);
                            break;
                        }
                    }
                    return Ok(helper.or(input).map(Origin::EnumOrdinal));
                }
                return Ok(None);
            }
            if name.starts_with("AGET") && insn.info.format == Format::F23x {
                let array = registers_of(insn)[1];
                return Ok(static_field_for_register(dex, ins, index, array).map(Origin::SwitchMap));
            }
            return Ok(None);
        }
        Ok(None)
    }

    /// `ordinalTypeFromHelper`: the one enum type a trivial `int` helper calls `ordinal()` on.
    fn ordinal_type_from_helper(&mut self, reference: &MethodKey, depth: u32) -> Result<Option<String>, Failure> {
        if depth > MAX_ORIGIN_DEPTH || reference.return_type != "I" {
            return Ok(None);
        }
        let Some((helper_class, entry)) = self.method_for(reference)? else { return Ok(None) };
        if entry.code_off == 0 {
            return Ok(None);
        }
        let dex = self.loaded.dex(helper_class);
        let class = self.loaded.descriptor(helper_class);
        let ins = decode_lenient(dex, &class, &entry)?;
        let subject = Subject { dex, entry: &entry, register_count: self.register_count(dex, &entry) };
        let mut candidates: Vec<String> = Vec::new();
        for (index, insn) in ins.iter().enumerate() {
            let Some(call) = method_reference(dex, insn) else { continue };
            if call.name != "ordinal" || call.return_type != "I" {
                continue;
            }
            let Some(receiver) = argument_starts(insn, &call).first().copied() else { continue };
            if let Some(ty) = self.infer_type(subject, &class, &ins, index, receiver, depth + 1, &mut Vec::new())
                && self.is_enum(&ty)
                && !candidates.contains(&ty)
            {
                candidates.push(ty);
            }
        }
        Ok(if candidates.len() == 1 { candidates.pop() } else { None })
    }

    /// `methodFor`: the one method of the one class the reference names.
    fn method_for(&self, reference: &MethodKey) -> Result<Option<(ClassRef, MethodEntry)>, Failure> {
        let Some(class) = self.single_class(&reference.class) else { return Ok(None) };
        let dex = self.loaded.dex(class);
        let signature = format!("{}({}){}", reference.name, reference.parameters.concat(), reference.return_type);
        let mut found = None;
        for entry in class_methods(dex, class.index)? {
            if entry.signature(dex) == signature {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(entry);
            }
        }
        Ok(found.map(|entry| (class, entry)))
    }

    #[allow(clippy::too_many_arguments)]
    fn infer_type(
        &self,
        subject: Subject<'_>,
        class: &str,
        ins: &[Insn<'_>],
        before: usize,
        register: u32,
        depth: u32,
        seen: &mut Vec<(usize, u32)>,
    ) -> Option<String> {
        if depth > MAX_ORIGIN_DEPTH || seen.contains(&(before, register)) {
            return None;
        }
        seen.push((before, register));
        let dex = subject.dex;
        for index in (0..before).rev() {
            let insn = &ins[index];
            if !defines(insn, register) {
                continue;
            }
            let name = insn.info.name;
            return if name == "CHECK_CAST" || name == "NEW_INSTANCE" {
                type_reference(dex, insn)
            } else if name.starts_with("MOVE") && is_two_register(insn) {
                self.infer_type(subject, class, ins, index, registers_of(insn)[1], depth + 1, seen)
            } else if name.starts_with("IGET") || name.starts_with("SGET") {
                field_reference(dex, insn).map(|field| field.ty)
            } else if name == "MOVE_RESULT_OBJECT" {
                previous_executable(ins, index).and_then(|call| method_reference(dex, &ins[call])).map(|m| m.return_type)
            } else {
                None
            };
        }
        parameter_type_at_register(subject, class, register)
    }

    /// `switchMapNames`: case value to constant name for a `$SwitchMap$...` array field.
    fn switch_map_names(&mut self, field: &FieldKey) -> Result<Vec<(i32, String)>, Failure> {
        let key = field.text();
        if let Some(cached) = self.switch_maps.get(&key) {
            return Ok(cached.clone());
        }
        let names = self.walk_switch_map(field)?;
        self.switch_maps.insert(key, names.clone());
        Ok(names)
    }

    fn walk_switch_map(&mut self, field: &FieldKey) -> Result<Vec<(i32, String)>, Failure> {
        let Some(owner) = self.single_class(&field.class) else { return Ok(Vec::new()) };
        let dex = self.loaded.dex(owner);
        let mut initializers = class_methods(dex, owner.index)?
            .into_iter()
            .filter(|entry| entry.name(dex) == "<clinit>");
        let (Some(entry), None) = (initializers.next(), initializers.next()) else { return Ok(Vec::new()) };
        if entry.code_off == 0 {
            return Ok(Vec::new());
        }
        let ins = decode_lenient(dex, &field.class, &entry)?;

        let mut values: HashMap<u32, MapValue> = HashMap::new();
        let mut assigned_arrays: Vec<(usize, FieldKey)> = Vec::new();
        let mut array_ids_by_field: HashMap<String, usize> = HashMap::new();
        let mut mappings: HashMap<usize, HashMap<i32, EnumConstant>> = HashMap::new();
        let mut next_array_id = 0usize;
        let mut pending_ordinal: Option<MapValue> = None;

        for insn in &ins {
            let name = insn.info.name;
            let registers = registers_of(insn);
            let destination = if name == "NEW_ARRAY"
                || name.starts_with("SGET_OBJECT")
                || name.starts_with("CONST")
                || name.starts_with("MOVE")
            {
                registers.first().copied()
            } else {
                None
            };
            let copied = if name.starts_with("MOVE") && is_two_register(insn) {
                values.get(&registers[1]).cloned()
            } else if name == "MOVE_RESULT" {
                pending_ordinal.clone()
            } else {
                None
            };
            if let Some(destination) = destination {
                values.remove(&destination);
                if let Some(copied) = copied {
                    values.insert(destination, copied);
                }
            }
            pending_ordinal = None;

            if let Some(destination) = destination {
                if name == "NEW_ARRAY" {
                    values.insert(destination, MapValue::Array(next_array_id));
                    next_array_id += 1;
                } else if name.starts_with("SGET_OBJECT") {
                    let reference = field_reference(dex, insn);
                    if let Some(reference) = &reference {
                        if let Some(id) = array_ids_by_field.get(&reference.text()) {
                            values.insert(destination, MapValue::Array(*id));
                        }
                        let constant = self
                            .constants(&reference.class)?
                            .into_iter()
                            .filter(|constant| constant.field == reference.name)
                            .collect::<Vec<_>>();
                        if let [constant] = constant.as_slice() {
                            values.insert(destination, MapValue::EnumField(constant.clone()));
                        }
                    }
                } else if name.starts_with("CONST") && is_narrow_literal(name) {
                    if let Some(Literal::Narrow(value)) = insn.literal {
                        values.insert(destination, MapValue::Int(value));
                    }
                }
            }

            if name.starts_with("INVOKE")
                && let Some(reference) = method_reference(dex, insn)
                && reference.name == "ordinal"
            {
                let receiver = argument_starts(insn, &reference).first().copied();
                pending_ordinal = match receiver.and_then(|register| values.get(&register)) {
                    Some(MapValue::EnumField(constant)) => Some(MapValue::EnumOrdinal(constant.clone())),
                    _ => None,
                };
            }

            if name.starts_with("SPUT_OBJECT") && matches!(insn.regs, Regs::List { len: 1, .. }) {
                let array = match values.get(&registers[0]) {
                    Some(MapValue::Array(id)) => Some(*id),
                    _ => None,
                };
                if let (Some(array), Some(static_field)) = (array, field_reference(dex, insn))
                    && static_field.ty == "[I"
                {
                    assigned_arrays.retain(|(id, _)| *id != array);
                    array_ids_by_field.insert(static_field.text(), array);
                    assigned_arrays.push((array, static_field));
                }
            }

            if name == "APUT" && insn.info.format == Format::F23x {
                let Some(MapValue::Int(value)) = values.get(&registers[0]) else { continue };
                let Some(MapValue::Array(array)) = values.get(&registers[1]) else { continue };
                let Some(MapValue::EnumOrdinal(constant)) = values.get(&registers[2]) else { continue };
                mappings.entry(*array).or_default().insert(*value, constant.clone());
            }
        }

        let key = field.text();
        let matching: Vec<usize> =
            assigned_arrays.iter().filter(|(_, assigned)| assigned.text() == key).map(|(id, _)| *id).collect();
        let [array] = matching.as_slice() else { return Ok(Vec::new()) };
        let mut names: Vec<(i32, String)> = mappings
            .get(array)
            .map(|map| map.iter().map(|(value, constant)| (*value, constant.name.clone())).collect())
            .unwrap_or_default();
        names.sort_by_key(|(value, _)| *value);
        Ok(names)
    }
}

/// `staticFieldForRegister`: the static field an object register was read from.
fn static_field_for_register(dex: &DexFile, ins: &[Insn<'_>], before: usize, register: u32) -> Option<FieldKey> {
    for index in (0..before).rev() {
        let insn = &ins[index];
        if !defines(insn, register) {
            continue;
        }
        let name = insn.info.name;
        return if name.starts_with("SGET_OBJECT") {
            field_reference(dex, insn)
        } else if name.starts_with("MOVE") && is_two_register(insn) {
            static_field_for_register(dex, ins, index, registers_of(insn)[1])
        } else {
            None
        };
    }
    None
}

/// `parameterTypeAtRegister`.
fn parameter_type_at_register(subject: Subject<'_>, class: &str, register: u32) -> Option<String> {
    let dex = subject.dex;
    if subject.entry.code_off == 0 {
        return None;
    }
    let id = dex.method_id(subject.entry.method);
    let proto = dex.proto(id.proto);
    let parameters: Vec<String> = proto.parameters.iter().map(|ty| dex.type_descriptor(*ty).into_owned()).collect();
    let is_static = subject.entry.flags & 0x8 != 0;
    let words: i64 = parameters.iter().map(|ty| if wide(ty) { 2 } else { 1 }).sum::<i64>() + i64::from(!is_static);
    let mut next = subject.register_count - words;
    let register = i64::from(register);
    if !is_static {
        if register == next {
            return Some(class.to_string());
        }
        next += 1;
    }
    for ty in parameters {
        if register == next {
            return Some(ty);
        }
        next += if wide(&ty) { 2 } else { 1 };
    }
    None
}
