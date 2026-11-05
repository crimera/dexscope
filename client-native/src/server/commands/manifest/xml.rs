// Copyright (C) 2026 Cossale and Reseam contributors, AGPL-3.0-or-later.
//
//! The XML text of a decoded `AndroidManifest.xml`, laid out the way ARSCLib's
//! `serializeToXml` prints it: a single-quoted declaration, two-space indentation, the first
//! attribute on the tag line and the rest aligned beneath it, namespace declarations after the
//! last attribute of the root, `\r\n` line breaks and no trailing newline.
//!
//! ARSCLib does not keep the namespaces the file declares. It names an attribute from the
//! resource id of its name: a framework id prints as `android:name`, an app id as
//! `<package tail>:name` (declared as `res-auto`), and an attribute without an id prints bare.
//! Elements never carry a prefix, and a namespace is declared only when an attribute uses it.
//!
//! Attribute values follow reseam-apk's `AxmlDocument::to_xml` (framework enum and flag names,
//! resource names through the table) with the few differences ARSCLib has.

use std::cell::OnceCell;
use std::fmt::Write;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use reseam_apk::axml::{
    ANDROID_NS, APP_NS, AxmlAttribute, AxmlDocument, AxmlEvent, android_attr_symbol, android_attr_value_name,
    android_res_name,
};
use reseam_apk::resources::{ResourceName, ResourceTable};
use reseam_apk::{Bytes, ResValue};

const ARSC_ENTRY: &str = "resources.arsc";
const NEWLINE: &str = "\r\n";
const INDENT: &str = "  ";
const NO_PACKAGE: &str = "Can not decode without package";

/// The resource table of one APK, loaded the first time an app resource id needs a name.
pub struct Resources {
    path: PathBuf,
    table: OnceCell<Result<Option<ResourceTable>, String>>,
}

impl Resources {
    pub fn new(path: &Path) -> Self {
        Self { path: path.to_path_buf(), table: OnceCell::new() }
    }

    /// Loads the table now, reporting why it cannot be read. A missing or package-less table
    /// is ARSCLib's "Can not decode without package".
    pub fn load(&self) -> Result<(), String> {
        match self.table() {
            Ok(Some(table)) if !table.packages().is_empty() => Ok(()),
            Ok(_) => Err(NO_PACKAGE.to_string()),
            Err(e) => Err(e.clone()),
        }
    }

    /// Whether the APK has a `resources.arsc`, without reading it.
    pub fn exists(&self) -> Result<(), String> {
        let file = File::open(&self.path).map_err(|e| e.to_string())?;
        let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
        match archive.by_name(ARSC_ENTRY) {
            Ok(_) => Ok(()),
            Err(zip::result::ZipError::FileNotFound) => Err(NO_PACKAGE.to_string()),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The prefix ARSCLib gives app attributes: the last segment of the table's package name.
    fn app_prefix(&self, id: u32) -> String {
        let Ok(Some(table)) = self.table() else {
            return String::new();
        };
        let package = table.packages().iter().find(|p| p.id() == id >> 24).or_else(|| table.packages().first());
        package.map(|p| p.name().rsplit('.').next().unwrap_or_default().to_string()).unwrap_or_default()
    }

    fn table(&self) -> &Result<Option<ResourceTable>, String> {
        self.table.get_or_init(|| {
            let file = File::open(&self.path).map_err(|e| e.to_string())?;
            let mut archive = zip::ZipArchive::new(file).map_err(|e| e.to_string())?;
            let mut bytes = Vec::new();
            match archive.by_name(ARSC_ENTRY) {
                Ok(mut entry) => entry.read_to_end(&mut bytes).map_err(|e| e.to_string())?,
                Err(zip::result::ZipError::FileNotFound) => return Ok(None),
                Err(e) => return Err(e.to_string()),
            };
            ResourceTable::parse(Bytes::from_vec(bytes)).map(Some).map_err(|e| e.to_string())
        })
    }

    fn name(&self, id: u32) -> Option<ResourceName> {
        if id >> 24 == 0x01 {
            return android_res_name(id);
        }
        match self.table() {
            Ok(Some(table)) => table.resource_name(id).ok().flatten(),
            _ => None,
        }
    }
}

/// An attribute value reduced to what the text depends on.
pub struct Value<'a> {
    pub kind: u8,
    pub data: u32,
    /// Framework resource id of the attribute name, or 0.
    pub attr_id: u32,
    /// The text of a string value.
    pub string: Option<&'a str>,
}

/// The text ARSCLib prints for a typed value. The error is the message of the exception
/// ARSCLib throws for a value type it cannot decode.
pub fn format_value(value: &Value, resources: &Resources) -> Result<String, String> {
    Ok(match value.kind {
        ResValue::STRING => value.string.unwrap_or_default().to_string(),
        ResValue::REFERENCE if value.data != 0 => reference('@', value.data, resources),
        ResValue::REFERENCE => "@null".to_string(),
        ResValue::ATTRIBUTE if value.data == 0 => "?null".to_string(),
        ResValue::ATTRIBUTE => reference('?', value.data, resources),
        // The null type: data 0 is `@null`, anything else `@empty`.
        0x00 if value.data == 0 => "@null".to_string(),
        0x00 => "@empty".to_string(),
        0x07 | 0x08 => format!("?0x{:08x}", value.data),
        ResValue::INT_DEC => android_attr_value_name(value.attr_id, value.data)
            .unwrap_or_else(|| (value.data as i32).to_string()),
        ResValue::INT_HEX => android_attr_value_name(value.attr_id, value.data)
            // A flag set that names nothing prints the attribute's zero flag, when it has one.
            .or_else(|| zero_flag_name(value.attr_id).filter(|_| value.data != 0))
            .unwrap_or_else(|| format!("0x{:08x}", value.data)),
        ResValue::INT_BOOLEAN => (value.data != 0).to_string(),
        ResValue::FLOAT => java_float(f32::from_bits(value.data)),
        ResValue::DIMENSION => {
            const UNITS: [&str; 6] = ["px", "dp", "sp", "pt", "in", "mm"];
            let unit = UNITS.get((value.data & 0xf) as usize).copied().unwrap_or("null");
            format!("{}{unit}", java_float(complex(value.data)))
        }
        ResValue::FRACTION => {
            const UNITS: [&str; 2] = ["%", "%p"];
            let unit = UNITS.get((value.data & 0xf) as usize).copied().unwrap_or("null");
            format!("{}{unit}", java_float(complex(value.data) * 100.0))
        }
        ResValue::INT_COLOR_ARGB8 => format!("#{:08x}", value.data),
        ResValue::INT_COLOR_RGB8 => format!("#{:06x}", value.data & 0xff_ffff),
        // The 4-bit forms keep the low nibble of each byte.
        ResValue::INT_COLOR_ARGB4 => format!("#{}", nibbles(value.data, 4)),
        ResValue::INT_COLOR_RGB4 => format!("#{}", nibbles(value.data, 3)),
        0x13 | 0x15 | 0x20.. => {
            return Err("Cannot invoke \"String.indexOf(int)\" because \"value\" is null".to_string());
        }
        _ => return Err("NullPointerException".to_string()),
    })
}

/// The name of the zero-valued symbol of a flags attribute (not an enum), if it has one.
fn zero_flag_name(attr_id: u32) -> Option<String> {
    let name = android_attr_value_name(attr_id, 0)?;
    android_attr_symbol(attr_id, &name).filter(|symbol| symbol.flags).map(|_| name)
}

fn reference(sigil: char, id: u32, resources: &Resources) -> String {
    match resources.name(id) {
        Some(name) => name.reference(sigil),
        None => format!("{sigil}0x{id:08x}"),
    }
}

/// The low nibble of the last `count` bytes of `data`, as hex digits.
fn nibbles(data: u32, count: usize) -> String {
    (0..count).rev().map(|byte| format!("{:x}", (data >> (byte * 8)) & 0xf)).collect()
}

/// A complex dimension or fraction as a float: the mantissa scaled by its radix, then rounded
/// to two decimals per radix step (none for radix 0), half away from zero.
fn complex(data: u32) -> f32 {
    const SCALES: [f64; 4] = [1.0, 1.0 / 128.0, 1.0 / 32_768.0, 1.0 / 8_388_608.0];
    let radix = ((data >> 4) & 3) as usize;
    let raw = f64::from((data as i32) >> 8) * SCALES[radix];
    if radix == 0 {
        return raw as f32;
    }
    let factor = 10f64.powi(2 * radix as i32);
    ((raw * factor).round() / factor) as f32
}

/// `Float.toString`: the shortest digits that round-trip, plain between 1e-3 and 1e7 and in
/// computerized scientific notation outside it.
fn java_float(value: f32) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    let magnitude = value.abs();
    if magnitude == 0.0 {
        return format!("{sign}0.0");
    }
    let scientific = format!("{magnitude:e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("`{:e}` has an exponent");
    let exponent: i32 = exponent.parse().expect("exponent is an integer");
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    if (1e-3..1e7).contains(&magnitude) {
        if exponent >= 0 {
            let split = exponent as usize + 1;
            let integer = format!("{digits:0<split$}");
            let fraction = digits.get(split..).filter(|f| !f.is_empty()).unwrap_or("0");
            format!("{sign}{}.{fraction}", &integer[..split])
        } else {
            format!("{sign}0.{}{digits}", "0".repeat((-exponent - 1) as usize))
        }
    } else {
        let fraction = digits.get(1..).filter(|f| !f.is_empty()).unwrap_or("0");
        format!("{sign}{}.{fraction}E{exponent}", &digits[..1])
    }
}

/// Escapes attribute values and text. Control characters become decimal character references.
fn escape(text: &str, quote: Option<char>, out: &mut String) {
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' if quote == Some('\'') => out.push_str("&apos;"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "&#{};", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// An attribute value in quotes: double quotes, or single quotes when the value holds a
/// double quote, which then stays as it is.
fn quoted(text: &str, out: &mut String) {
    let quote = if text.contains('"') { '\'' } else { '"' };
    out.push(quote);
    escape(text, Some(quote), out);
    out.push(quote);
}

pub fn serialize(document: &AxmlDocument, resources: &Resources) -> Result<String, String> {
    Serializer { document, resources }.run()
}

fn string(document: &AxmlDocument, index: u32) -> String {
    document.string(index).map(std::borrow::Cow::into_owned).unwrap_or_default()
}

/// An attribute name as ARSCLib prints it.
struct Name {
    prefix: Option<String>,
    local: String,
}

struct Serializer<'a> {
    document: &'a AxmlDocument,
    resources: &'a Resources,
}

impl Serializer<'_> {
    fn run(&self) -> Result<String, String> {
        let mut out = String::from("<?xml version='1.0' encoding='utf-8' ?>");
        let mut depth = 0usize;
        let mut open = false;
        let mut after_text = false;
        let mut first = true;
        for event in self.document.events() {
            match event {
                AxmlEvent::StartElement { name, attributes, .. } => {
                    if open {
                        out.push('>');
                    }
                    out.push_str(NEWLINE);
                    out.push_str(&INDENT.repeat(depth));
                    let tag = string(self.document, *name);
                    out.push('<');
                    out.push_str(&tag);
                    let align = INDENT.len() * depth + 1 + tag.len() + 1;
                    // An attribute whose string index points nowhere is left out.
                    let printed = attributes.iter().filter(|a| {
                        a.value().kind != ResValue::STRING || self.document.attribute_string(a).is_some()
                    });
                    for (index, attribute) in printed.enumerate() {
                        if index == 0 {
                            out.push(' ');
                        } else {
                            out.push_str(NEWLINE);
                            out.push_str(&" ".repeat(align));
                        }
                        let name = self.attribute_name(attribute);
                        match &name.prefix {
                            Some(prefix) if !prefix.is_empty() => {
                                let _ = write!(out, "{prefix}:{}=", name.local);
                            }
                            _ => {
                                let _ = write!(out, "{}=", name.local);
                            }
                        }
                        quoted(&self.attribute_value(attribute)?, &mut out);
                    }
                    if first {
                        first = false;
                        for (prefix, uri) in self.declarations() {
                            let _ = write!(out, " xmlns:{prefix}=");
                            quoted(uri, &mut out);
                        }
                    }
                    open = true;
                    after_text = false;
                    depth += 1;
                }
                AxmlEvent::Text { text, .. } => {
                    if open {
                        out.push('>');
                        open = false;
                    }
                    escape(&string(self.document, *text), None, &mut out);
                    after_text = true;
                }
                AxmlEvent::EndElement { name, .. } => {
                    depth = depth.saturating_sub(1);
                    if open {
                        out.push_str(" />");
                        open = false;
                    } else {
                        if !after_text {
                            out.push_str(NEWLINE);
                            out.push_str(&INDENT.repeat(depth));
                        }
                        let _ = write!(out, "</{}>", string(self.document, *name));
                    }
                    after_text = false;
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// The resource id of an attribute's name, or 0.
    fn name_id(&self, attribute: &AxmlAttribute) -> u32 {
        self.document.resource_id_for(attribute.name()).unwrap_or(0)
    }

    fn attribute_name(&self, attribute: &AxmlAttribute) -> Name {
        let id = self.name_id(attribute);
        let pooled = string(self.document, attribute.name());
        match id >> 24 {
            0 => Name { prefix: None, local: pooled },
            0x01 => Name {
                prefix: Some("android".to_string()),
                local: android_res_name(id).map_or(pooled, |resource| resource.entry),
            },
            _ => Name {
                prefix: Some(self.resources.app_prefix(id)),
                local: self
                    .resources
                    .name(id)
                    .map_or_else(|| format!("r0x{id:08x}"), |name| name.entry),
            },
        }
    }

    /// The namespaces some attribute uses, android first.
    fn declarations(&self) -> Vec<(String, &'static str)> {
        let mut android = false;
        let mut app: Option<String> = None;
        for event in self.document.events() {
            let AxmlEvent::StartElement { attributes, .. } = event else { continue };
            for attribute in attributes {
                match self.name_id(attribute) >> 24 {
                    0 => {}
                    0x01 => android = true,
                    _ => {
                        app.get_or_insert_with(|| self.resources.app_prefix(self.name_id(attribute)));
                    }
                }
            }
        }
        let mut declarations = Vec::new();
        if android {
            declarations.push(("android".to_string(), ANDROID_NS));
        }
        if let Some(prefix) = app {
            declarations.push((prefix, APP_NS));
        }
        declarations
    }

    fn attribute_value(&self, attribute: &AxmlAttribute) -> Result<String, String> {
        let typed = attribute.value();
        let text = (typed.kind == ResValue::STRING)
            .then(|| self.document.attribute_string(attribute).unwrap_or_default().into_owned());
        let value = Value {
            kind: typed.kind,
            data: typed.data,
            attr_id: self.name_id(attribute),
            string: text.as_deref(),
        };
        format_value(&value, self.resources)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> Resources {
        Resources::new(Path::new("/nonexistent.apk"))
    }

    fn render(kind: u8, data: u32, attr_id: u32) -> String {
        format_value(&Value { kind, data, attr_id, string: None }, &none()).unwrap()
    }

    #[test]
    fn floats_print_like_java() {
        assert_eq!(java_float(1.5), "1.5");
        assert_eq!(java_float(10.0), "10.0");
        assert_eq!(java_float(1.0e10), "1.0E10");
        assert_eq!(java_float(1.0e7), "1.0E7");
        assert_eq!(java_float(9_999_999.0), "9999999.0");
        assert_eq!(java_float(0.001), "0.001");
        assert_eq!(java_float(1.0e-5), "1.0E-5");
        assert_eq!(java_float(1.19e-4), "1.19E-4");
        assert_eq!(java_float(123456.78), "123456.78");
        assert_eq!(java_float(-0.0), "-0.0");
        assert_eq!(java_float(f32::NEG_INFINITY), "-Infinity");
    }

    #[test]
    fn dimensions_and_fractions_round_by_radix() {
        assert_eq!(render(ResValue::DIMENSION, 0x0000_1001, 0), "16.0dp");
        assert_eq!(render(ResValue::DIMENSION, 0x0000_0110, 0), "0.01px");
        assert_eq!(render(ResValue::DIMENSION, 0x0303_9010, 0), "1543.13px");
        assert_eq!(render(ResValue::DIMENSION, 0xffff_f010, 0), "-0.13px");
        assert_eq!(render(ResValue::DIMENSION, 0x0000_c8f0, 0), "2.4E-5px");
        assert_eq!(render(ResValue::DIMENSION, 0x0000_0106, 0), "1.0null");
        assert_eq!(render(ResValue::FRACTION, 0x0000_4000, 0), "6400.0%");
        assert_eq!(render(ResValue::FRACTION, 0x0000_0110, 0), "1.0%");
        assert_eq!(render(ResValue::FRACTION, 0x0000_0a11, 0), "8.0%p");
    }

    #[test]
    fn colors() {
        assert_eq!(render(ResValue::INT_COLOR_ARGB8, 0xff11_2233, 0), "#ff112233");
        assert_eq!(render(ResValue::INT_COLOR_RGB8, 0xff11_2233, 0), "#112233");
        assert_eq!(render(ResValue::INT_COLOR_ARGB4, 0x0a0b_0c0d, 0), "#abcd");
        assert_eq!(render(ResValue::INT_COLOR_RGB4, 0x0a0b_0c0d, 0), "#bcd");
    }

    #[test]
    fn null_and_unknown_types() {
        assert_eq!(render(0x00, 0, 0), "@null");
        assert_eq!(render(0x00, 1, 0), "@empty");
        assert_eq!(render(ResValue::ATTRIBUTE, 0, 0), "?null");
        assert_eq!(render(0x07, 1, 0), "?0x00000001");
        assert!(format_value(&Value { kind: 0x09, data: 1, attr_id: 0, string: None }, &none()).is_err());
    }

    #[test]
    fn hex_values_pad_to_eight_digits() {
        assert_eq!(render(ResValue::INT_HEX, 0x20000, 0), "0x00020000");
    }

    #[test]
    fn booleans_and_decimals() {
        assert_eq!(render(ResValue::INT_BOOLEAN, 0xffff_ffff, 0), "true");
        assert_eq!(render(ResValue::INT_BOOLEAN, 0, 0), "false");
        assert_eq!(render(ResValue::INT_DEC, (-500i32) as u32, 0), "-500");
    }

    #[test]
    fn framework_enums_resolve() {
        // android:launchMode = singleTask, android:configChanges = orientation|screenSize.
        assert_eq!(render(ResValue::INT_DEC, 2, 0x0101_001d), "singleTask");
        assert_eq!(render(ResValue::INT_HEX, 0x480, 0x0101_001f), "orientation|screenSize");
    }

    #[test]
    fn unknown_references_print_their_id() {
        assert_eq!(render(ResValue::REFERENCE, 0x7f99_0001, 0), "@0x7f990001");
        assert_eq!(render(ResValue::REFERENCE, 0, 0), "@null");
    }

    #[test]
    fn escaping() {
        let quote = |text: &str| {
            let mut out = String::new();
            quoted(text, &mut out);
            out
        };
        assert_eq!(quote("a&b<c>d"), "\"a&amp;b&lt;c&gt;d\"");
        assert_eq!(quote("a'b"), "\"a'b\"");
        assert_eq!(quote("a\"b"), "'a\"b'");
        assert_eq!(quote("a\"b'c"), "'a\"b&apos;c'");
        assert_eq!(quote("a\tb\nc\rd\x01"), "\"a&#9;b&#10;c&#13;d&#1;\"");
    }
}
