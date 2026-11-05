//! Java's number formatting as baksmali uses it: `Float.toString`, `Double.toString`, and the
//! `DecimalFormat("0.####################E0")` heuristic that decides whether an integer literal
//! is more likely a float or double (`NumberUtils.isLikelyFloat` / `isLikelyDouble`).

/// Decimal digits and exponent of a finite non-zero value: `d.ddd * 10^exp`.
struct Digits {
    digits: String,
    exp: i32,
}

fn split_scientific(text: &str) -> Digits {
    let (mantissa, exp) = text.split_once('e').expect("scientific notation has an exponent");
    Digits {
        digits: mantissa.chars().filter(char::is_ascii_digit).collect(),
        exp: exp.parse().expect("exponent is an integer"),
    }
}

/// The digits `Double.toString` / `Float.toString` print: the shortest that round-trip, but at
/// least two digits, choosing the closest two-digit decimal when one digit would do.
macro_rules! java_digits {
    ($name:ident, $ty:ty) => {
        fn $name(value: $ty) -> Digits {
            let shortest = split_scientific(&format!("{:e}", value.abs()));
            if shortest.digits.len() == 1 {
                let two = format!("{:.1e}", value.abs());
                if two.parse::<$ty>().is_ok_and(|parsed| parsed == value.abs()) {
                    let mut shown = split_scientific(&two);
                    // `0.50` is written `0.5`: only the places that matter are kept.
                    let kept = shown.digits.trim_end_matches('0').len().max(1);
                    shown.digits.truncate(kept);
                    return shown;
                }
            } else {
                // Of the shortest decimals Java takes the closest to the value, and the even one
                // on a tie; the exactly rounded decimal of that length is that one.
                let rounded = format!("{:.*e}", shortest.digits.len() - 1, value.abs());
                if rounded.parse::<$ty>().is_ok_and(|parsed| parsed == value.abs()) {
                    return split_scientific(&rounded);
                }
            }
            shortest
        }
    };
}
java_digits!(double_digits, f64);
java_digits!(float_digits, f32);

fn render(negative: bool, digits: &Digits) -> String {
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    let d = digits.digits.as_bytes();
    let exp = digits.exp;
    if (-3..7).contains(&exp) {
        if exp >= 0 {
            let int_len = exp as usize + 1;
            for i in 0..int_len {
                out.push(d.get(i).map_or('0', |b| *b as char));
            }
            out.push('.');
            if d.len() > int_len {
                out.push_str(&digits.digits[int_len..]);
            } else {
                out.push('0');
            }
        } else {
            out.push_str("0.");
            for _ in 0..(-exp - 1) {
                out.push('0');
            }
            out.push_str(&digits.digits);
        }
    } else {
        out.push(d[0] as char);
        out.push('.');
        if d.len() > 1 {
            out.push_str(&digits.digits[1..]);
        } else {
            out.push('0');
        }
        out.push('E');
        out.push_str(&exp.to_string());
    }
    out
}

pub fn double_to_string(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value < 0.0 { "-Infinity" } else { "Infinity" }.into();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    render(value < 0.0, &double_digits(value))
}

pub fn float_to_string(value: f32) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    if value.is_infinite() {
        return if value < 0.0 { "-Infinity" } else { "Infinity" }.into();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    render(value < 0.0, &float_digits(value))
}

/// `DecimalFormat("0.####################E0")` of a double.
fn decimal_format_double(value: f64) -> String {
    if value.is_nan() {
        return "NaN".into();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value.is_infinite() {
        return format!("{sign}\u{221e}");
    }
    if value == 0.0 {
        return format!("{sign}0E0");
    }
    let digits = split_scientific(&format!("{:e}", value.abs()));
    scientific(sign, &digits.digits, digits.exp)
}

/// `DecimalFormat("0.####################E0")` of a long.
fn decimal_format_long(value: i64) -> String {
    let sign = if value < 0 { "-" } else { "" };
    if value == 0 {
        return "0E0".into();
    }
    let text = value.unsigned_abs().to_string();
    let exp = text.len() as i32 - 1;
    let digits = text.trim_end_matches('0');
    scientific(sign, digits, exp)
}

fn scientific(sign: &str, digits: &str, exp: i32) -> String {
    let mut out = String::from(sign);
    out.push_str(&digits[..1]);
    if digits.len() > 1 {
        out.push('.');
        out.push_str(&digits[1..]);
    }
    out.push('E');
    out.push_str(&exp.to_string());
    out
}

fn index_of(haystack: &str, needle: &str) -> i32 {
    haystack.find(needle).map_or(-1, |i| i as i32)
}

/// The tail of `isLikelyFloat` / `isLikelyDouble`: whichever of the two renderings is shorter
/// after stripping imprecision near the end of the mantissa wins; the integer wins ties.
fn shorter_as_float(as_int: &str, mut as_float: String) -> bool {
    let decimal_point = index_of(&as_float, ".");
    let exponent = index_of(&as_float, "E");
    let zeros = index_of(&as_float, "000");
    if zeros > decimal_point && zeros < exponent {
        as_float = format!("{}{}", &as_float[..zeros as usize], &as_float[exponent as usize..]);
    } else {
        let nines = index_of(&as_float, "999");
        if nines > decimal_point && nines < exponent {
            as_float = format!("{}{}", &as_float[..nines as usize], &as_float[exponent as usize..]);
        }
    }
    as_float.encode_utf16().count() < as_int.encode_utf16().count()
}

pub fn is_likely_float(value: i32) -> bool {
    let float = f32::from_bits(value as u32);
    if value == 0x7fc0_0000 || value == f32::MAX.to_bits() as i32 {
        return true;
    }
    if value == std::f32::consts::PI.to_bits() as i32 || value == std::f32::consts::E.to_bits() as i32 {
        return true;
    }
    if value == i32::MAX || value == i32::MIN {
        return false;
    }
    let package_id = value >> 24;
    let resource_type = value >> 16 & 0xff;
    let resource_id = value & 0xffff;
    if (package_id == 0x7f || package_id == 1) && resource_type < 0x1f && resource_id < 0xfff {
        return false;
    }
    if float.is_nan() {
        return false;
    }
    shorter_as_float(&decimal_format_long(i64::from(value)), decimal_format_double(f64::from(float)))
}

pub fn is_likely_double(value: i64) -> bool {
    if value == 0x7ff8_0000_0000_0000 || value == f64::MAX.to_bits() as i64 {
        return true;
    }
    if value == std::f64::consts::PI.to_bits() as i64 || value == std::f64::consts::E.to_bits() as i64 {
        return true;
    }
    if value == i64::MAX || value == i64::MIN {
        return false;
    }
    let double = f64::from_bits(value as u64);
    if double.is_nan() {
        return false;
    }
    shorter_as_float(&decimal_format_long(value), decimal_format_double(double))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_like_java() {
        assert_eq!(double_to_string(1.0), "1.0");
        assert_eq!(double_to_string(1e7), "1.0E7");
        assert_eq!(double_to_string(1234567.0), "1234567.0");
        assert_eq!(double_to_string(0.001), "0.001");
        assert_eq!(double_to_string(0.0001), "1.0E-4");
        assert_eq!(double_to_string(f64::from_bits(1)), "4.9E-324");
        assert_eq!(double_to_string(-2.5), "-2.5");
        assert_eq!(float_to_string(0.1), "0.1");
        assert_eq!(float_to_string(1.0e10), "1.0E10");
        assert_eq!(float_to_string(3.4028235e38), "3.4028235E38");
        assert_eq!(float_to_string(100.0), "100.0");
        assert_eq!(double_to_string(123456789.0), "1.23456789E8");
    }

    #[test]
    fn guesses_floats() {
        assert!(is_likely_float(0x3f80_0000));
        assert!(!is_likely_float(1));
        assert!(!is_likely_float(0x7f04_0001));
        assert!(is_likely_double(0x3ff0_0000_0000_0000));
        assert!(!is_likely_double(1));
    }
}
