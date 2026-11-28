use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::hash::Hash;
use std::rc::Rc;
use std::sync::Arc;

use serde_json::Value;

use super::validation::{ValidationErrors, format_map_key_segment, join_field_path};
/// 供无宏手写与 `#[kastron::schema]` 派生宏共享的结构化输入校验契约。
pub trait KastronValidate {
    fn validate(&self) -> Result<(), ValidationErrors>;

    /// 共享 [`ValidationBudget`] 与路径前缀的递归校验入口，超预算时立即短路停止。
    ///
    /// 默认实现向后兼容只实现了 [`Self::validate`] 的旧类型；集合与派生宏应优先透传此方法。
    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        if errors.is_exhausted() {
            return;
        }
        if let Err(nested) = self.validate() {
            errors.merge_nested(prefix, Err(nested));
        }
    }
}

macro_rules! impl_noop_validate {
    ($($ty:ty),* $(,)?) => {
        $(
            impl KastronValidate for $ty {
                #[inline]
                fn validate(&self) -> Result<(), ValidationErrors> {
                    Ok(())
                }

                #[inline]
                fn validate_with(&self, _prefix: &str, _errors: &mut ValidationErrors) {}
            }
        )*
    };
}

impl_noop_validate!(
    (),
    bool,
    char,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    str,
    String,
    Value,
);

impl KastronValidate for f32 {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errs = ValidationErrors::new();
        self.validate_with("", &mut errs);
        errs.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        validate_finite_f32(prefix, *self, errors);
    }
}

impl KastronValidate for f64 {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errs = ValidationErrors::new();
        self.validate_with("", &mut errs);
        errs.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        validate_finite_f64(prefix, *self, errors);
    }
}

impl KastronValidate for Cow<'_, str> {
    #[inline]
    fn validate(&self) -> Result<(), ValidationErrors> {
        Ok(())
    }

    #[inline]
    fn validate_with(&self, _prefix: &str, _errors: &mut ValidationErrors) {}
}

macro_rules! impl_deref_validate {
    ($($ty:ty),* $(,)?) => {
        $(
            impl<T: KastronValidate + ?Sized> KastronValidate for $ty {
                fn validate(&self) -> Result<(), ValidationErrors> {
                    (**self).validate()
                }

                fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
                    (**self).validate_with(prefix, errors);
                }
            }
        )*
    };
}

impl_deref_validate!(&T, Box<T>, Arc<T>, Rc<T>);

impl<T: KastronValidate> KastronValidate for Option<T> {
    fn validate(&self) -> Result<(), ValidationErrors> {
        match self {
            Some(inner) => inner.validate(),
            None => Ok(()),
        }
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        if let Some(inner) = self {
            inner.validate_with(prefix, errors);
        }
    }
}

impl<T: KastronValidate> KastronValidate for [T] {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        self.validate_with("", &mut errors);
        errors.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        for (idx, item) in self.iter().enumerate() {
            if !errors.record_visit() {
                break;
            }
            let child_prefix = join_field_path(prefix, &format!("[{idx}]"));
            item.validate_with(&child_prefix, errors);
            if errors.is_exhausted() {
                break;
            }
        }
    }
}

impl<T: KastronValidate> KastronValidate for Vec<T> {
    fn validate(&self) -> Result<(), ValidationErrors> {
        self.as_slice().validate()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        self.as_slice().validate_with(prefix, errors);
    }
}

impl<T: KastronValidate, const N: usize> KastronValidate for [T; N] {
    fn validate(&self) -> Result<(), ValidationErrors> {
        self.as_slice().validate()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        self.as_slice().validate_with(prefix, errors);
    }
}

impl<T: KastronValidate> KastronValidate for BTreeSet<T> {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        self.validate_with("", &mut errors);
        errors.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        for (idx, item) in self.iter().enumerate() {
            if !errors.record_visit() {
                break;
            }
            let child_prefix = join_field_path(prefix, &format!("[{idx}]"));
            item.validate_with(&child_prefix, errors);
            if errors.is_exhausted() {
                break;
            }
        }
    }
}

impl<T: KastronValidate, S> KastronValidate for HashSet<T, S> {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        self.validate_with("", &mut errors);
        errors.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        for (idx, item) in self.iter().enumerate() {
            if !errors.record_visit() {
                break;
            }
            let child_prefix = join_field_path(prefix, &format!("[{idx}]"));
            item.validate_with(&child_prefix, errors);
            if errors.is_exhausted() {
                break;
            }
        }
    }
}

impl<K: AsRef<str>, V: KastronValidate> KastronValidate for BTreeMap<K, V> {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        self.validate_with("", &mut errors);
        errors.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        for (key, val) in self {
            if !errors.record_visit() {
                break;
            }
            let seg = format_map_key_segment(key.as_ref());
            let child_prefix = join_field_path(prefix, &seg);
            val.validate_with(&child_prefix, errors);
            if errors.is_exhausted() {
                break;
            }
        }
    }
}

impl<K: AsRef<str> + Eq + Hash, V: KastronValidate, S> KastronValidate for HashMap<K, V, S> {
    fn validate(&self) -> Result<(), ValidationErrors> {
        let mut errors = ValidationErrors::new();
        self.validate_with("", &mut errors);
        errors.into_result()
    }

    fn validate_with(&self, prefix: &str, errors: &mut ValidationErrors) {
        for (key, val) in self {
            if !errors.record_visit() {
                break;
            }
            let seg = format_map_key_segment(key.as_ref());
            let child_prefix = join_field_path(prefix, &seg);
            val.validate_with(&child_prefix, errors);
            if errors.is_exhausted() {
                break;
            }
        }
    }
}

/// 供无宏手写与 `#[kastron::schema]` 派生宏复用的字符数区间校验辅助。
pub fn validate_char_len(
    field: &str,
    value: &str,
    min: Option<usize>,
    max: Option<usize>,
    errors: &mut ValidationErrors,
) {
    if errors.is_exhausted() {
        return;
    }
    let count = value.chars().count();
    if let Some(min_len) = min {
        if count < min_len {
            errors.add(
                field,
                "min_length",
                format!("must contain at least {min_len} character(s)"),
            );
        }
    }
    if let Some(max_len) = max {
        if count > max_len {
            errors.add(
                field,
                "max_length",
                format!("must contain at most {max_len} character(s)"),
            );
        }
    }
}

/// 供无宏手写与 `#[kastron::schema]` 派生宏复用的集合长度区间校验辅助。
pub fn validate_collection_len(
    field: &str,
    len: usize,
    min: Option<usize>,
    max: Option<usize>,
    errors: &mut ValidationErrors,
) {
    if errors.is_exhausted() {
        return;
    }
    if let Some(min_items) = min {
        if len < min_items {
            errors.add(
                field,
                "min_items",
                format!("must contain at least {min_items} item(s)"),
            );
        }
    }
    if let Some(max_items) = max {
        if len > max_items {
            errors.add(
                field,
                "max_items",
                format!("must contain at most {max_items} item(s)"),
            );
        }
    }
}

/// 校验 `f32` 为有限数值（拒绝 `NaN` 与 `±Infinity`）。
pub fn validate_finite_f32(field: &str, value: f32, errors: &mut ValidationErrors) {
    if errors.is_exhausted() {
        return;
    }
    if !value.is_finite() {
        errors.add(field, "non_finite", "value must be a finite number");
    }
}

/// 校验 `f64` 为有限数值（拒绝 `NaN` 与 `±Infinity`）。
pub fn validate_finite_f64(field: &str, value: f64, errors: &mut ValidationErrors) {
    if errors.is_exhausted() {
        return;
    }
    if !value.is_finite() {
        errors.add(field, "non_finite", "value must be a finite number");
    }
}

/// 栈上定长短缓冲区，用于在不引入额外 trait 约束与堆分配的前提下识别 `±inf` / `NaN` 浮点非有限值。
struct ShortDisplayProbe {
    buf: [u8; 8],
    len: usize,
    overflowed: bool,
}

impl ShortDisplayProbe {
    fn is_non_finite_display<T: fmt::Display>(val: &T) -> bool {
        let mut probe = Self {
            buf: [0u8; 8],
            len: 0,
            overflowed: false,
        };
        let _ = write!(&mut probe, "{val}");
        if probe.overflowed {
            return false;
        }
        matches!(&probe.buf[..probe.len], b"inf" | b"-inf" | b"NaN")
    }
}

impl fmt::Write for ShortDisplayProbe {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len.saturating_add(bytes.len()) > self.buf.len() {
            self.overflowed = true;
            return Ok(());
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// 供无宏手写与 `#[kastron::schema]` 派生宏复用的可比较标量上下界校验辅助。
///
/// 显式使用 `partial_cmp` 并拦截 `NaN`、非有限浮点值（`±Infinity`）及不可比较边界，绝不静默放过。
pub fn validate_range<T: PartialOrd + fmt::Display>(
    field: &str,
    value: &T,
    min: Option<&T>,
    max: Option<&T>,
    errors: &mut ValidationErrors,
) {
    if errors.is_exhausted() {
        return;
    }
    if value.partial_cmp(value).is_none() || ShortDisplayProbe::is_non_finite_display(value) {
        errors.add(
            field,
            "non_finite",
            "value must be a finite comparable number",
        );
        return;
    }
    if let Some(min_val) = min {
        if min_val.partial_cmp(min_val).is_none()
            || ShortDisplayProbe::is_non_finite_display(min_val)
        {
            errors.add(
                field,
                "invalid_range",
                "lower bound is not a finite comparable value",
            );
            return;
        }
        match value.partial_cmp(min_val) {
            Some(Ordering::Less) => {
                errors.add(field, "min_value", format!("must be at least {min_val}"));
            }
            None => {
                errors.add(
                    field,
                    "invalid_range",
                    "value is not comparable to lower bound",
                );
            }
            Some(Ordering::Equal | Ordering::Greater) => {}
        }
    }
    if let Some(max_val) = max {
        if max_val.partial_cmp(max_val).is_none()
            || ShortDisplayProbe::is_non_finite_display(max_val)
        {
            errors.add(
                field,
                "invalid_range",
                "upper bound is not a finite comparable value",
            );
            return;
        }
        match value.partial_cmp(max_val) {
            Some(Ordering::Greater) => {
                errors.add(field, "max_value", format!("must be at most {max_val}"));
            }
            None => {
                errors.add(
                    field,
                    "invalid_range",
                    "value is not comparable to upper bound",
                );
            }
            Some(Ordering::Equal | Ordering::Less) => {}
        }
    }
}
