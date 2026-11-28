use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::core::error::KastronError;

/// 默认单次请求校验允许保留的最大违规条数，防止构造超大 422 响应体导致 CPU/内存放大。
pub const DEFAULT_MAX_VALIDATION_VIOLATIONS: usize = 64;

/// 默认单次请求校验允许遍历的最大集合/映射元素总数。
pub const DEFAULT_MAX_VALIDATION_ITEMS: usize = 1024;

/// 默认单次请求校验 422 违规详情的最大估算输出字节预算（16 KiB）。
pub const DEFAULT_MAX_VALIDATION_BYTES: usize = 16 * 1024;

/// 单条违规项序列化时的固定 JSON 结构开销估算（键名、引号、逗号与括号）。
const ESTIMATED_VIOLATION_OVERHEAD_BYTES: usize = 48;

/// 单个映射键编码前的最大原始字节数（JSON 转义后最坏情况亦严格受控，防止超长 Map Key 放大 422 响应体）。
const MAX_MAP_KEY_RAW_BYTES: usize = 96;

/// 单条违规项各字段的安全字节上限，保证单条违规绝不会突破 16 KiB 输出预算。
const MAX_VIOLATION_FIELD_BYTES: usize = 256;
const MAX_VIOLATION_CODE_BYTES: usize = 64;
const MAX_VIOLATION_MESSAGE_BYTES: usize = 512;

/// 按 UTF-8 字符边界安全截断超长字符串，并附加 `...(truncated)` 尾标（总字节不超过 `max_bytes`）。
fn truncate_utf8_with_marker(raw: &str, max_bytes: usize) -> Cow<'_, str> {
    if raw.len() <= max_bytes {
        return Cow::Borrowed(raw);
    }
    const MARKER: &str = "...(truncated)";
    let budget = max_bytes.saturating_sub(MARKER.len());
    let mut end = 0usize;
    for (idx, ch) in raw.char_indices() {
        let next = idx + ch.len_utf8();
        if next > budget {
            break;
        }
        end = next;
    }
    let mut out = String::with_capacity(end + MARKER.len());
    out.push_str(&raw[..end]);
    out.push_str(MARKER);
    Cow::Owned(out)
}

/// 按 RFC 6901 §3 转义 JSON Pointer 单个路径段（先将 `~` 转为 `~0`，再将 `/` 转为 `~1`）。
pub fn escape_json_pointer_token(token: &str) -> Cow<'_, str> {
    if !token.contains('~') && !token.contains('/') {
        return Cow::Borrowed(token);
    }
    let mut out = String::with_capacity(token.len() + 4);
    for ch in token.chars() {
        match ch {
            '~' => out.push_str("~0"),
            '/' => out.push_str("~1"),
            _ => out.push(ch),
        }
    }
    Cow::Owned(out)
}

/// 将基础 JSON Pointer 与单个路径段按 RFC 6901 规范拼接（保留空段以区分空键 `""`）。
pub fn join_json_pointer(base: &str, segment: &str) -> String {
    let escaped = escape_json_pointer_token(segment);
    if base.is_empty() {
        format!("/{escaped}")
    } else if base.starts_with('/') {
        format!("{base}/{escaped}")
    } else {
        format!("/{}/{escaped}", escape_json_pointer_token(base))
    }
}

/// 为映射键编码无歧义的严格转义段（如 `""` -> `[""]`、`"a.b"` -> `["a.b"]`），
/// 并对超长键按 UTF-8 字符边界截断，杜绝空键丢失、路径歧义及超大 Key 响应放大。
pub(super) fn format_map_key_segment(key: &str) -> String {
    let bounded = truncate_utf8_with_marker(key, MAX_MAP_KEY_RAW_BYTES);
    let encoded = serde_json::to_string(bounded.as_ref()).unwrap_or_else(|_| "\"\"".to_owned());
    format!("[{encoded}]")
}

/// 将父路径与子路径段拼接为无歧义字段路径。
pub(super) fn join_field_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        return child.to_owned();
    }
    if child.is_empty() {
        return parent.to_owned();
    }
    if parent.starts_with('/') {
        if let Some(rest) = child.strip_prefix('/') {
            return format!("{parent}/{rest}");
        }
        return format!("{parent}/{}", escape_json_pointer_token(child));
    }
    if child.starts_with('[') {
        format!("{parent}{child}")
    } else {
        format!("{parent}.{child}")
    }
}

/// 单个输入字段的校验违规项，用于构造结构化 `422 Unprocessable Entity` 错误详情。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldViolation {
    pub field: String,
    pub code: String,
    pub message: String,
}

impl FieldViolation {
    pub fn new(
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            field: field.into(),
            code: code.into(),
            message: message.into(),
        }
    }

    /// 为嵌套对象、数组或映射元素拼接父级路径前缀（支持点/括号严格转义段与 RFC 6901 前缀）。
    pub fn prefixed(mut self, prefix: &str) -> Self {
        if prefix.is_empty() {
            return self;
        }
        self.field = join_field_path(prefix, &self.field);
        self
    }

    /// 显式按 RFC 6901 JSON Pointer 语义为字段前置父路径段（不吞空键）。
    pub fn prefixed_pointer(mut self, segment: &str) -> Self {
        let head = format!("/{}", escape_json_pointer_token(segment));
        self.field = if self.field.is_empty() {
            head
        } else if self.field.starts_with('/') {
            format!("{head}{}", self.field)
        } else {
            format!("{head}/{}", escape_json_pointer_token(&self.field))
        };
        self
    }

    /// 将当前字段路径转换为标准 RFC 6901 JSON Pointer 表示（如 `tags[1].code` -> `/tags/1/code`）。
    pub fn to_json_pointer(&self) -> String {
        if self.field.is_empty() {
            return String::new();
        }
        if self.field.starts_with('/') {
            return self.field.clone();
        }

        let mut out = String::with_capacity(self.field.len() + 8);
        let bytes = self.field.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'.' => i += 1,
                b'[' => {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'"' {
                        let start = i;
                        i += 1;
                        let mut escaped = false;
                        while i < bytes.len() {
                            if escaped {
                                escaped = false;
                            } else if bytes[i] == b'\\' {
                                escaped = true;
                            } else if bytes[i] == b'"' {
                                i += 1;
                                break;
                            }
                            i += 1;
                        }
                        let raw_json_str = &self.field[start..i];
                        let decoded = serde_json::from_str::<String>(raw_json_str)
                            .unwrap_or_else(|_| raw_json_str.to_owned());
                        out.push('/');
                        out.push_str(&escape_json_pointer_token(&decoded));
                        if i < bytes.len() && bytes[i] == b']' {
                            i += 1;
                        }
                    } else {
                        let start = i;
                        while i < bytes.len() && bytes[i] != b']' {
                            i += 1;
                        }
                        let seg = &self.field[start..i];
                        out.push('/');
                        out.push_str(&escape_json_pointer_token(seg));
                        if i < bytes.len() && bytes[i] == b']' {
                            i += 1;
                        }
                    }
                }
                _ => {
                    let start = i;
                    while i < bytes.len() && bytes[i] != b'.' && bytes[i] != b'[' {
                        i += 1;
                    }
                    let seg = &self.field[start..i];
                    out.push('/');
                    out.push_str(&escape_json_pointer_token(seg));
                }
            }
        }
        out
    }

    fn estimated_json_bytes(&self) -> usize {
        self.field
            .len()
            .saturating_add(self.code.len())
            .saturating_add(self.message.len())
            .saturating_add(ESTIMATED_VIOLATION_OVERHEAD_BYTES)
    }
}

/// 整次结构化校验共享的 CPU/内存/响应体积预算，用于彻底防御 422 校验 DoS 放大攻击。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationBudget {
    max_violations: usize,
    max_visited_items: usize,
    max_output_bytes: usize,
    visited_items: usize,
    used_bytes: usize,
    truncated: bool,
}

impl Default for ValidationBudget {
    fn default() -> Self {
        Self::default_budget()
    }
}

impl ValidationBudget {
    pub const fn new(
        max_violations: usize,
        max_visited_items: usize,
        max_output_bytes: usize,
    ) -> Self {
        Self {
            max_violations,
            max_visited_items,
            max_output_bytes,
            visited_items: 0,
            used_bytes: 0,
            truncated: false,
        }
    }

    pub const fn default_budget() -> Self {
        Self::new(
            DEFAULT_MAX_VALIDATION_VIOLATIONS,
            DEFAULT_MAX_VALIDATION_ITEMS,
            DEFAULT_MAX_VALIDATION_BYTES,
        )
    }

    pub const fn max_violations(&self) -> usize {
        self.max_violations
    }

    pub const fn max_visited_items(&self) -> usize {
        self.max_visited_items
    }

    pub const fn max_output_bytes(&self) -> usize {
        self.max_output_bytes
    }

    pub const fn visited_items(&self) -> usize {
        self.visited_items
    }

    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// 预算一旦触发截断即进入耗尽态，所有后续校验应立即短路返回。
    pub const fn is_exhausted(&self) -> bool {
        self.truncated
    }

    pub fn mark_truncated(&mut self) {
        self.truncated = true;
    }

    /// 记录遍历单个集合或映射元素；超出 `max_visited_items` 时置位 `truncated` 并返回 `false`。
    pub fn record_visit(&mut self) -> bool {
        if self.truncated {
            return false;
        }
        let next = self.visited_items.saturating_add(1);
        if next > self.max_visited_items {
            self.truncated = true;
            return false;
        }
        self.visited_items = next;
        true
    }

    pub fn can_accept_violation(&self, current_count: usize) -> bool {
        !self.truncated && current_count < self.max_violations
    }

    /// 尝试为一条新违规项记账；超出条数或字节预算时置位 `truncated` 并返回 `false`（首条亦严格受字节预算约束）。
    pub fn try_account_violation(
        &mut self,
        current_count: usize,
        violation: &FieldViolation,
    ) -> bool {
        if self.truncated || current_count >= self.max_violations {
            self.truncated = true;
            return false;
        }
        let est = violation.estimated_json_bytes();
        let next_bytes = self.used_bytes.saturating_add(est);
        if next_bytes > self.max_output_bytes {
            self.truncated = true;
            return false;
        }
        self.used_bytes = next_bytes;
        true
    }
}

/// 预算感知的字段级校验错误集合，保证存在至少一条违规项（或触发截断）时绝不吞掉拒绝。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ValidationErrors {
    violations: Vec<FieldViolation>,
    #[serde(skip)]
    budget: ValidationBudget,
}

impl PartialEq for ValidationErrors {
    fn eq(&self, other: &Self) -> bool {
        self.violations == other.violations
            && self.budget.is_truncated() == other.budget.is_truncated()
    }
}

impl Eq for ValidationErrors {}

impl ValidationErrors {
    pub fn new() -> Self {
        Self::with_budget(ValidationBudget::default())
    }

    pub fn with_budget(budget: ValidationBudget) -> Self {
        Self {
            violations: Vec::new(),
            budget,
        }
    }

    pub fn single(
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let mut errs = Self::new();
        errs.add(field, code, message);
        errs
    }

    pub fn from_violations(violations: impl Into<Vec<FieldViolation>>) -> Self {
        let mut errs = Self::new();
        for violation in violations.into() {
            errs.push(violation);
            if errs.is_exhausted() {
                break;
            }
        }
        errs
    }

    pub fn budget(&self) -> &ValidationBudget {
        &self.budget
    }

    pub fn budget_mut(&mut self) -> &mut ValidationBudget {
        &mut self.budget
    }

    pub fn is_truncated(&self) -> bool {
        self.budget.is_truncated()
    }

    pub fn is_exhausted(&self) -> bool {
        self.budget.is_exhausted()
    }

    pub fn record_visit(&mut self) -> bool {
        self.budget.record_visit()
    }

    pub fn push(&mut self, mut violation: FieldViolation) {
        if violation.field.len() > MAX_VIOLATION_FIELD_BYTES {
            violation.field =
                truncate_utf8_with_marker(&violation.field, MAX_VIOLATION_FIELD_BYTES).into_owned();
        }
        if violation.code.len() > MAX_VIOLATION_CODE_BYTES {
            violation.code =
                truncate_utf8_with_marker(&violation.code, MAX_VIOLATION_CODE_BYTES).into_owned();
        }
        if violation.message.len() > MAX_VIOLATION_MESSAGE_BYTES {
            violation.message =
                truncate_utf8_with_marker(&violation.message, MAX_VIOLATION_MESSAGE_BYTES)
                    .into_owned();
        }
        if self
            .budget
            .try_account_violation(self.violations.len(), &violation)
        {
            self.violations.push(violation);
        }
    }

    pub fn add(
        &mut self,
        field: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) {
        if self.is_exhausted() {
            return;
        }
        self.push(FieldViolation::new(field, code, message));
    }

    pub fn merge(&mut self, other: Self) {
        let other_truncated = other.is_truncated();
        for violation in other.violations {
            if self.is_exhausted() {
                break;
            }
            self.push(violation);
        }
        if other_truncated {
            self.budget.mark_truncated();
        }
    }

    /// 合并子级校验结果。
    ///
    /// 若手写子校验返回 `Err(nested)` 但 `nested.violations` 为空，绝不静默吞掉拒绝，
    /// 而是自动补入默认违规项；若子级已触发截断，必须先合入已收集违规再向上传播截断标记。
    pub fn merge_nested(&mut self, field_prefix: &str, result: Result<(), Self>) {
        let Err(nested) = result else {
            return;
        };
        let nested_truncated = nested.is_truncated();
        if nested.violations.is_empty() {
            let fallback_field = if field_prefix.is_empty() {
                "$"
            } else {
                field_prefix
            };
            self.push(FieldViolation::new(
                fallback_field,
                "invalid_value",
                "nested value failed validation",
            ));
        } else {
            for violation in nested.violations {
                if self.is_exhausted() {
                    break;
                }
                self.push(violation.prefixed(field_prefix));
            }
        }
        if nested_truncated {
            self.budget.mark_truncated();
        }
    }

    /// 按数组下标合并子级校验结果（`[idx]`）。
    pub fn merge_nested_index(&mut self, idx: usize, result: Result<(), Self>) {
        if result.is_ok() {
            return;
        }
        let prefix = format!("[{idx}]");
        self.merge_nested(&prefix, result);
    }

    /// 按映射键合并子级校验结果（始终编码为严格转义段如 `[""]` / `["a.b"]`，绝不丢空键）。
    pub fn merge_nested_key(&mut self, key: &str, result: Result<(), Self>) {
        if result.is_ok() {
            return;
        }
        let prefix = format_map_key_segment(key);
        self.merge_nested(&prefix, result);
    }

    pub fn is_empty(&self) -> bool {
        self.violations.is_empty() && !self.budget.is_truncated()
    }

    pub fn len(&self) -> usize {
        self.violations.len()
    }

    pub fn violations(&self) -> &[FieldViolation] {
        &self.violations
    }

    pub fn into_violations(self) -> Vec<FieldViolation> {
        self.violations
    }

    pub fn into_result(mut self) -> Result<(), Self> {
        if self.violations.is_empty() && !self.budget.is_truncated() {
            Ok(())
        } else {
            if self.violations.is_empty() && self.budget.is_truncated() {
                self.violations.push(FieldViolation::new(
                    "$",
                    "validation_budget_exceeded",
                    "validation halted because input exceeded validation budget",
                ));
            }
            Err(self)
        }
    }

    pub fn into_kastron_error(self) -> KastronError {
        let truncated = self.budget.is_truncated();
        let mut violations = self.violations;
        if violations.is_empty() && truncated {
            violations.push(FieldViolation::new(
                "$",
                "validation_budget_exceeded",
                "validation halted because input exceeded validation budget",
            ));
        }
        let details = if truncated {
            json!({
                "violations": violations,
                "truncated": true,
            })
        } else {
            json!({
                "violations": violations,
            })
        };
        KastronError::unprocessable_entity("request payload validation failed")
            .with_code("validation_failed")
            .with_details(details)
    }
}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.budget.is_truncated() {
            write!(
                f,
                "validation failed with {} field violation(s) (truncated)",
                self.violations.len()
            )
        } else {
            write!(
                f,
                "validation failed with {} field violation(s)",
                self.violations.len()
            )
        }
    }
}

impl std::error::Error for ValidationErrors {}

impl From<FieldViolation> for ValidationErrors {
    fn from(value: FieldViolation) -> Self {
        let mut errs = Self::new();
        errs.push(value);
        errs
    }
}

impl From<Vec<FieldViolation>> for ValidationErrors {
    fn from(violations: Vec<FieldViolation>) -> Self {
        Self::from_violations(violations)
    }
}

impl IntoIterator for ValidationErrors {
    type Item = FieldViolation;
    type IntoIter = std::vec::IntoIter<FieldViolation>;

    fn into_iter(self) -> Self::IntoIter {
        self.violations.into_iter()
    }
}

pub use super::rules::{
    KastronValidate, validate_char_len, validate_collection_len, validate_finite_f32,
    validate_finite_f64, validate_range,
};
