use std::collections::HashSet;

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens, quote};
use syn::parse::ParseStream;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::{Attribute, Expr, Field, Ident, LitStr, Meta, Token, parenthesized, parse_quote};

use crate::unraw_ident_string;

use super::bounds::{verify_length_bounds, verify_range_bounds};
use super::{
    ConditionalValidateRule, LengthRule, ParsedField, RangeRule, SchemaMeta, ValidateRule,
    extract_option_inner_type,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttrTarget {
    Container,
    Field,
}

pub(crate) fn parse_and_clean_field(field: &mut Field) -> syn::Result<ParsedField> {
    let ident = field.ident.clone().expect("checked named struct fields");
    let default_wire_name = unraw_ident_string(&ident);
    let (schema_meta, validations) =
        extract_and_strip_helper_attrs(&mut field.attrs, AttrTarget::Field)?;
    let (serde_rename, has_serde_default) = inspect_field_serde_attrs(&field.attrs)?;
    let wire_name = serde_rename.unwrap_or(default_wire_name);

    let cfg_attrs: Vec<Attribute> = field
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .cloned()
        .collect();
    let option_inner_ty = extract_option_inner_type(&field.ty).cloned();

    validate_field_rule_consistency(&validations)?;

    Ok(ParsedField {
        ident,
        wire_name,
        ty: field.ty.clone(),
        option_inner_ty,
        has_serde_default,
        cfg_attrs,
        validations,
        schema_meta,
    })
}

/// 校验同字段上规则的唯一性与互斥性，杜绝同字段重复 `range`/`length` 导致 Schema 覆盖与运行时语义漂移。
///
/// 分两阶段（先无条件、再条件）检查，确保无论 `#[validate(...)]` 与 `#[cfg_attr(..., validate(...))]` 书写顺序如何都保持一致。
fn validate_field_rule_consistency(rules: &[ConditionalValidateRule]) -> syn::Result<()> {
    let mut seen_unconditional_length = false;
    let mut seen_unconditional_range = false;
    let mut seen_unconditional_non_empty = false;
    let mut seen_unconditional_nested = false;
    let mut seen_unconditional_skip = false;
    let mut seen_any_non_skip_unconditional = false;

    for entry in rules.iter().filter(|r| r.cfg_pred.is_none()) {
        match entry.rule {
            ValidateRule::Length(_) => {
                if seen_unconditional_length {
                    return Err(syn::Error::new(
                        entry.span,
                        "duplicate `length(...)` validation rule on the same field",
                    ));
                }
                seen_unconditional_length = true;
                seen_any_non_skip_unconditional = true;
            }
            ValidateRule::Range(_) => {
                if seen_unconditional_range {
                    return Err(syn::Error::new(
                        entry.span,
                        "duplicate `range(...)` validation rule on the same field",
                    ));
                }
                seen_unconditional_range = true;
                seen_any_non_skip_unconditional = true;
            }
            ValidateRule::NonEmpty => {
                if seen_unconditional_non_empty {
                    return Err(syn::Error::new(
                        entry.span,
                        "duplicate `non_empty` validation rule on the same field",
                    ));
                }
                seen_unconditional_non_empty = true;
                seen_any_non_skip_unconditional = true;
            }
            ValidateRule::Nested => {
                if seen_unconditional_nested {
                    return Err(syn::Error::new(
                        entry.span,
                        "duplicate `nested` validation rule on the same field",
                    ));
                }
                seen_unconditional_nested = true;
                seen_any_non_skip_unconditional = true;
            }
            ValidateRule::Skip => {
                if seen_unconditional_skip {
                    return Err(syn::Error::new(
                        entry.span,
                        "duplicate `skip` validation rule on the same field",
                    ));
                }
                seen_unconditional_skip = true;
            }
        }
    }

    if seen_unconditional_skip && seen_any_non_skip_unconditional {
        let skip_span = rules
            .iter()
            .find(|r| r.cfg_pred.is_none() && matches!(r.rule, ValidateRule::Skip))
            .map_or_else(Span::call_site, |r| r.span);
        return Err(syn::Error::new(
            skip_span,
            "`#[validate(skip)]` cannot be combined with other validation rules on the same field",
        ));
    }

    let mut seen_cond_keys: HashSet<(String, &'static str)> = HashSet::new();
    let mut seen_cond_skip: HashSet<String> = HashSet::new();
    let mut seen_cond_non_skip: HashSet<String> = HashSet::new();

    for entry in rules {
        let Some(pred) = &entry.cfg_pred else {
            continue;
        };
        let kind = match entry.rule {
            ValidateRule::Length(_) => "length",
            ValidateRule::Range(_) => "range",
            ValidateRule::NonEmpty => "non_empty",
            ValidateRule::Nested => "nested",
            ValidateRule::Skip => "skip",
        };
        let pred_key = pred.to_string();
        let dup_with_unconditional = match entry.rule {
            ValidateRule::Length(_) => seen_unconditional_length,
            ValidateRule::Range(_) => seen_unconditional_range,
            ValidateRule::NonEmpty => seen_unconditional_non_empty,
            ValidateRule::Nested => seen_unconditional_nested,
            ValidateRule::Skip => seen_unconditional_skip,
        };
        if dup_with_unconditional || !seen_cond_keys.insert((pred_key.clone(), kind)) {
            return Err(syn::Error::new(
                entry.span,
                format!("duplicate `{kind}` validation rule on the same field"),
            ));
        }
        if matches!(entry.rule, ValidateRule::Skip) {
            if seen_any_non_skip_unconditional || seen_cond_non_skip.contains(&pred_key) {
                return Err(syn::Error::new(
                    entry.span,
                    "`#[validate(skip)]` cannot be combined with other validation rules on the same field",
                ));
            }
            seen_cond_skip.insert(pred_key);
        } else {
            if seen_unconditional_skip || seen_cond_skip.contains(&pred_key) {
                return Err(syn::Error::new(
                    entry.span,
                    "`#[validate(skip)]` cannot be combined with other validation rules on the same field",
                ));
            }
            seen_cond_non_skip.insert(pred_key);
        }
    }

    Ok(())
}

/// 严检容器级 `#[serde(...)]`，凡可能改变线上 JSON 形状的容器属性均给出清晰诊断提示手写 Schema。
pub(crate) fn inspect_container_serde_attrs(attrs: &[Attribute]) -> syn::Result<()> {
    for attr in attrs {
        if attr.path().is_ident("serde") {
            validate_container_serde_meta_stream(attr)?;
        } else if attr.path().is_ident("cfg_attr") {
            inspect_cfg_attr_for_serde(attr, AttrTarget::Container)?;
        }
    }
    Ok(())
}

fn validate_container_serde_meta_stream(attr: &Attribute) -> syn::Result<()> {
    attr.parse_nested_meta(|meta| {
        if meta.path.is_ident("crate") || meta.path.is_ident("bound") {
            consume_optional_meta_value(&meta)?;
            return Ok(());
        }
        let name = meta
            .path
            .get_ident()
            .map(unraw_ident_string)
            .unwrap_or_else(|| meta.path.to_token_stream().to_string());
        Err(syn::Error::new(
            meta.path.span(),
            format!(
                "unsupported `#[serde({name})]` container attribute on `#[kastron::schema]`; implement `KastronSchema` and `KastronValidate` manually so OpenAPI schema and runtime validation stay consistent"
            ),
        ))
    })
}

/// 严检字段级 `#[serde(...)]`，仅放行简式 `rename = "..."`、`default` 与不影响线上格式的 `bound(...)`。
fn inspect_field_serde_attrs(attrs: &[Attribute]) -> syn::Result<(Option<String>, bool)> {
    let mut rename = None;
    let mut has_default = false;

    for attr in attrs {
        if attr.path().is_ident("cfg_attr") {
            inspect_cfg_attr_for_serde(attr, AttrTarget::Field)?;
            continue;
        }
        if !attr.path().is_ident("serde") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if meta.path.is_ident("rename") {
                if meta.input.peek(Token![=]) {
                    let _ = meta.input.parse::<Token![=]>()?;
                    let lit: LitStr = meta.input.parse().map_err(|_| {
                        syn::Error::new(
                            meta.path.span(),
                            "expected string literal for `#[serde(rename = \"...\")]`",
                        )
                    })?;
                    rename = Some(lit.value());
                    Ok(())
                } else {
                    Err(syn::Error::new(
                        meta.path.span(),
                        "directional `#[serde(rename(...))]` is not supported on `#[kastron::schema]`; use `#[serde(rename = \"name\")]` or implement `KastronSchema` and `KastronValidate` manually",
                    ))
                }
            } else if meta.path.is_ident("default") {
                has_default = true;
                consume_optional_meta_value(&meta)?;
                Ok(())
            } else if meta.path.is_ident("bound") {
                consume_optional_meta_value(&meta)?;
                Ok(())
            } else {
                let name = meta
                    .path
                    .get_ident()
                    .map(unraw_ident_string)
                    .unwrap_or_else(|| meta.path.to_token_stream().to_string());
                Err(syn::Error::new(
                    meta.path.span(),
                    format!(
                        "unsupported `#[serde({name})]` field attribute on `#[kastron::schema]`; implement `KastronSchema` and `KastronValidate` manually so OpenAPI schema and runtime validation stay consistent"
                    ),
                ))
            }
        })?;
    }

    Ok((rename, has_default))
}

fn inspect_cfg_attr_for_serde(attr: &Attribute, target: AttrTarget) -> syn::Result<()> {
    attr.parse_args_with(|input: ParseStream<'_>| {
        let _pred: Meta = input.parse()?;
        if !input.peek(Token![,]) {
            return Ok(());
        }
        let _ = input.parse::<Token![,]>()?;
        let nested: Punctuated<Meta, Token![,]> = Punctuated::parse_terminated(input)?;
        for meta in nested {
            if meta.path().is_ident("serde") {
                let scope = match target {
                    AttrTarget::Container => "container",
                    AttrTarget::Field => "field",
                };
                return Err(syn::Error::new_spanned(
                    meta,
                    format!(
                        "`#[cfg_attr(..., serde(...))]` is not supported on `#[kastron::schema]` {scope}s because conditional wire-format changes drift from static schema; use field-level `#[cfg(...)]` or implement `KastronSchema` manually"
                    ),
                ));
            }
            if meta.path().is_ident("cfg_attr") {
                let inner_attr: Attribute = parse_quote! { #[#meta] };
                inspect_cfg_attr_for_serde(&inner_attr, target)?;
            }
        }
        Ok(())
    })
}

fn consume_optional_meta_value(meta: &syn::meta::ParseNestedMeta<'_>) -> syn::Result<()> {
    if meta.input.peek(Token![=]) {
        let _ = meta.input.parse::<Token![=]>()?;
        let _ = meta.input.parse::<Expr>()?;
    } else if meta.input.peek(syn::token::Paren) {
        let content;
        parenthesized!(content in meta.input);
        let _ = content.parse::<TokenStream>()?;
    }
    Ok(())
}

/// 统一消费并剥离 `#[schema(...)]`、`#[validate(...)]` 以及嵌套在 `#[cfg_attr(pred, ...)]` 内的同名辅助属性，
/// 杜绝条件编译开启时残留未知辅助属性导致编译失败。
pub(crate) fn extract_and_strip_helper_attrs(
    attrs: &mut Vec<Attribute>,
    target: AttrTarget,
) -> syn::Result<(SchemaMeta, Vec<ConditionalValidateRule>)> {
    let mut meta_out = SchemaMeta::default();
    let mut rules_out = Vec::new();
    let mut retained = Vec::with_capacity(attrs.len());

    for attr in attrs.drain(..) {
        if attr.path().is_ident("schema") {
            attr.parse_args_with(|input: ParseStream<'_>| {
                parse_schema_meta_args(input, None, &mut meta_out)
            })?;
            continue;
        }
        if attr.path().is_ident("validate") {
            if target == AttrTarget::Container {
                return Err(syn::Error::new_spanned(
                    attr,
                    "`#[validate(...)]` can only be applied to struct fields",
                ));
            }
            attr.parse_args_with(|input: ParseStream<'_>| {
                parse_validate_args(input, None, &mut rules_out)
            })?;
            continue;
        }
        if attr.path().is_ident("cfg_attr") {
            if let Some(rebuilt) =
                process_cfg_attr(&attr, None, target, &mut meta_out, &mut rules_out)?
            {
                retained.push(rebuilt);
            }
            continue;
        }
        retained.push(attr);
    }

    *attrs = retained;
    Ok((meta_out, rules_out))
}

fn process_cfg_attr(
    attr: &Attribute,
    outer_pred: Option<&TokenStream>,
    target: AttrTarget,
    meta_out: &mut SchemaMeta,
    rules_out: &mut Vec<ConditionalValidateRule>,
) -> syn::Result<Option<Attribute>> {
    let mut kept_nested: Vec<Meta> = Vec::new();
    let mut parsed_pred: Option<Meta> = None;

    attr.parse_args_with(|input: ParseStream<'_>| {
        let pred: Meta = input.parse()?;
        let combined_pred = combine_cfg_predicates(outer_pred, &pred.to_token_stream());
        parsed_pred = Some(pred);

        if !input.peek(Token![,]) {
            return Ok(());
        }
        let _ = input.parse::<Token![,]>()?;
        let nested: Punctuated<Meta, Token![,]> = Punctuated::parse_terminated(input)?;
        for meta in nested {
            if meta.path().is_ident("schema") {
                let Meta::List(list) = meta else {
                    return Err(syn::Error::new_spanned(
                        meta,
                        "expected `schema(example = ..., description = ...)` inside `#[cfg_attr(...)]`",
                    ));
                };
                syn::parse::Parser::parse2(
                    |s: ParseStream<'_>| {
                        parse_schema_meta_args(s, Some(combined_pred.clone()), meta_out)
                    },
                    list.tokens,
                )?;
            } else if meta.path().is_ident("validate") {
                if target == AttrTarget::Container {
                    return Err(syn::Error::new_spanned(
                        meta,
                        "`validate(...)` can only be applied to struct fields",
                    ));
                }
                let Meta::List(list) = meta else {
                    return Err(syn::Error::new_spanned(
                        meta,
                        "expected `validate(...)` inside `#[cfg_attr(...)]`",
                    ));
                };
                syn::parse::Parser::parse2(
                    |s: ParseStream<'_>| {
                        parse_validate_args(s, Some(combined_pred.clone()), rules_out)
                    },
                    list.tokens,
                )?;
            } else if meta.path().is_ident("cfg_attr") {
                let nested_attr: Attribute = parse_quote! { #[#meta] };
                if let Some(rebuilt) = process_cfg_attr(
                    &nested_attr,
                    Some(&combined_pred),
                    target,
                    meta_out,
                    rules_out,
                )? {
                    kept_nested.push(rebuilt.meta);
                }
            } else {
                kept_nested.push(meta);
            }
        }
        Ok(())
    })?;

    if kept_nested.is_empty() {
        Ok(None)
    } else {
        let pred = parsed_pred.expect("parsed cfg_attr predicate");
        Ok(Some(parse_quote! { #[cfg_attr(#pred, #(#kept_nested),*)] }))
    }
}

fn combine_cfg_predicates(outer: Option<&TokenStream>, inner: &TokenStream) -> TokenStream {
    match outer {
        Some(o) => quote! { all(#o, #inner) },
        None => inner.clone(),
    }
}

fn parse_schema_meta_args(
    input: ParseStream<'_>,
    cfg_pred: Option<TokenStream>,
    meta_out: &mut SchemaMeta,
) -> syn::Result<()> {
    while !input.is_empty() {
        let key: Ident = input.parse()?;
        let key_str = unraw_ident_string(&key);
        input.parse::<Token![=]>()?;

        match key_str.as_str() {
            "description" => {
                if cfg_pred.is_none() && meta_out.descriptions.iter().any(|(c, _)| c.is_none()) {
                    return Err(syn::Error::new(
                        key.span(),
                        "duplicate `description` in `#[schema(...)]`",
                    ));
                }
                let lit: LitStr = input.parse().map_err(|_| {
                    syn::Error::new(input.span(), "expected string literal for `description`")
                })?;
                meta_out.descriptions.push((cfg_pred.clone(), lit));
            }
            "example" => {
                if cfg_pred.is_none() && meta_out.examples.iter().any(|(c, _)| c.is_none()) {
                    return Err(syn::Error::new(
                        key.span(),
                        "duplicate `example` in `#[schema(...)]`",
                    ));
                }
                meta_out
                    .examples
                    .push((cfg_pred.clone(), input.parse::<Expr>()?));
            }
            other => {
                return Err(syn::Error::new(
                    key.span(),
                    format!(
                        "unknown `#[schema(...)]` attribute key `{other}`; supported keys: `example`, `description`"
                    ),
                ));
            }
        }

        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }
    Ok(())
}

fn parse_validate_args(
    input: ParseStream<'_>,
    cfg_pred: Option<TokenStream>,
    rules: &mut Vec<ConditionalValidateRule>,
) -> syn::Result<()> {
    if input.is_empty() {
        return Err(syn::Error::new(
            Span::call_site(),
            "empty `#[validate()]` attribute; expected `length(...)`, `range(...)`, `non_empty`, `nested`, or `skip`",
        ));
    }
    while !input.is_empty() {
        let rule_ident: Ident = input.parse()?;
        let rule_name = unraw_ident_string(&rule_ident);
        match rule_name.as_str() {
            "length" => {
                let content;
                parenthesized!(content in input);
                let (min, max) = parse_min_max_args(&content, rule_ident.span(), "length")?;
                verify_length_bounds(&min, &max, rule_ident.span())?;
                rules.push(ConditionalValidateRule {
                    cfg_pred: cfg_pred.clone(),
                    rule: ValidateRule::Length(LengthRule { min, max }),
                    span: rule_ident.span(),
                });
            }
            "range" => {
                let content;
                parenthesized!(content in input);
                let (min, max) = parse_min_max_args(&content, rule_ident.span(), "range")?;
                verify_range_bounds(&min, &max, rule_ident.span())?;
                rules.push(ConditionalValidateRule {
                    cfg_pred: cfg_pred.clone(),
                    rule: ValidateRule::Range(RangeRule { min, max }),
                    span: rule_ident.span(),
                });
            }
            "non_empty" => {
                if input.peek(syn::token::Paren) {
                    return Err(syn::Error::new(
                        rule_ident.span(),
                        "`non_empty` does not take arguments",
                    ));
                }
                rules.push(ConditionalValidateRule {
                    cfg_pred: cfg_pred.clone(),
                    rule: ValidateRule::NonEmpty,
                    span: rule_ident.span(),
                });
            }
            "nested" => {
                if input.peek(syn::token::Paren) {
                    return Err(syn::Error::new(
                        rule_ident.span(),
                        "`nested` does not take arguments",
                    ));
                }
                rules.push(ConditionalValidateRule {
                    cfg_pred: cfg_pred.clone(),
                    rule: ValidateRule::Nested,
                    span: rule_ident.span(),
                });
            }
            "skip" => {
                if input.peek(syn::token::Paren) {
                    return Err(syn::Error::new(
                        rule_ident.span(),
                        "`skip` does not take arguments",
                    ));
                }
                rules.push(ConditionalValidateRule {
                    cfg_pred: cfg_pred.clone(),
                    rule: ValidateRule::Skip,
                    span: rule_ident.span(),
                });
            }
            other => {
                return Err(syn::Error::new(
                    rule_ident.span(),
                    format!(
                        "unknown `#[validate(...)]` rule `{other}`; supported rules: `length`, `range`, `non_empty`, `nested`, `skip`"
                    ),
                ));
            }
        }

        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }
    Ok(())
}

fn parse_min_max_args(
    input: ParseStream<'_>,
    rule_span: Span,
    rule_name: &str,
) -> syn::Result<(Option<Expr>, Option<Expr>)> {
    let mut min: Option<Expr> = None;
    let mut max: Option<Expr> = None;

    while !input.is_empty() {
        let key: Ident = input.parse()?;
        let key_str = unraw_ident_string(&key);
        input.parse::<Token![=]>()?;

        match key_str.as_str() {
            "min" => {
                if min.is_some() {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("duplicate `min` in `{rule_name}(...)`"),
                    ));
                }
                min = Some(input.parse::<Expr>()?);
            }
            "max" => {
                if max.is_some() {
                    return Err(syn::Error::new(
                        key.span(),
                        format!("duplicate `max` in `{rule_name}(...)`"),
                    ));
                }
                max = Some(input.parse::<Expr>()?);
            }
            other => {
                return Err(syn::Error::new(
                    key.span(),
                    format!("unknown key `{other}` in `{rule_name}(...)`; expected `min` or `max`"),
                ));
            }
        }

        if !input.is_empty() {
            input.parse::<Token![,]>()?;
        }
    }

    if min.is_none() && max.is_none() {
        return Err(syn::Error::new(
            rule_span,
            format!("`{rule_name}(...)` requires at least one of `min = ...` or `max = ...`"),
        ));
    }

    Ok((min, max))
}
