use proc_macro2::TokenStream;
use quote::quote;
use syn::{Attribute, ItemStruct, Path};

use super::{ParsedField, SchemaMeta, ValidateRule, add_trait_bounds_to_generics};

pub(crate) fn build_kastron_schema_impl(
    item_struct: &ItemStruct,
    kastron_path: &Path,
    schema_name_str: &str,
    struct_meta: &SchemaMeta,
    cfg_attrs: &[Attribute],
    fields: &[ParsedField],
) -> TokenStream {
    let struct_ident = &item_struct.ident;
    let is_generic = !item_struct.generics.params.is_empty();
    let generics =
        add_trait_bounds_to_generics(item_struct, quote! { #kastron_path::KastronSchema });
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let mut needs_range_helper = false;
    let mut needs_skip_relax_helper = false;
    let mut required_pushes = Vec::new();
    let mut prop_builders = Vec::with_capacity(fields.len());

    for field in fields {
        let wire_name = &field.wire_name;
        let field_cfgs = &field.cfg_attrs;

        if field.option_inner_ty.is_none() && !field.has_serde_default {
            required_pushes.push(quote! {
                #(#field_cfgs)*
                __kastron_required.push(
                    #kastron_path::serde_json::Value::String(::std::string::String::from(#wire_name)),
                );
            });
        }

        let base_schema_expr = match &field.option_inner_ty {
            Some(inner_ty) => quote! {
                <#inner_ty as #kastron_path::KastronSchema>::json_schema_with(__kastron_ctx)
            },
            None => {
                let field_ty = &field.ty;
                quote! {
                    <#field_ty as #kastron_path::KastronSchema>::json_schema_with(__kastron_ctx)
                }
            }
        };

        let mut inner_mutations = Vec::new();

        // 先应用 `length(...)` 与 `range(...)`，再应用 `non_empty`，确保 `non_empty` 不会覆盖更严格的 `minLength`。
        for entry in &field.validations {
            let cfg_wrap = entry.cfg_pred.as_ref().map(|pred| quote! { #[cfg(#pred)] });
            match &entry.rule {
                ValidateRule::Length(len_rule) => {
                    let mut stmts = Vec::new();
                    if let Some(min_e) = &len_rule.min {
                        stmts.push(build_len_schema_insert(kastron_path, min_e, true));
                    }
                    if let Some(max_e) = &len_rule.max {
                        stmts.push(build_len_schema_insert(kastron_path, max_e, false));
                    }
                    inner_mutations.push(quote! {
                        #cfg_wrap
                        {
                            #(#stmts)*
                        }
                    });
                }
                ValidateRule::Range(range_rule) => {
                    needs_range_helper = true;
                    // 显式按字段标量类型绑定边界表达式，避免无后缀大整数回退 `i32` 溢出，
                    // 并经由 `__KastronInsertRangeBound` 走 `try_insert_i128_bound`/`try_insert_u128_bound`，绝不触发 `json!` panic。
                    let scalar_ty = field.option_inner_ty.as_ref().unwrap_or(&field.ty);
                    let mut stmts = Vec::new();
                    if let Some(min_e) = &range_rule.min {
                        stmts.push(quote! {
                            let __kastron_min_val: #scalar_ty = #min_e;
                            if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                                __KastronInsertRangeBound::__kastron_insert_range_bound(
                                    &__kastron_min_val,
                                    __map,
                                    "minimum",
                                );
                            }
                        });
                    }
                    if let Some(max_e) = &range_rule.max {
                        stmts.push(quote! {
                            let __kastron_max_val: #scalar_ty = #max_e;
                            if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                                __KastronInsertRangeBound::__kastron_insert_range_bound(
                                    &__kastron_max_val,
                                    __map,
                                    "maximum",
                                );
                            }
                        });
                    }
                    inner_mutations.push(quote! {
                        #cfg_wrap
                        {
                            #(#stmts)*
                        }
                    });
                }
                ValidateRule::NonEmpty | ValidateRule::Nested | ValidateRule::Skip => {}
            }
        }

        for entry in &field.validations {
            if matches!(entry.rule, ValidateRule::NonEmpty) {
                let cfg_wrap = entry.cfg_pred.as_ref().map(|pred| quote! { #[cfg(#pred)] });
                let key_select = build_len_keyword_selector(
                    kastron_path,
                    "minItems",
                    "minProperties",
                    "minLength",
                );
                inner_mutations.push(quote! {
                    #cfg_wrap
                    {
                        if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                            let __key = #key_select;
                            let __already_stricter = __map
                                .get(__key)
                                .and_then(#kastron_path::serde_json::Value::as_u64)
                                .is_some_and(|v| v >= 1);
                            if !__already_stricter {
                                __map.insert(
                                    ::std::string::String::from(__key),
                                    #kastron_path::serde_json::json!(1usize),
                                );
                            }
                        }
                    }
                });
            }
        }

        // 审计 H2：显式 `#[validate(skip)]` 字段同步放宽 Schema 约束并标记 `x-kastron-validation-skipped`，
        // 避免 OpenAPI 承诺运行期已被跳过的子类型校验规则。
        if field.has_unconditional_skip() {
            needs_skip_relax_helper = true;
            inner_mutations.push(quote! {
                __kastron_relax_skipped_schema(&mut __prop_schema);
            });
        } else {
            for pred in field.conditional_skip_preds() {
                needs_skip_relax_helper = true;
                inner_mutations.push(quote! {
                    #[cfg(#pred)]
                    {
                        __kastron_relax_skipped_schema(&mut __prop_schema);
                    }
                });
            }
        }

        // 先在内层类型上注入约束，再对 `Option<T>` 调用 `make_nullable_schema`，
        // 使得当值为 `null` 时合法通过，非 `null` 时仍保留精确的 OpenAPI 3.1 约束。
        let nullable_step = if field.option_inner_ty.is_some() {
            quote! { __prop_schema = #kastron_path::make_nullable_schema(__prop_schema); }
        } else {
            TokenStream::new()
        };

        let mut outer_mutations = Vec::new();
        if field.has_unconditional_skip() {
            outer_mutations.push(quote! {
                if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                    __map.insert(
                        ::std::string::String::from("x-kastron-validation-skipped"),
                        #kastron_path::serde_json::Value::Bool(true),
                    );
                }
            });
        } else {
            for pred in field.conditional_skip_preds() {
                outer_mutations.push(quote! {
                    #[cfg(#pred)]
                    if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                        __map.insert(
                            ::std::string::String::from("x-kastron-validation-skipped"),
                            #kastron_path::serde_json::Value::Bool(true),
                        );
                    }
                });
            }
        }

        for (cfg_pred, desc) in &field.schema_meta.descriptions {
            let cfg_wrap = cfg_pred.as_ref().map(|p| quote! { #[cfg(#p)] });
            outer_mutations.push(quote! {
                #cfg_wrap
                if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                    __map.insert(
                        ::std::string::String::from("description"),
                        #kastron_path::serde_json::Value::String(::std::string::String::from(#desc)),
                    );
                }
            });
        }
        for (cfg_pred, ex) in &field.schema_meta.examples {
            let cfg_wrap = cfg_pred.as_ref().map(|p| quote! { #[cfg(#p)] });
            outer_mutations.push(quote! {
                #cfg_wrap
                if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
                    __map.insert(
                        ::std::string::String::from("example"),
                        #kastron_path::serde_json::json!(#ex),
                    );
                }
            });
        }

        prop_builders.push(quote! {
            #(#field_cfgs)*
            {
                #[allow(unused_mut)]
                let mut __prop_schema = #base_schema_expr;
                #(#inner_mutations)*
                #nullable_step
                #(#outer_mutations)*
                __kastron_props.insert(::std::string::String::from(#wire_name), __prop_schema);
            }
        });
    }

    let struct_desc_inserts: Vec<TokenStream> = struct_meta
        .descriptions
        .iter()
        .map(|(cfg_pred, desc)| {
            let cfg_wrap = cfg_pred.as_ref().map(|p| quote! { #[cfg(#p)] });
            quote! {
                #cfg_wrap
                __kastron_root.insert(
                    ::std::string::String::from("description"),
                    #kastron_path::serde_json::Value::String(::std::string::String::from(#desc)),
                );
            }
        })
        .collect();

    let struct_ex_inserts: Vec<TokenStream> = struct_meta
        .examples
        .iter()
        .map(|(cfg_pred, ex)| {
            let cfg_wrap = cfg_pred.as_ref().map(|p| quote! { #[cfg(#p)] });
            quote! {
                #cfg_wrap
                __kastron_root.insert(
                    ::std::string::String::from("example"),
                    #kastron_path::serde_json::json!(#ex),
                );
            }
        })
        .collect();

    let example_body = build_struct_example_body(kastron_path, struct_meta, fields, is_generic);

    let range_helper = if needs_range_helper {
        build_range_bound_helper(kastron_path)
    } else {
        TokenStream::new()
    };
    let skip_relax_helper = if needs_skip_relax_helper {
        build_skip_relax_helper(kastron_path)
    } else {
        TokenStream::new()
    };

    quote! {
        #(#cfg_attrs)*
        const _: () = {
            #range_helper
            #skip_relax_helper

            impl #impl_generics #kastron_path::KastronSchema for #struct_ident #ty_generics #where_clause {
                fn schema_name() -> &'static str {
                    #schema_name_str
                }

                fn json_schema() -> #kastron_path::serde_json::Value {
                    <Self as #kastron_path::KastronSchema>::root_json_schema()
                }

                fn json_schema_with(
                    __kastron_ctx: &mut #kastron_path::SchemaContext,
                ) -> #kastron_path::serde_json::Value {
                    __kastron_ctx.build_named(
                        <Self as #kastron_path::KastronSchema>::schema_name(),
                        |__kastron_ctx| {
                            let _ = &__kastron_ctx;
                            #[allow(unused_mut)]
                            let mut __kastron_props = #kastron_path::serde_json::Map::new();
                            #(#prop_builders)*

                            let mut __kastron_root = #kastron_path::serde_json::Map::new();
                            __kastron_root.insert(
                                ::std::string::String::from("type"),
                                #kastron_path::serde_json::Value::String(
                                    ::std::string::String::from("object"),
                                ),
                            );

                            #[allow(unused_mut)]
                            let mut __kastron_required: ::std::vec::Vec<#kastron_path::serde_json::Value> =
                                ::std::vec::Vec::new();
                            #(#required_pushes)*
                            if !__kastron_required.is_empty() {
                                __kastron_root.insert(
                                    ::std::string::String::from("required"),
                                    #kastron_path::serde_json::Value::Array(__kastron_required),
                                );
                            }

                            __kastron_root.insert(
                                ::std::string::String::from("properties"),
                                #kastron_path::serde_json::Value::Object(__kastron_props),
                            );
                            #(#struct_desc_inserts)*
                            #(#struct_ex_inserts)*
                            #kastron_path::serde_json::Value::Object(__kastron_root)
                        },
                    )
                }

                fn example() -> ::core::option::Option<#kastron_path::serde_json::Value> {
                    #example_body
                }
            }
        };
    }
}

fn build_len_keyword_selector(
    kastron_path: &Path,
    arr_key: &str,
    obj_key: &str,
    str_key: &str,
) -> TokenStream {
    // 兼容可空类型数组 `["array", "null"]` / `["object", "null"]`，避免组合或可空集合别名误落入 `minLength`。
    quote! {{
        let __resolved_type: ::core::option::Option<&str> = match __map.get("type") {
            ::core::option::Option::Some(#kastron_path::serde_json::Value::String(s)) => {
                ::core::option::Option::Some(s.as_str())
            }
            ::core::option::Option::Some(#kastron_path::serde_json::Value::Array(arr)) => arr
                .iter()
                .filter_map(#kastron_path::serde_json::Value::as_str)
                .find(|t| *t != "null"),
            _ => ::core::option::Option::None,
        };
        match __resolved_type {
            ::core::option::Option::Some("array") => #arr_key,
            ::core::option::Option::Some("object") => #obj_key,
            _ => #str_key,
        }
    }}
}

fn build_len_schema_insert(
    kastron_path: &Path,
    bound_expr: &syn::Expr,
    is_min: bool,
) -> TokenStream {
    let (arr_key, obj_key, str_key) = if is_min {
        ("minItems", "minProperties", "minLength")
    } else {
        ("maxItems", "maxProperties", "maxLength")
    };
    let key_select = build_len_keyword_selector(kastron_path, arr_key, obj_key, str_key);
    quote! {
        let __kastron_bound_len: usize = #bound_expr;
        if let #kastron_path::serde_json::Value::Object(__map) = &mut __prop_schema {
            let __key = #key_select;
            __map.insert(
                ::std::string::String::from(__key),
                #kastron_path::serde_json::json!(__kastron_bound_len),
            );
        }
    }
}

/// 审计 H3：安全写入数值范围关键词。`i128`/`u128` 经由公开的 `try_insert_i128_bound`/`try_insert_u128_bound`，
/// 超出 `serde_json` 精确 64 位整数范围时降级为精确十进制扩展字段，绝不触发 `json!` panic。
fn build_range_bound_helper(kastron_path: &Path) -> TokenStream {
    quote! {
        #[allow(dead_code)]
        trait __KastronInsertRangeBound {
            fn __kastron_insert_range_bound(
                &self,
                map: &mut #kastron_path::serde_json::Map<
                    ::std::string::String,
                    #kastron_path::serde_json::Value,
                >,
                keyword: &str,
            );
        }

        macro_rules! __kastron_impl_signed_bound {
            ($($ty:ty),* $(,)?) => {
                $(
                    impl __KastronInsertRangeBound for $ty {
                        #[inline]
                        fn __kastron_insert_range_bound(
                            &self,
                            map: &mut #kastron_path::serde_json::Map<
                                ::std::string::String,
                                #kastron_path::serde_json::Value,
                            >,
                            keyword: &str,
                        ) {
                            if #kastron_path::try_insert_i128_bound(map, keyword, *self as i128).is_err() {
                                map.insert(
                                    ::std::format!("x-kastron-{keyword}-exact"),
                                    #kastron_path::serde_json::Value::String(
                                        ::std::string::ToString::to_string(self),
                                    ),
                                );
                            }
                        }
                    }
                )*
            };
        }

        macro_rules! __kastron_impl_unsigned_bound {
            ($($ty:ty),* $(,)?) => {
                $(
                    impl __KastronInsertRangeBound for $ty {
                        #[inline]
                        fn __kastron_insert_range_bound(
                            &self,
                            map: &mut #kastron_path::serde_json::Map<
                                ::std::string::String,
                                #kastron_path::serde_json::Value,
                            >,
                            keyword: &str,
                        ) {
                            if #kastron_path::try_insert_u128_bound(map, keyword, *self as u128).is_err() {
                                map.insert(
                                    ::std::format!("x-kastron-{keyword}-exact"),
                                    #kastron_path::serde_json::Value::String(
                                        ::std::string::ToString::to_string(self),
                                    ),
                                );
                            }
                        }
                    }
                )*
            };
        }

        __kastron_impl_signed_bound!(i8, i16, i32, i64, i128, isize);
        __kastron_impl_unsigned_bound!(u8, u16, u32, u64, u128, usize);

        impl __KastronInsertRangeBound for f32 {
            #[inline]
            fn __kastron_insert_range_bound(
                &self,
                map: &mut #kastron_path::serde_json::Map<
                    ::std::string::String,
                    #kastron_path::serde_json::Value,
                >,
                keyword: &str,
            ) {
                if self.is_finite() {
                    if let ::core::option::Option::Some(num) =
                        #kastron_path::serde_json::Number::from_f64(::core::primitive::f64::from(*self))
                    {
                        map.insert(
                            ::std::string::String::from(keyword),
                            #kastron_path::serde_json::Value::Number(num),
                        );
                    }
                }
            }
        }

        impl __KastronInsertRangeBound for f64 {
            #[inline]
            fn __kastron_insert_range_bound(
                &self,
                map: &mut #kastron_path::serde_json::Map<
                    ::std::string::String,
                    #kastron_path::serde_json::Value,
                >,
                keyword: &str,
            ) {
                if self.is_finite() {
                    if let ::core::option::Option::Some(num) =
                        #kastron_path::serde_json::Number::from_f64(*self)
                    {
                        map.insert(
                            ::std::string::String::from(keyword),
                            #kastron_path::serde_json::Value::Number(num),
                        );
                    }
                }
            }
        }
    }
}

/// 递归剥离被 `#[validate(skip)]` 跳过字段上的验证关键词（保留结构类型形状），遇 `$ref` 时降级为无约束对象，
/// 保证 OpenAPI Schema 绝不声明运行期已被跳过的校验规则。
fn build_skip_relax_helper(kastron_path: &Path) -> TokenStream {
    quote! {
        #[allow(dead_code)]
        fn __kastron_relax_skipped_schema(schema: &mut #kastron_path::serde_json::Value) {
            let #kastron_path::serde_json::Value::Object(map) = schema else {
                return;
            };
            if map.contains_key("$ref") {
                map.clear();
                return;
            }
            for kw in [
                "minLength",
                "maxLength",
                "minimum",
                "maximum",
                "exclusiveMinimum",
                "exclusiveMaximum",
                "minItems",
                "maxItems",
                "minProperties",
                "maxProperties",
                "uniqueItems",
                "pattern",
                "multipleOf",
                "enum",
                "const",
                "not",
            ] {
                map.remove(kw);
            }
            if let ::core::option::Option::Some(#kastron_path::serde_json::Value::Object(props)) =
                map.get_mut("properties")
            {
                for val in props.values_mut() {
                    __kastron_relax_skipped_schema(val);
                }
            }
            if let ::core::option::Option::Some(items) = map.get_mut("items") {
                __kastron_relax_skipped_schema(items);
            }
            if let ::core::option::Option::Some(add) = map.get_mut("additionalProperties") {
                __kastron_relax_skipped_schema(add);
            }
            for comb in ["anyOf", "oneOf", "allOf"] {
                if let ::core::option::Option::Some(#kastron_path::serde_json::Value::Array(arr)) =
                    map.get_mut(comb)
                {
                    for branch in arr.iter_mut() {
                        __kastron_relax_skipped_schema(branch);
                    }
                }
            }
        }
    }
}

/// 组装结构体级 `example()`：带线程局部重入深度保护，防止自引用或互递归结构体生成示例时栈溢出。
fn build_struct_example_body(
    kastron_path: &Path,
    struct_meta: &SchemaMeta,
    fields: &[ParsedField],
    is_generic: bool,
) -> TokenStream {
    let max_depth: u8 = if is_generic { 8 } else { 1 };

    let struct_level_override: Vec<TokenStream> = struct_meta
        .examples
        .iter()
        .map(|(cfg_pred, ex)| {
            let cfg_wrap = cfg_pred.as_ref().map(|p| quote! { #[cfg(#p)] });
            quote! {
                #cfg_wrap
                return ::core::option::Option::Some(#kastron_path::serde_json::json!(#ex));
            }
        })
        .collect();

    if fields.is_empty() {
        return quote! {
            #(#struct_level_override)*
            ::core::option::Option::None
        };
    }

    let mut steps = Vec::with_capacity(fields.len());
    for field in fields {
        let wire_name = &field.wire_name;
        let field_cfgs = &field.cfg_attrs;

        let explicit_checks: Vec<TokenStream> = field
            .schema_meta
            .examples
            .iter()
            .map(|(cfg_pred, ex)| {
                let cfg_wrap = cfg_pred.as_ref().map(|p| quote! { #[cfg(#p)] });
                quote! {
                    #cfg_wrap
                    {
                        __explicit_field_ex =
                            ::core::option::Option::Some(#kastron_path::serde_json::json!(#ex));
                    }
                }
            })
            .collect();

        let fallback_branch = if let Some(inner_ty) = &field.option_inner_ty {
            quote! {
                match <#inner_ty as #kastron_path::KastronSchema>::example() {
                    ::core::option::Option::Some(__sub_ex) => {
                        __has_any_source = true;
                        __kastron_ex_map.insert(::std::string::String::from(#wire_name), __sub_ex);
                    }
                    ::core::option::Option::None => {
                        __kastron_ex_map.insert(
                            ::std::string::String::from(#wire_name),
                            #kastron_path::serde_json::Value::Null,
                        );
                    }
                }
            }
        } else {
            let field_ty = &field.ty;
            if field.has_serde_default {
                quote! {
                    if let ::core::option::Option::Some(__sub_ex) =
                        <#field_ty as #kastron_path::KastronSchema>::example()
                    {
                        __has_any_source = true;
                        __kastron_ex_map.insert(::std::string::String::from(#wire_name), __sub_ex);
                    }
                }
            } else {
                quote! {
                    match <#field_ty as #kastron_path::KastronSchema>::example() {
                        ::core::option::Option::Some(__sub_ex) => {
                            __has_any_source = true;
                            __kastron_ex_map.insert(::std::string::String::from(#wire_name), __sub_ex);
                        }
                        ::core::option::Option::None => {
                            return ::core::option::Option::None;
                        }
                    }
                }
            }
        };

        if explicit_checks.is_empty() {
            steps.push(quote! {
                #(#field_cfgs)*
                {
                    #fallback_branch
                }
            });
        } else {
            steps.push(quote! {
                #(#field_cfgs)*
                {
                    #[allow(unused_mut)]
                    let mut __explicit_field_ex: ::core::option::Option<#kastron_path::serde_json::Value> =
                        ::core::option::Option::None;
                    #(#explicit_checks)*
                    if let ::core::option::Option::Some(__ex_val) = __explicit_field_ex {
                        __has_any_source = true;
                        __kastron_ex_map.insert(::std::string::String::from(#wire_name), __ex_val);
                    } else {
                        #fallback_branch
                    }
                }
            });
        }
    }

    quote! {
        #(#struct_level_override)*

        ::std::thread_local! {
            static __KASTRON_EXAMPLE_DEPTH: ::core::cell::Cell<u8> = const { ::core::cell::Cell::new(0) };
        }
        let __prev_depth = __KASTRON_EXAMPLE_DEPTH.with(|c| c.get());
        if __prev_depth >= #max_depth {
            return ::core::option::Option::None;
        }
        __KASTRON_EXAMPLE_DEPTH.with(|c| c.set(__prev_depth.saturating_add(1)));
        struct __KastronExampleDepthGuard;
        impl ::core::ops::Drop for __KastronExampleDepthGuard {
            fn drop(&mut self) {
                __KASTRON_EXAMPLE_DEPTH.with(|c| c.set(c.get().saturating_sub(1)));
            }
        }
        let __kastron_depth_guard = __KastronExampleDepthGuard;
        let _ = &__kastron_depth_guard;

        #[allow(unused_mut)]
        let mut __kastron_ex_map = #kastron_path::serde_json::Map::new();
        #[allow(unused_mut)]
        let mut __has_any_source = false;
        #(#steps)*
        if __has_any_source {
            ::core::option::Option::Some(#kastron_path::serde_json::Value::Object(__kastron_ex_map))
        } else {
            ::core::option::Option::None
        }
    }
}
