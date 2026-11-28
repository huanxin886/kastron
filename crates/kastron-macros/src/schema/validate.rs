use proc_macro2::TokenStream;
use quote::quote;
use syn::{Attribute, ItemStruct, Path};

use super::{ParsedField, ValidateRule, add_trait_bounds_to_generics};

pub(crate) fn build_kastron_validate_impl(
    item_struct: &ItemStruct,
    kastron_path: &Path,
    cfg_attrs: &[Attribute],
    fields: &[ParsedField],
) -> TokenStream {
    let struct_ident = &item_struct.ident;
    let generics =
        add_trait_bounds_to_generics(item_struct, quote! { #kastron_path::KastronValidate });
    let (impl_generics, ty_generics, where_clause) = generics.split_for_impl();

    let mut needs_len_dispatch = false;
    let mut field_blocks = Vec::with_capacity(fields.len());

    for field in fields {
        let ident = &field.ident;
        let wire_name = &field.wire_name;
        let field_cfgs = &field.cfg_attrs;

        if field.has_unconditional_skip() {
            continue;
        }

        let mut direct_rule_stmts = Vec::new();

        // 若同一字段上同时存在无条件的 `non_empty` 与 `length(...)`，合并为单次长度检查，避免重复遍历 UTF-8 字符并消除重复错误。
        let unconditional_non_empty = field
            .validations
            .iter()
            .any(|r| r.cfg_pred.is_none() && matches!(r.rule, ValidateRule::NonEmpty));
        let unconditional_length_exists = field
            .validations
            .iter()
            .any(|r| r.cfg_pred.is_none() && matches!(r.rule, ValidateRule::Length(_)));

        for entry in &field.validations {
            let cfg_wrap = entry.cfg_pred.as_ref().map(|pred| quote! { #[cfg(#pred)] });
            match &entry.rule {
                ValidateRule::Length(len_rule) => {
                    needs_len_dispatch = true;
                    let merge_non_empty = entry.cfg_pred.is_none() && unconditional_non_empty;
                    let min_setup = match (&len_rule.min, merge_non_empty) {
                        (Some(e), true) => quote! {
                            ::core::option::Option::Some({ let __v: usize = #e; if __v < 1 { 1usize } else { __v } })
                        },
                        (Some(e), false) => quote! {
                            ::core::option::Option::Some({ let __v: usize = #e; __v })
                        },
                        (None, true) => quote! { ::core::option::Option::Some(1usize) },
                        (None, false) => quote! { ::core::option::Option::None },
                    };
                    let max_setup = match &len_rule.max {
                        Some(e) => {
                            quote! { ::core::option::Option::Some({ let __v: usize = #e; __v }) }
                        }
                        None => quote! { ::core::option::Option::None },
                    };
                    direct_rule_stmts.push(quote! {
                        #cfg_wrap
                        __KastronCheckLen::__kastron_check_len(
                            &self.#ident,
                            __kastron_field_path.as_ref(),
                            #min_setup,
                            #max_setup,
                            __kastron_errors,
                        );
                    });
                }
                ValidateRule::NonEmpty => {
                    if entry.cfg_pred.is_none() && unconditional_length_exists {
                        continue;
                    }
                    needs_len_dispatch = true;
                    direct_rule_stmts.push(quote! {
                        #cfg_wrap
                        __KastronCheckLen::__kastron_check_len(
                            &self.#ident,
                            __kastron_field_path.as_ref(),
                            ::core::option::Option::Some(1usize),
                            ::core::option::Option::None,
                            __kastron_errors,
                        );
                    });
                }
                ValidateRule::Range(range_rule) => {
                    let min_let = range_rule
                        .min
                        .as_ref()
                        .map(|e| quote! { let __kastron_min = #e; });
                    let max_let = range_rule
                        .max
                        .as_ref()
                        .map(|e| quote! { let __kastron_max = #e; });
                    let min_arg = if range_rule.min.is_some() {
                        quote! { ::core::option::Option::Some(&__kastron_min) }
                    } else {
                        quote! { ::core::option::Option::None }
                    };
                    let max_arg = if range_rule.max.is_some() {
                        quote! { ::core::option::Option::Some(&__kastron_max) }
                    } else {
                        quote! { ::core::option::Option::None }
                    };

                    if field.option_inner_ty.is_some() {
                        direct_rule_stmts.push(quote! {
                            #cfg_wrap
                            if let ::core::option::Option::Some(__kastron_val) = &self.#ident {
                                #min_let
                                #max_let
                                #kastron_path::validate_range(
                                    __kastron_field_path.as_ref(),
                                    __kastron_val,
                                    #min_arg,
                                    #max_arg,
                                    __kastron_errors,
                                );
                            }
                        });
                    } else {
                        direct_rule_stmts.push(quote! {
                            #cfg_wrap
                            {
                                #min_let
                                #max_let
                                #kastron_path::validate_range(
                                    __kastron_field_path.as_ref(),
                                    &self.#ident,
                                    #min_arg,
                                    #max_arg,
                                    __kastron_errors,
                                );
                            }
                        });
                    }
                }
                ValidateRule::Nested | ValidateRule::Skip => {}
            }
        }

        // 审计 H1/H2：
        // 1) 所有未标记 `#[validate(skip)]` 的具名字段默认调用子类型的 `KastronValidate::validate_with` 共享预算；
        // 2) 若当前字段自身长度/范围规则已失败或预算已耗尽，立即短路跳过后续昂贵的子元素遍历（以及避免浮点 `non_finite` 重复上报）。
        let field_ty = &field.ty;
        let cond_skip_preds = field.conditional_skip_preds();
        let recursive_call = if cond_skip_preds.is_empty() {
            quote! {
                <#field_ty as #kastron_path::KastronValidate>::validate_with(
                    &self.#ident,
                    __kastron_field_path.as_ref(),
                    __kastron_errors,
                );
            }
        } else {
            quote! {
                #[cfg(not(any(#(#cond_skip_preds),*)))]
                <#field_ty as #kastron_path::KastronValidate>::validate_with(
                    &self.#ident,
                    __kastron_field_path.as_ref(),
                    __kastron_errors,
                );
            }
        };

        let path_expr = quote! {
            let __kastron_field_path: ::std::borrow::Cow<'_, str> = if __kastron_prefix.is_empty() {
                ::std::borrow::Cow::Borrowed(#wire_name)
            } else if __kastron_prefix.starts_with('/') {
                ::std::borrow::Cow::Owned(#kastron_path::join_json_pointer(__kastron_prefix, #wire_name))
            } else {
                ::std::borrow::Cow::Owned(::std::format!("{}.{}", __kastron_prefix, #wire_name))
            };
        };

        if direct_rule_stmts.is_empty() {
            field_blocks.push(quote! {
                #(#field_cfgs)*
                {
                    if __kastron_errors.is_exhausted() {
                        return;
                    }
                    #path_expr
                    #recursive_call
                }
            });
        } else {
            field_blocks.push(quote! {
                #(#field_cfgs)*
                {
                    if __kastron_errors.is_exhausted() {
                        return;
                    }
                    #path_expr
                    let __kastron_before_field = __kastron_errors.len();
                    #(#direct_rule_stmts)*
                    if __kastron_errors.len() == __kastron_before_field && !__kastron_errors.is_exhausted() {
                        #recursive_call
                    }
                }
            });
        }
    }

    let len_helper_block = if needs_len_dispatch {
        build_local_len_dispatch_trait(kastron_path)
    } else {
        TokenStream::new()
    };

    quote! {
        #(#cfg_attrs)*
        const _: () = {
            #len_helper_block

            impl #impl_generics #kastron_path::KastronValidate for #struct_ident #ty_generics #where_clause {
                fn validate(&self) -> ::core::result::Result<(), #kastron_path::ValidationErrors> {
                    let mut __kastron_errors = #kastron_path::ValidationErrors::new();
                    <Self as #kastron_path::KastronValidate>::validate_with(self, "", &mut __kastron_errors);
                    __kastron_errors.into_result()
                }

                fn validate_with(
                    &self,
                    __kastron_prefix: &str,
                    __kastron_errors: &mut #kastron_path::ValidationErrors,
                ) {
                    let _ = (__kastron_prefix, &__kastron_errors);
                    if __kastron_errors.is_exhausted() {
                        return;
                    }
                    #(#field_blocks)*
                }
            }
        };
    }
}

/// 在匿名 `const _: ()` 块内生成局部长度分派 trait，使字符串与各类标准集合无需依赖类型名猜测或私有 API，
/// 即可精确路由到公开的 `validate_char_len` 与 `validate_collection_len`。
fn build_local_len_dispatch_trait(kastron_path: &Path) -> TokenStream {
    quote! {
        #[allow(dead_code)]
        trait __KastronCheckLen {
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            );
        }

        impl __KastronCheckLen for str {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_char_len(field, self, min, max, errors);
            }
        }

        impl __KastronCheckLen for ::std::string::String {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_char_len(field, self.as_str(), min, max, errors);
            }
        }

        impl __KastronCheckLen for ::std::borrow::Cow<'_, str> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_char_len(field, self.as_ref(), min, max, errors);
            }
        }

        impl<T> __KastronCheckLen for [T] {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<T> __KastronCheckLen for ::std::vec::Vec<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<T, const N: usize> __KastronCheckLen for [T; N] {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<T> __KastronCheckLen for ::std::collections::BTreeSet<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<T, S> __KastronCheckLen for ::std::collections::HashSet<T, S> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<K, V> __KastronCheckLen for ::std::collections::BTreeMap<K, V> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<K, V, S> __KastronCheckLen for ::std::collections::HashMap<K, V, S> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<T> __KastronCheckLen for ::std::collections::VecDeque<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                #kastron_path::validate_collection_len(field, self.len(), min, max, errors);
            }
        }

        impl<T: __KastronCheckLen + ?Sized> __KastronCheckLen for &T {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                (**self).__kastron_check_len(field, min, max, errors);
            }
        }

        impl<T: __KastronCheckLen + ?Sized> __KastronCheckLen for ::std::boxed::Box<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                (**self).__kastron_check_len(field, min, max, errors);
            }
        }

        impl<T: __KastronCheckLen + ?Sized> __KastronCheckLen for ::std::sync::Arc<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                (**self).__kastron_check_len(field, min, max, errors);
            }
        }

        impl<T: __KastronCheckLen + ?Sized> __KastronCheckLen for ::std::rc::Rc<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                (**self).__kastron_check_len(field, min, max, errors);
            }
        }

        impl<T: __KastronCheckLen> __KastronCheckLen for ::core::option::Option<T> {
            #[inline]
            fn __kastron_check_len(
                &self,
                field: &str,
                min: ::core::option::Option<usize>,
                max: ::core::option::Option<usize>,
                errors: &mut #kastron_path::ValidationErrors,
            ) {
                if let ::core::option::Option::Some(inner) = self {
                    inner.__kastron_check_len(field, min, max, errors);
                }
            }
        }
    }
}
