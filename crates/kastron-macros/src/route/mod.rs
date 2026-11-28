mod parse;

use proc_macro2::{Span, TokenStream};
use quote::{ToTokens, format_ident, quote};
use syn::{Attribute, FnArg, GenericArgument, Ident, ItemFn, PathArguments, Type};

use crate::unraw_ident_string;
use parse::{AccessArg, RequestSchemaArg, RouteArgs, StatusSpec};

#[derive(Clone, Copy)]
pub(crate) enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
}

impl HttpMethod {
    fn constructor_ident(self) -> Ident {
        let name = match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Patch => "patch",
            Self::Delete => "delete",
            Self::Head => "head",
            Self::Options => "options",
        };
        Ident::new(name, Span::call_site())
    }
}

pub(crate) fn expand_route(
    method: HttpMethod,
    attr: TokenStream,
    item: TokenStream,
) -> syn::Result<TokenStream> {
    let args: RouteArgs = syn::parse2(attr)?;
    let item_fn: ItemFn = syn::parse2(item).map_err(|err| {
        syn::Error::new(
            err.span(),
            format!("route attribute macro must be applied to a handler function: {err}"),
        )
    })?;

    if item_fn.sig.asyncness.is_none() {
        return Err(syn::Error::new_spanned(
            item_fn.sig.fn_token,
            "Kastron route handler must be an `async fn`",
        ));
    }

    // 审计 H2：声明 `request_schema_validated = T` 时，在编译期校验 handler 参数中存在匹配的 `ValidatedJson<T>`，
    // 阻断误用 `ValidJson<T>`（跳过 `KastronValidate`）或声明类型与实际提取类型脱节的隐蔽漏洞。
    if let Some(RequestSchemaArg::Validated(req_ty)) = &args.request_schema {
        verify_validated_json_handler_param(req_ty, &item_fn)?;
    }

    let kastron_path = &args.kastron_path;
    let vis = &item_fn.vis;
    let fn_ident = &item_fn.sig.ident;
    let base_fn_name = unraw_ident_string(fn_ident);
    let route_fn_ident = format_ident!("{}_route", base_fn_name, span = fn_ident.span());

    // 同步转发原函数上的 `#[cfg(...)]`，防止条件编译裁剪原函数时残留悬空的 `*_route` 注册函数。
    let cfg_attrs: Vec<&Attribute> = item_fn
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .collect();

    let method_ctor = method.constructor_ident();
    let path_lit = &args.path;
    let id_tokens = match &args.id {
        Some(custom_id) => quote! { #custom_id },
        None => quote! { #base_fn_name },
    };
    let access_tokens = match &args.access {
        AccessArg::Public => quote! { #kastron_path::AccessPolicy::public() },
        AccessArg::Protected(scheme) => quote! { #kastron_path::AccessPolicy::protected(#scheme) },
    };

    let mut builder_calls = Vec::new();
    if let Some(summary) = &args.summary {
        builder_calls.push(quote! { .summary(#summary) });
    }
    if let Some(description) = &args.description {
        builder_calls.push(quote! { .description(#description) });
    }
    if let Some(tags) = &args.tags {
        if tags.is_empty() {
            builder_calls.push(quote! { .tags(::core::iter::empty::<&str>()) });
        } else {
            builder_calls.push(quote! { .tags([#(#tags),*]) });
        }
    }
    if let Some(op_id) = &args.operation_id {
        builder_calls.push(quote! { .operation_id(#op_id) });
    }
    if let Some(dep) = &args.deprecated {
        builder_calls.push(quote! { .deprecated(#dep) });
    }
    if let Some(max_bytes) = &args.max_body_bytes {
        builder_calls.push(quote! { .max_body_bytes(#max_bytes) });
    }
    if let Some(req_schema) = &args.request_schema {
        match req_schema {
            RequestSchemaArg::Plain(ty) => {
                builder_calls.push(quote! { .request_schema::<#ty>() });
            }
            RequestSchemaArg::Validated(ty) => {
                builder_calls.push(quote! { .request_schema_validated::<#ty>() });
            }
        }
    }
    for resp in &args.response_schemas {
        let resp_ty = &resp.ty;
        let status_tokens = match &resp.status {
            StatusSpec::DefaultOk => quote! { #kastron_path::StatusCode::OK },
            StatusSpec::LiteralCode(code) => quote! {
                #kastron_path::StatusCode::from_u16(#code).expect("validated HTTP status code")
            },
            StatusSpec::Expr(expr) => quote! { #expr },
        };
        builder_calls.push(quote! { .response_schema::<#resp_ty>(#status_tokens) });
    }

    let state_ty: TokenStream = match &args.state {
        Some(ty) => quote! { #ty },
        None => quote! { () },
    };

    // 直接将 `RouteSpec` 内联传入 `RouteEntry::new`，不引入局部绑定名，彻底避免遮蔽同名 handler 函数（如 `__kastron_spec`）。
    Ok(quote! {
        #item_fn

        #(#cfg_attrs)*
        #vis fn #route_fn_ident() -> #kastron_path::RouteEntry<#state_ty> {
            #kastron_path::RouteEntry::new(
                #kastron_path::RouteSpec::#method_ctor(
                    #id_tokens,
                    #path_lit,
                    #access_tokens,
                )
                #(#builder_calls)*,
                #fn_ident,
            )
        }
    })
}

fn verify_validated_json_handler_param(req_ty: &Type, item_fn: &ItemFn) -> syn::Result<()> {
    let expected_str = compact_type_string(req_ty);
    let mut found_valid_json: Option<&Type> = None;
    let mut mismatched_validated: Option<&Type> = None;

    for input in &item_fn.sig.inputs {
        let FnArg::Typed(pat_type) = input else {
            continue;
        };
        let ty = unwrap_paren_group_type(&pat_type.ty);
        let Type::Path(type_path) = ty else {
            continue;
        };
        if type_path.qself.is_some() {
            continue;
        }
        let Some(last_seg) = type_path.path.segments.last() else {
            continue;
        };
        let seg_name = unraw_ident_string(&last_seg.ident);
        match seg_name.as_str() {
            "ValidatedJson" => {
                let Some(inner_ty) = extract_single_type_arg(&last_seg.arguments) else {
                    return Err(syn::Error::new_spanned(
                        ty,
                        format!(
                            "`request_schema_validated = {expected_str}` requires explicit `ValidatedJson<{expected_str}>` parameter"
                        ),
                    ));
                };
                if matches!(unwrap_paren_group_type(inner_ty), Type::Infer(_)) {
                    return Err(syn::Error::new_spanned(
                        inner_ty,
                        format!(
                            "`request_schema_validated = {expected_str}` requires explicit `ValidatedJson<{expected_str}>` instead of inferred `ValidatedJson<_>`"
                        ),
                    ));
                }
                if types_structurally_equal(inner_ty, req_ty) {
                    return Ok(());
                }
                mismatched_validated = Some(inner_ty);
            }
            "ValidJson" => {
                found_valid_json = Some(ty);
            }
            _ => {}
        }
    }

    if let Some(actual_inner) = mismatched_validated {
        let actual_str = compact_type_string(actual_inner);
        return Err(syn::Error::new_spanned(
            actual_inner,
            format!(
                "`request_schema_validated = {expected_str}` does not match handler extractor `ValidatedJson<{actual_str}>`; declared schema type and `ValidatedJson<T>` must match"
            ),
        ));
    }

    if let Some(valid_json_ty) = found_valid_json {
        return Err(syn::Error::new_spanned(
            valid_json_ty,
            format!(
                "`request_schema_validated = {expected_str}` requires a `ValidatedJson<{expected_str}>` handler parameter, but found `ValidJson<...>` which skips `KastronValidate`; switch to `ValidatedJson<{expected_str}>` or use `request_schema = {expected_str}`"
            ),
        ));
    }

    Err(syn::Error::new_spanned(
        req_ty,
        format!(
            "`request_schema_validated = {expected_str}` requires a `ValidatedJson<{expected_str}>` parameter in the handler signature"
        ),
    ))
}

fn unwrap_paren_group_type(mut ty: &Type) -> &Type {
    loop {
        match ty {
            Type::Group(g) => ty = &g.elem,
            Type::Paren(p) => ty = &p.elem,
            _ => return ty,
        }
    }
}

fn extract_single_type_arg(args: &PathArguments) -> Option<&Type> {
    let PathArguments::AngleBracketed(angle) = args else {
        return None;
    };
    if angle.args.len() != 1 {
        return None;
    }
    match angle.args.first()? {
        GenericArgument::Type(inner) => Some(inner),
        _ => None,
    }
}

fn types_structurally_equal(left: &Type, right: &Type) -> bool {
    let a = unwrap_paren_group_type(left);
    let b = unwrap_paren_group_type(right);
    match (a, b) {
        (Type::Path(pa), Type::Path(pb)) => {
            if pa.qself.is_some() != pb.qself.is_some()
                || pa.path.leading_colon.is_some() != pb.path.leading_colon.is_some()
                || pa.path.segments.len() != pb.path.segments.len()
            {
                return false;
            }
            if let (Some(qa), Some(qb)) = (&pa.qself, &pb.qself) {
                if qa.position != qb.position || !types_structurally_equal(&qa.ty, &qb.ty) {
                    return false;
                }
            }
            pa.path
                .segments
                .iter()
                .zip(pb.path.segments.iter())
                .all(|(sa, sb)| {
                    unraw_ident_string(&sa.ident) == unraw_ident_string(&sb.ident)
                        && path_args_equal(&sa.arguments, &sb.arguments)
                })
        }
        _ => compact_type_string(a) == compact_type_string(b),
    }
}

fn path_args_equal(left: &PathArguments, right: &PathArguments) -> bool {
    match (left, right) {
        (PathArguments::None, PathArguments::None) => true,
        (PathArguments::AngleBracketed(a), PathArguments::AngleBracketed(b)) => {
            a.args.len() == b.args.len()
                && a.args
                    .iter()
                    .zip(b.args.iter())
                    .all(|(ga, gb)| match (ga, gb) {
                        (GenericArgument::Type(ta), GenericArgument::Type(tb)) => {
                            types_structurally_equal(ta, tb)
                        }
                        _ => compact_tokens(ga) == compact_tokens(gb),
                    })
        }
        _ => compact_tokens(left) == compact_tokens(right),
    }
}

fn compact_type_string(ty: &Type) -> String {
    compact_tokens(unwrap_paren_group_type(ty))
}

fn compact_tokens<T: ToTokens>(node: &T) -> String {
    node.to_token_stream()
        .to_string()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join("")
}
