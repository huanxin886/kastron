mod bounds;
mod json_schema;
mod parse;
mod validate;

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{
    Attribute, Expr, Fields, GenericArgument, GenericParam, Ident, ItemStruct, LitStr, Path,
    PathArguments, Token, Type, parse_quote,
};

use crate::{default_kastron_path, parse_crate_path, unraw_ident_string};
use json_schema::build_kastron_schema_impl;
use parse::{
    AttrTarget, extract_and_strip_helper_attrs, inspect_container_serde_attrs,
    parse_and_clean_field,
};
use validate::build_kastron_validate_impl;

struct SchemaMacroArgs {
    kastron_path: Path,
    custom_name: Option<LitStr>,
}

impl Parse for SchemaMacroArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut kastron_path: Option<Path> = None;
        let mut custom_name: Option<LitStr> = None;

        while !input.is_empty() {
            let (key_name, key_span) = if input.peek(Token![crate]) {
                let tok = input.parse::<Token![crate]>()?;
                ("crate".to_owned(), tok.span)
            } else {
                let ident: Ident = input.parse()?;
                (unraw_ident_string(&ident), ident.span())
            };

            input.parse::<Token![=]>()?;

            match key_name.as_str() {
                "crate" => {
                    if kastron_path.is_some() {
                        return Err(syn::Error::new(key_span, "duplicate `crate` argument"));
                    }
                    let lit: LitStr = input.parse().map_err(|_| {
                        syn::Error::new(
                            input.span(),
                            "expected string literal for `crate`, e.g. `crate = \"::kastron\"`",
                        )
                    })?;
                    kastron_path = Some(parse_crate_path(&lit)?);
                }
                "name" => {
                    if custom_name.is_some() {
                        return Err(syn::Error::new(key_span, "duplicate `name` argument"));
                    }
                    let lit: LitStr = input.parse().map_err(|_| {
                        syn::Error::new(
                            input.span(),
                            "expected string literal for `name`, e.g. `name = \"UserPayload\"`",
                        )
                    })?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(lit.span(), "`name` must not be empty"));
                    }
                    custom_name = Some(lit);
                }
                unknown => {
                    return Err(syn::Error::new(
                        key_span,
                        format!(
                            "unknown `#[kastron::schema]` argument `{unknown}`; supported arguments: `crate`, `name`"
                        ),
                    ));
                }
            }

            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(Self {
            kastron_path: kastron_path.unwrap_or_else(default_kastron_path),
            custom_name,
        })
    }
}

pub(crate) struct LengthRule {
    pub(crate) min: Option<Expr>,
    pub(crate) max: Option<Expr>,
}

pub(crate) struct RangeRule {
    pub(crate) min: Option<Expr>,
    pub(crate) max: Option<Expr>,
}

pub(crate) enum ValidateRule {
    Length(LengthRule),
    Range(RangeRule),
    NonEmpty,
    Nested,
    Skip,
}

pub(crate) struct ConditionalValidateRule {
    pub(crate) cfg_pred: Option<TokenStream>,
    pub(crate) rule: ValidateRule,
    pub(crate) span: Span,
}

#[derive(Default)]
pub(crate) struct SchemaMeta {
    pub(crate) descriptions: Vec<(Option<TokenStream>, LitStr)>,
    pub(crate) examples: Vec<(Option<TokenStream>, Expr)>,
}

pub(crate) struct ParsedField {
    pub(crate) ident: Ident,
    pub(crate) wire_name: String,
    pub(crate) ty: Type,
    pub(crate) option_inner_ty: Option<Type>,
    pub(crate) has_serde_default: bool,
    pub(crate) cfg_attrs: Vec<Attribute>,
    pub(crate) validations: Vec<ConditionalValidateRule>,
    pub(crate) schema_meta: SchemaMeta,
}

impl ParsedField {
    pub(crate) fn has_unconditional_skip(&self) -> bool {
        self.validations
            .iter()
            .any(|r| r.cfg_pred.is_none() && matches!(r.rule, ValidateRule::Skip))
    }

    pub(crate) fn conditional_skip_preds(&self) -> Vec<&TokenStream> {
        self.validations
            .iter()
            .filter_map(|r| match (&r.cfg_pred, &r.rule) {
                (Some(pred), ValidateRule::Skip) => Some(pred),
                _ => None,
            })
            .collect()
    }
}

pub(crate) fn expand_schema(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let args: SchemaMacroArgs = syn::parse2(attr)?;
    let mut item_struct: ItemStruct = syn::parse2(item).map_err(|err| {
        syn::Error::new(
            err.span(),
            "#[kastron::schema] can only be applied to structs with named fields",
        )
    })?;

    let kastron_path = &args.kastron_path;
    let struct_ident = item_struct.ident.clone();
    let schema_name_str = match &args.custom_name {
        Some(lit) => lit.value(),
        None => unraw_ident_string(&struct_ident),
    };

    let (struct_schema_meta, _) =
        extract_and_strip_helper_attrs(&mut item_struct.attrs, AttrTarget::Container)?;
    inspect_container_serde_attrs(&item_struct.attrs)?;

    let cfg_attrs: Vec<Attribute> = item_struct
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .cloned()
        .collect();
    let extra_derive = compute_missing_serde_derive_attr(&item_struct.attrs)?;

    let Fields::Named(fields_named) = &mut item_struct.fields else {
        return Err(syn::Error::new_spanned(
            &item_struct,
            "#[kastron::schema] requires a struct with named fields (tuple and unit structs are not supported)",
        ));
    };

    let mut parsed_fields = Vec::with_capacity(fields_named.named.len());
    for field in &mut fields_named.named {
        parsed_fields.push(parse_and_clean_field(field)?);
    }

    if let Some(extra_derive) = extra_derive {
        // 将补齐的 `#[derive(...)]` 追加在结构体既有 `#[cfg(...)]` 之后，确保条件裁剪生效时不会展开派生宏。
        item_struct.attrs.push(extra_derive);
    }

    let schema_impl = build_kastron_schema_impl(
        &item_struct,
        kastron_path,
        &schema_name_str,
        &struct_schema_meta,
        &cfg_attrs,
        &parsed_fields,
    );
    let validate_impl =
        build_kastron_validate_impl(&item_struct, kastron_path, &cfg_attrs, &parsed_fields);

    Ok(quote! {
        #item_struct

        #schema_impl
        #validate_impl
    })
}

pub(crate) fn add_trait_bounds_to_generics(
    item_struct: &ItemStruct,
    trait_path: TokenStream,
) -> syn::Generics {
    let mut generics = item_struct.generics.clone();
    for param in &mut generics.params {
        if let GenericParam::Type(type_param) = param {
            type_param.bounds.push(parse_quote!(#trait_path));
        }
    }
    generics
}

/// 扫描用户已有 `#[derive(...)]`，仅补齐缺失的 `Serialize` / `Deserialize`，防止重复派生冲突。
fn compute_missing_serde_derive_attr(attrs: &[Attribute]) -> syn::Result<Option<Attribute>> {
    let mut has_serialize = false;
    let mut has_deserialize = false;

    for attr in attrs {
        if !attr.path().is_ident("derive") {
            continue;
        }
        attr.parse_nested_meta(|meta| {
            if let Some(last_seg) = meta.path.segments.last() {
                let name = last_seg.ident.to_string();
                if name == "Serialize" {
                    has_serialize = true;
                } else if name == "Deserialize" {
                    has_deserialize = true;
                }
            }
            Ok(())
        })?;
    }

    match (has_serialize, has_deserialize) {
        (true, true) => Ok(None),
        (false, false) => Ok(Some(
            parse_quote! { #[derive(::serde::Serialize, ::serde::Deserialize)] },
        )),
        (false, true) => Ok(Some(parse_quote! { #[derive(::serde::Serialize)] })),
        (true, false) => Ok(Some(parse_quote! { #[derive(::serde::Deserialize)] })),
    }
}

/// 识别标准 `Option<T>`（含 `std::option::Option<T>` 与 `core::option::Option<T>`），以便自动应用 `make_nullable_schema`。
pub(crate) fn extract_option_inner_type(ty: &Type) -> Option<&Type> {
    let Type::Path(type_path) = ty else {
        return None;
    };
    if type_path.qself.is_some() {
        return None;
    }

    let segs: Vec<String> = type_path
        .path
        .segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect();
    let is_std_option = match segs.as_slice() {
        [only] => only == "Option",
        [ns, mid, last] => (ns == "std" || ns == "core") && mid == "option" && last == "Option",
        _ => false,
    };
    if !is_std_option {
        return None;
    }

    let last = type_path.path.segments.last()?;
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    if args.args.len() != 1 {
        return None;
    }
    match args.args.first()? {
        GenericArgument::Type(inner) => Some(inner),
        _ => None,
    }
}
