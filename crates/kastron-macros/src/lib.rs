//! Procedural macro entrypoints for Kastron (`#[kastron::get/post/...]`, `#[kastron::schema]`, and
//! `#[kastron::module]`).
//!
//! Kept free of any dependency on `kastron` so macro expansion targets only public `kastron` items
//! without cyclic crate graphs or private backdoors.

mod module;
mod route;
mod schema;

use proc_macro::TokenStream;
use syn::{Ident, LitStr, Path};

use crate::route::HttpMethod;

/// 解析可选的 `crate = "path::to::kastron"` 参数；默认指向 `::kastron`，确保外部重命名依赖时仍可展开。
pub(crate) fn default_kastron_path() -> Path {
    syn::parse_str("::kastron").expect("valid default ::kastron path")
}

pub(crate) fn parse_crate_path(lit: &LitStr) -> syn::Result<Path> {
    let raw = lit.value();
    if raw.trim().is_empty() {
        return Err(syn::Error::new(
            lit.span(),
            "`crate` path must not be empty, e.g. `crate = \"::kastron\"`",
        ));
    }
    lit.parse::<Path>()
        .map_err(|err| syn::Error::new(lit.span(), format!("invalid `crate` path `{raw}`: {err}")))
}

/// 剥离原始标识符的 `r#` 前缀，使路由默认 ID 与 Schema 字段名保持真实协议名称。
pub(crate) fn unraw_ident_string(ident: &Ident) -> String {
    let raw = ident.to_string();
    raw.strip_prefix("r#").unwrap_or(&raw).to_owned()
}

#[proc_macro_attribute]
pub fn get(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Get, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn post(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Post, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn put(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Put, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn patch(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Patch, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn delete(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Delete, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn head(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Head, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn options(attr: TokenStream, item: TokenStream) -> TokenStream {
    route::expand_route(HttpMethod::Options, attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn schema(attr: TokenStream, item: TokenStream) -> TokenStream {
    schema::expand_schema(attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

#[proc_macro_attribute]
pub fn module(attr: TokenStream, item: TokenStream) -> TokenStream {
    module::expand_module(attr.into(), item.into())
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
