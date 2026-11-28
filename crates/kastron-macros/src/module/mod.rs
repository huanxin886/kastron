mod parse;

use std::collections::HashSet;

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::{Attribute, Expr, Generics, Ident, ItemStruct, Lifetime, Path};

use crate::unraw_ident_string;
use parse::{ModuleArgs, ServiceKeyArg};

pub(crate) fn expand_module(attr: TokenStream, item: TokenStream) -> syn::Result<TokenStream> {
    let args: ModuleArgs = syn::parse2(attr)?;
    let item_struct: ItemStruct = syn::parse2(item).map_err(|err| {
        syn::Error::new(
            err.span(),
            "`#[kastron::module]` can only be applied to a struct",
        )
    })?;

    let kastron_path = &args.kastron_path;
    let struct_ident = &item_struct.ident;
    let (impl_generics, ty_generics, where_clause) = item_struct.generics.split_for_impl();

    // 同步转发结构体上的 `#[cfg(...)]`，避免条件裁剪结构体后留下悬空的 `KastronModule` 实现块。
    let cfg_attrs: Vec<&Attribute> = item_struct
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .collect();

    let name_tokens = match &args.name {
        Some(custom) => quote! { #custom },
        None => {
            let default_name = unraw_ident_string(struct_ident);
            quote! { #default_name }
        }
    };

    let provides_method = args
        .provides
        .as_deref()
        .filter(|keys| !keys.is_empty())
        .map(|keys| build_service_keys_method("provides", keys, kastron_path));
    let requires_method = args
        .requires
        .as_deref()
        .filter(|keys| !keys.is_empty())
        .map(|keys| build_service_keys_method("requires", keys, kastron_path));

    let register_routes_method =
        build_register_routes_method(args.prefix.as_ref(), args.routes.as_deref(), kastron_path);

    let mod_lt = fresh_module_lifetime(&item_struct.generics);
    // 使用 `mixed_site` 构造宏内部参数名，避免遮蔽调用方作用域里的同名钩子函数（如 `fn __kastron_ctx`）。
    let ctx_ident = Ident::new("__kastron_ctx", Span::mixed_site());

    let on_init_method = args.on_init.as_ref().map(|init_fn| {
        quote! {
            fn on_init<#mod_lt>(
                &#mod_lt self,
                #ctx_ident: &#mod_lt #kastron_path::ModuleContext,
            ) -> #kastron_path::ModuleFuture<#mod_lt> {
                ::std::boxed::Box::pin(#init_fn(self, #ctx_ident))
            }
        }
    });

    let on_shutdown_method = args.on_shutdown.as_ref().map(|shutdown_fn| {
        quote! {
            fn on_shutdown<#mod_lt>(
                &#mod_lt self,
                #ctx_ident: &#mod_lt #kastron_path::ModuleContext,
            ) -> #kastron_path::ModuleFuture<#mod_lt> {
                ::std::boxed::Box::pin(#shutdown_fn(self, #ctx_ident))
            }
        }
    });

    Ok(quote! {
        #item_struct

        #(#cfg_attrs)*
        impl #impl_generics #kastron_path::KastronModule for #struct_ident #ty_generics #where_clause {
            fn name(&self) -> &'static str {
                #name_tokens
            }

            #provides_method
            #requires_method
            #register_routes_method
            #on_init_method
            #on_shutdown_method
        }
    })
}

fn build_service_keys_method(
    method_name: &str,
    keys: &[ServiceKeyArg],
    kastron_path: &Path,
) -> TokenStream {
    let method_ident = syn::Ident::new(method_name, proc_macro2::Span::call_site());
    let key_exprs = keys.iter().map(|key| match key {
        ServiceKeyArg::Named(lit) => quote! { #kastron_path::ServiceKey::named(#lit) },
        ServiceKeyArg::Type(ty) => {
            let ty = ty.as_ref();
            quote! { #kastron_path::ServiceKey::of::<#ty>() }
        }
    });

    // 使用内联 `const` 块（Rust 1.79+，兼容 MSRV 1.85）：既保证返回真正的静态常量切片，也支持外层泛型参数且不引入局部常量名污染。
    quote! {
        fn #method_ident(&self) -> &'static [#kastron_path::ServiceKey] {
            const {
                &[
                    #(#key_exprs),*
                ]
            }
        }
    }
}

fn build_register_routes_method(
    prefix: Option<&syn::LitStr>,
    routes: Option<&[Expr]>,
    kastron_path: &Path,
) -> Option<TokenStream> {
    let route_slice = routes.unwrap_or(&[]);
    if prefix.is_none() && route_slice.is_empty() {
        return None;
    }

    let route_entries: Vec<TokenStream> = route_slice.iter().map(route_entry_expr_tokens).collect();
    // 使用 `mixed_site` 防止形参遮蔽调用方自定义的同名路由函数（如 `fn __kastron_builder`）。
    let builder_ident = Ident::new("__kastron_builder", Span::mixed_site());

    let body = if let Some(prefix_lit) = prefix {
        quote! {
            #builder_ident.group(
                #kastron_path::RouteGroup::new(#prefix_lit)
                    #(.route_entry(#route_entries))*
            )
        }
    } else {
        quote! {
            #builder_ident
                #(.route_entry(#route_entries))*
        }
    };

    Some(quote! {
        fn register_routes(
            &self,
            #builder_ident: #kastron_path::KastronAppBuilder<()>,
        ) -> #kastron_path::KastronAppBuilder<()> {
            #body
        }
    })
}

/// 扫描宿主结构体泛型中的全部生命周期参数，避让生成不触发 E0496 遮蔽冲突的方法生命周期名。
fn fresh_module_lifetime(generics: &Generics) -> Lifetime {
    let used: HashSet<String> = generics
        .lifetimes()
        .map(|lt| lt.lifetime.ident.to_string())
        .collect();

    if !used.contains("__kastron_mod") {
        return Lifetime::new("'__kastron_mod", Span::mixed_site());
    }

    let mut idx = 0usize;
    loop {
        let candidate = format!("__kastron_mod_{idx}");
        if !used.contains(&candidate) {
            return Lifetime::new(&format!("'{candidate}"), Span::mixed_site());
        }
        idx += 1;
    }
}

/// 将 `routes = [handler_route]` 中的函数路径自动转为调用 `handler_route()`，同时兼容直接返回 `RouteEntry<()>` 的调用表达式。
fn route_entry_expr_tokens(expr: &Expr) -> TokenStream {
    let unwrapped = unwrap_expr_parens(expr);
    match unwrapped {
        Expr::Path(path) => quote! { #path() },
        Expr::Closure(_) => quote! { (#unwrapped)() },
        _ => quote! { #expr },
    }
}

fn unwrap_expr_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Group(group) => expr = &group.expr,
            Expr::Paren(paren) => expr = &paren.expr,
            _ => return expr,
        }
    }
}
