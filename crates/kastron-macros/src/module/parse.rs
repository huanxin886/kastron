use proc_macro2::Span;
use syn::parse::{Parse, ParseStream};
use syn::{Expr, ExprPath, Ident, LitStr, Path, Token, Type, bracketed};

use crate::{default_kastron_path, parse_crate_path, unraw_ident_string};

pub(crate) enum ServiceKeyArg {
    Named(LitStr),
    Type(Box<Type>),
}

pub(crate) struct ModuleArgs {
    pub(crate) name: Option<LitStr>,
    pub(crate) prefix: Option<LitStr>,
    pub(crate) provides: Option<Vec<ServiceKeyArg>>,
    pub(crate) requires: Option<Vec<ServiceKeyArg>>,
    pub(crate) routes: Option<Vec<Expr>>,
    pub(crate) on_init: Option<ExprPath>,
    pub(crate) on_shutdown: Option<ExprPath>,
    pub(crate) kastron_path: Path,
}

impl Parse for ModuleArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let mut name: Option<LitStr> = None;
        let mut prefix: Option<LitStr> = None;
        let mut provides: Option<Vec<ServiceKeyArg>> = None;
        let mut requires: Option<Vec<ServiceKeyArg>> = None;
        let mut routes: Option<Vec<Expr>> = None;
        let mut on_init: Option<ExprPath> = None;
        let mut on_shutdown: Option<ExprPath> = None;
        let mut kastron_path: Option<Path> = None;

        while !input.is_empty() {
            // `crate` 是 Rust 关键字，不能按普通 `Ident` 解析，需单独分支识别。
            let (key_name, key_span) = if input.peek(Token![crate]) {
                let tok = input.parse::<Token![crate]>()?;
                ("crate".to_owned(), tok.span)
            } else {
                let ident: Ident = input.parse()?;
                (unraw_ident_string(&ident), ident.span())
            };

            input.parse::<Token![=]>()?;

            match key_name.as_str() {
                "name" => {
                    reject_duplicate(&name, key_span, "name")?;
                    let lit = parse_lit_str(
                        input,
                        "expected string literal for `name`, e.g. `name = \"users\"`",
                    )?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(
                            lit.span(),
                            "module `name` must not be empty",
                        ));
                    }
                    name = Some(lit);
                }
                "prefix" => {
                    reject_duplicate(&prefix, key_span, "prefix")?;
                    let lit = parse_lit_str(
                        input,
                        "expected string literal for `prefix`, e.g. `prefix = \"/v1\"`",
                    )?;
                    let val = lit.value();
                    if val.is_empty()
                        || !val.starts_with('/')
                        || val.chars().any(|ch| ch.is_whitespace() || ch.is_control())
                    {
                        return Err(syn::Error::new(
                            lit.span(),
                            "module `prefix` must start with `/` and contain no whitespace, e.g. `prefix = \"/v1\"`",
                        ));
                    }
                    prefix = Some(lit);
                }
                "provides" => {
                    reject_duplicate(&provides, key_span, "provides")?;
                    provides = Some(parse_service_key_list(input, "provides")?);
                }
                "requires" => {
                    reject_duplicate(&requires, key_span, "requires")?;
                    requires = Some(parse_service_key_list(input, "requires")?);
                }
                "routes" => {
                    reject_duplicate(&routes, key_span, "routes")?;
                    routes = Some(parse_route_list(input)?);
                }
                "on_init" => {
                    reject_duplicate(&on_init, key_span, "on_init")?;
                    let path = input.parse::<ExprPath>().map_err(|_| {
                        syn::Error::new(
                            input.span(),
                            "expected function path for `on_init`, e.g. `on_init = Self::init` or `on_init = path::to::init_fn`",
                        )
                    })?;
                    on_init = Some(path);
                }
                "on_shutdown" => {
                    reject_duplicate(&on_shutdown, key_span, "on_shutdown")?;
                    let path = input.parse::<ExprPath>().map_err(|_| {
                        syn::Error::new(
                            input.span(),
                            "expected function path for `on_shutdown`, e.g. `on_shutdown = Self::shutdown` or `on_shutdown = path::to::shutdown_fn`",
                        )
                    })?;
                    on_shutdown = Some(path);
                }
                "crate" => {
                    reject_duplicate(&kastron_path, key_span, "crate")?;
                    let lit = parse_lit_str(
                        input,
                        "expected crate path string literal, e.g. `crate = \"::kastron\"`",
                    )?;
                    kastron_path = Some(parse_crate_path(&lit)?);
                }
                unknown => {
                    return Err(syn::Error::new(
                        key_span,
                        format!(
                            "unknown `#[kastron::module]` argument `{unknown}`; supported arguments: `name`, `prefix`, `provides`, `requires`, `routes`, `on_init`, `on_shutdown`, `crate`"
                        ),
                    ));
                }
            }

            if !input.is_empty() {
                input.parse::<Token![,]>()?;
            }
        }

        Ok(Self {
            name,
            prefix,
            provides,
            requires,
            routes,
            on_init,
            on_shutdown,
            kastron_path: kastron_path.unwrap_or_else(default_kastron_path),
        })
    }
}

fn reject_duplicate<T>(slot: &Option<T>, span: Span, name: &str) -> syn::Result<()> {
    if slot.is_some() {
        return Err(syn::Error::new(
            span,
            format!("duplicate `{name}` attribute argument"),
        ));
    }
    Ok(())
}

fn parse_lit_str(input: ParseStream<'_>, msg: &str) -> syn::Result<LitStr> {
    input
        .parse::<LitStr>()
        .map_err(|_| syn::Error::new(input.span(), msg))
}

/// 解析 `[ "svc_name", MyServiceType ]` 混合列表，兼容按名服务键与强类型 `ServiceKey::of::<T>()`。
fn parse_service_key_list(
    input: ParseStream<'_>,
    arg_name: &str,
) -> syn::Result<Vec<ServiceKeyArg>> {
    if !input.peek(syn::token::Bracket) {
        return Err(syn::Error::new(
            input.span(),
            format!(
                "expected bracketed list for `{arg_name}`, e.g. `{arg_name} = [\"db\", MyService]`"
            ),
        ));
    }

    let content;
    bracketed!(content in input);
    let mut keys = Vec::new();
    while !content.is_empty() {
        if content.peek(LitStr) {
            let lit: LitStr = content.parse()?;
            if lit.value().trim().is_empty() {
                return Err(syn::Error::new(
                    lit.span(),
                    format!("service key name in `{arg_name}` must not be empty"),
                ));
            }
            keys.push(ServiceKeyArg::Named(lit));
        } else {
            let ty: Type = content.parse().map_err(|_| {
                syn::Error::new(
                    content.span(),
                    format!(
                        "expected service name string literal or Rust type path in `{arg_name}`, e.g. `\"db\"` or `MyService`"
                    ),
                )
            })?;
            keys.push(ServiceKeyArg::Type(Box::new(ty)));
        }

        if !content.is_empty() {
            content.parse::<Token![,]>()?;
        }
    }

    Ok(keys)
}

fn parse_route_list(input: ParseStream<'_>) -> syn::Result<Vec<Expr>> {
    if !input.peek(syn::token::Bracket) {
        return Err(syn::Error::new(
            input.span(),
            "expected bracketed list of route functions or expressions for `routes`, e.g. `routes = [health_route]`",
        ));
    }

    let content;
    bracketed!(content in input);
    let mut routes = Vec::new();
    while !content.is_empty() {
        let expr: Expr = content.parse()?;
        routes.push(expr);
        if !content.is_empty() {
            content.parse::<Token![,]>()?;
        }
    }

    Ok(routes)
}
