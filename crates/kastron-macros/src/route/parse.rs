use proc_macro2::Span;
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{
    Expr, ExprArray, ExprLit, Ident, Lit, LitBool, LitStr, Path, Token, Type, parenthesized,
};

use crate::{default_kastron_path, parse_crate_path, unraw_ident_string};

pub(crate) enum AccessArg {
    Public,
    Protected(LitStr),
}

pub(crate) enum StatusSpec {
    DefaultOk,
    LiteralCode(u16),
    Expr(Expr),
}

pub(crate) struct ResponseSchemaArg {
    pub(crate) status: StatusSpec,
    pub(crate) ty: Type,
}

pub(crate) enum RequestSchemaArg {
    Plain(Type),
    Validated(Type),
}

pub(crate) struct RouteArgs {
    pub(crate) path: LitStr,
    pub(crate) access: AccessArg,
    pub(crate) id: Option<LitStr>,
    pub(crate) summary: Option<LitStr>,
    pub(crate) description: Option<LitStr>,
    pub(crate) tags: Option<Vec<LitStr>>,
    pub(crate) operation_id: Option<LitStr>,
    pub(crate) deprecated: Option<LitBool>,
    pub(crate) max_body_bytes: Option<Expr>,
    pub(crate) request_schema: Option<RequestSchemaArg>,
    pub(crate) response_schemas: Vec<ResponseSchemaArg>,
    pub(crate) state: Option<Type>,
    pub(crate) kastron_path: Path,
}

impl Parse for RouteArgs {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.is_empty() {
            return Err(syn::Error::new(
                Span::call_site(),
                "expected route path string literal and explicit `access = \"...\"` policy, e.g. `(\"/path\", access = \"public\")`",
            ));
        }

        let path: LitStr = input.parse().map_err(|_| {
            syn::Error::new(
                input.span(),
                "expected route path string literal as first argument, e.g. `\"/echo\"`",
            )
        })?;
        let path_val = path.value();
        if path_val.is_empty() || !path_val.starts_with('/') {
            return Err(syn::Error::new(
                path.span(),
                "route path must start with `/`, e.g. `\"/echo\"`",
            ));
        }

        let mut access: Option<AccessArg> = None;
        let mut id: Option<LitStr> = None;
        let mut summary: Option<LitStr> = None;
        let mut description: Option<LitStr> = None;
        let mut tags: Option<Vec<LitStr>> = None;
        let mut operation_id: Option<LitStr> = None;
        let mut deprecated: Option<LitBool> = None;
        let mut max_body_bytes: Option<Expr> = None;
        let mut request_schema: Option<RequestSchemaArg> = None;
        let mut response_schemas: Vec<ResponseSchemaArg> = Vec::new();
        let mut state: Option<Type> = None;
        let mut kastron_path: Option<Path> = None;

        while !input.is_empty() {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }

            // `crate` 是 Rust 关键字，不能直接按普通 `Ident` 解析，需单独分支识别。
            let (key_name, key_span) = if input.peek(Token![crate]) {
                let tok = input.parse::<Token![crate]>()?;
                ("crate".to_owned(), tok.span)
            } else {
                let ident: Ident = input.parse()?;
                (unraw_ident_string(&ident), ident.span())
            };

            input.parse::<Token![=]>()?;

            match key_name.as_str() {
                "access" => {
                    reject_duplicate(&access, key_span, "access")?;
                    let lit: LitStr = parse_lit_str(
                        input,
                        "expected string literal for `access`, e.g. `access = \"public\"` or `access = \"api_key\"`",
                    )?;
                    access = Some(parse_access_policy(lit)?);
                }
                "id" => {
                    reject_duplicate(&id, key_span, "id")?;
                    let lit = parse_lit_str(input, "expected string literal for `id`")?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(lit.span(), "route `id` must not be empty"));
                    }
                    id = Some(lit);
                }
                "summary" => {
                    reject_duplicate(&summary, key_span, "summary")?;
                    summary = Some(parse_lit_str(
                        input,
                        "expected string literal for `summary`",
                    )?);
                }
                "description" => {
                    reject_duplicate(&description, key_span, "description")?;
                    description = Some(parse_lit_str(
                        input,
                        "expected string literal for `description`",
                    )?);
                }
                "tags" => {
                    reject_duplicate(&tags, key_span, "tags")?;
                    tags = Some(parse_string_array(input)?);
                }
                "operation_id" => {
                    reject_duplicate(&operation_id, key_span, "operation_id")?;
                    let lit = parse_lit_str(input, "expected string literal for `operation_id`")?;
                    if lit.value().trim().is_empty() {
                        return Err(syn::Error::new(
                            lit.span(),
                            "`operation_id` must not be empty",
                        ));
                    }
                    operation_id = Some(lit);
                }
                "deprecated" => {
                    reject_duplicate(&deprecated, key_span, "deprecated")?;
                    let lit: LitBool = input.parse().map_err(|_| {
                        syn::Error::new(
                            input.span(),
                            "expected boolean literal (`true` or `false`) for `deprecated`",
                        )
                    })?;
                    deprecated = Some(lit);
                }
                "max_body_bytes" => {
                    reject_duplicate(&max_body_bytes, key_span, "max_body_bytes")?;
                    max_body_bytes = Some(input.parse::<Expr>()?);
                }
                "request_schema" => {
                    if request_schema.is_some() {
                        return Err(syn::Error::new(
                            key_span,
                            "cannot specify multiple `request_schema` / `request_schema_validated` arguments",
                        ));
                    }
                    request_schema = Some(RequestSchemaArg::Plain(input.parse::<Type>()?));
                }
                "request_schema_validated" => {
                    if request_schema.is_some() {
                        return Err(syn::Error::new(
                            key_span,
                            "cannot specify multiple `request_schema` / `request_schema_validated` arguments",
                        ));
                    }
                    request_schema = Some(RequestSchemaArg::Validated(input.parse::<Type>()?));
                }
                "response_schema" => {
                    response_schemas.push(parse_response_schema_arg(input)?);
                }
                "state" => {
                    reject_duplicate(&state, key_span, "state")?;
                    state = Some(input.parse::<Type>()?);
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
                            "unknown route attribute argument `{unknown}`; supported arguments: `access`, `id`, `summary`, `description`, `tags`, `operation_id`, `deprecated`, `max_body_bytes`, `request_schema`, `request_schema_validated`, `response_schema`, `state`, `crate`"
                        ),
                    ));
                }
            }
        }

        // 编译期守住默认拒绝原则：漏写 `access` 直接阻断编译，绝不回退到隐式公开。
        let Some(access) = access else {
            return Err(syn::Error::new(
                path.span(),
                "missing required `access` attribute argument (default-deny): specify `access = \"public\"` or `access = \"<scheme>\"`",
            ));
        };

        Ok(Self {
            path,
            access,
            id,
            summary,
            description,
            tags,
            operation_id,
            deprecated,
            max_body_bytes,
            request_schema,
            response_schemas,
            state,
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

fn parse_access_policy(lit: LitStr) -> syn::Result<AccessArg> {
    let val = lit.value();
    if val.is_empty()
        || val.trim() != val
        || val.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(syn::Error::new(
            lit.span(),
            "invalid `access` policy: expected `\"public\"` or a non-empty auth scheme identifier without whitespace",
        ));
    }
    if val == "public" {
        return Ok(AccessArg::Public);
    }
    // 拦截大小写误写的 `"Public"` / `"PUBLIC"`，防止调用方误以为声明了公开路由却在运行期变成未知鉴权方案。
    if val.eq_ignore_ascii_case("public") {
        return Err(syn::Error::new(
            lit.span(),
            "ambiguous `access` policy: use exact lowercase `access = \"public\"` for public routes",
        ));
    }
    Ok(AccessArg::Protected(lit))
}

fn parse_string_array(input: ParseStream<'_>) -> syn::Result<Vec<LitStr>> {
    let arr: ExprArray = input.parse().map_err(|_| {
        syn::Error::new(
            input.span(),
            "expected array of string literals for `tags`, e.g. `tags = [\"users\", \"v1\"]`",
        )
    })?;
    let mut out = Vec::with_capacity(arr.elems.len());
    for elem in arr.elems {
        match elem {
            Expr::Lit(ExprLit {
                lit: Lit::Str(s), ..
            }) => out.push(s),
            other => {
                return Err(syn::Error::new_spanned(
                    other,
                    "every element in `tags` must be a string literal",
                ));
            }
        }
    }
    Ok(out)
}

fn parse_response_schema_arg(input: ParseStream<'_>) -> syn::Result<ResponseSchemaArg> {
    if input.peek(syn::token::Paren) {
        let content;
        let paren_tok = parenthesized!(content in input);
        // 兼容 `response_schema = ()`（将单元类型 `()` 视为默认 200 状态码的空体响应 Schema）。
        if content.is_empty() {
            let unit_ty: Type = syn::parse2(quote! { () }).expect("unit type");
            let _ = paren_tok;
            return Ok(ResponseSchemaArg {
                status: StatusSpec::DefaultOk,
                ty: unit_ty,
            });
        }

        let status_expr: Expr = content.parse()?;
        content.parse::<Token![,]>().map_err(|_| {
            syn::Error::new(
                content.span(),
                "expected `(status_code, SchemaType)` tuple for `response_schema`, e.g. `(201, ProjectOutput)`",
            )
        })?;
        let ty: Type = content.parse()?;
        if content.peek(Token![,]) {
            content.parse::<Token![,]>()?;
        }
        if !content.is_empty() {
            return Err(syn::Error::new(
                content.span(),
                "`response_schema` tuple must have exactly two elements: `(status_code, SchemaType)`",
            ));
        }

        let status = match &status_expr {
            Expr::Lit(ExprLit {
                lit: Lit::Int(lit_int),
                ..
            }) => {
                let code = lit_int.base10_parse::<u16>().map_err(|_| {
                    syn::Error::new(
                        lit_int.span(),
                        "HTTP status code must be an integer between 100 and 599",
                    )
                })?;
                if !(100..=599).contains(&code) {
                    return Err(syn::Error::new(
                        lit_int.span(),
                        format!("HTTP status code `{code}` out of valid range 100..=599"),
                    ));
                }
                StatusSpec::LiteralCode(code)
            }
            _ => StatusSpec::Expr(status_expr),
        };

        return Ok(ResponseSchemaArg { status, ty });
    }

    let ty: Type = input.parse()?;
    Ok(ResponseSchemaArg {
        status: StatusSpec::DefaultOk,
        ty,
    })
}
