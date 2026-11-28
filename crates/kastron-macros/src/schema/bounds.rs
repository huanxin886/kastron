use std::cmp::Ordering;
use std::fmt;

use proc_macro2::Span;
use syn::{Expr, ExprBinary, ExprLit, ExprPath, ExprUnary, Lit, UnOp};

#[derive(Clone, Copy)]
enum ExactBound {
    Signed(i128),
    Unsigned(u128),
    Float(f64),
}

impl fmt::Display for ExactBound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signed(v) => write!(f, "{v}"),
            Self::Unsigned(v) => write!(f, "{v}"),
            Self::Float(v) => write!(f, "{v}"),
        }
    }
}

pub(crate) fn verify_length_bounds(
    min: &Option<Expr>,
    max: &Option<Expr>,
    span: Span,
) -> syn::Result<()> {
    let min_val = match min {
        Some(e) => parse_length_bound(e)?,
        None => None,
    };
    let max_val = match max {
        Some(e) => parse_length_bound(e)?,
        None => None,
    };
    if let (Some(a), Some(b)) = (min_val, max_val) {
        if a > b {
            return Err(syn::Error::new(
                span,
                format!("`length` min ({a}) must not exceed max ({b})"),
            ));
        }
    }
    Ok(())
}

fn parse_length_bound(expr: &Expr) -> syn::Result<Option<u128>> {
    match parse_exact_numeric_bound(expr, "length")? {
        Some(ExactBound::Unsigned(v)) => Ok(Some(v)),
        Some(ExactBound::Signed(v)) if v >= 0 => Ok(Some(v as u128)),
        Some(ExactBound::Signed(_)) => Err(syn::Error::new_spanned(
            expr,
            "`length` bound must be a non-negative integer",
        )),
        Some(ExactBound::Float(_)) => Err(syn::Error::new_spanned(
            expr,
            "`length` bound must be an integer, not a floating-point literal",
        )),
        None => Ok(None),
    }
}

/// 审计 H3 / Medium：使用精确 128 位整数比较（绝不经 `f64` 截断 2^53 以上精度）并拒绝非有限浮点边界。
pub(crate) fn verify_range_bounds(
    min: &Option<Expr>,
    max: &Option<Expr>,
    span: Span,
) -> syn::Result<()> {
    let min_val = match min {
        Some(e) => parse_exact_numeric_bound(e, "range")?,
        None => None,
    };
    let max_val = match max {
        Some(e) => parse_exact_numeric_bound(e, "range")?,
        None => None,
    };
    if let (Some(a), Some(b)) = (min_val, max_val) {
        if cmp_exact_bounds(a, b) == Ordering::Greater {
            return Err(syn::Error::new(
                span,
                format!("`range` min ({a}) must not exceed max ({b})"),
            ));
        }
    }
    Ok(())
}

fn parse_exact_numeric_bound(expr: &Expr, rule_name: &str) -> syn::Result<Option<ExactBound>> {
    let expr = unwrap_expr_parens(expr);
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Int(lit_int),
            ..
        }) => {
            let v = lit_int.base10_parse::<u128>().map_err(|_| {
                syn::Error::new(
                    lit_int.span(),
                    format!("`{rule_name}` integer literal exceeds `u128` range"),
                )
            })?;
            Ok(Some(ExactBound::Unsigned(v)))
        }
        Expr::Lit(ExprLit {
            lit: Lit::Float(lit_float),
            ..
        }) => {
            let v = lit_float.base10_parse::<f64>().map_err(|_| {
                syn::Error::new(
                    lit_float.span(),
                    format!("invalid floating-point literal in `{rule_name}`"),
                )
            })?;
            if !v.is_finite() {
                return Err(syn::Error::new(
                    lit_float.span(),
                    format!(
                        "`{rule_name}` bound must be a finite number; `NaN` and `Infinity` are not allowed"
                    ),
                ));
            }
            Ok(Some(ExactBound::Float(v)))
        }
        Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr: inner,
            ..
        }) => {
            let inner = unwrap_expr_parens(inner);
            if is_non_finite_float_path(inner) {
                return Err(syn::Error::new_spanned(
                    expr,
                    format!(
                        "`{rule_name}` bound must be a finite number; `NaN` and `Infinity` are not allowed"
                    ),
                ));
            }
            match inner {
                Expr::Lit(ExprLit {
                    lit: Lit::Int(lit_int),
                    ..
                }) => {
                    let mag = lit_int.base10_parse::<u128>().map_err(|_| {
                        syn::Error::new(
                            lit_int.span(),
                            format!("`{rule_name}` negative integer literal exceeds `i128` range"),
                        )
                    })?;
                    let signed = negate_u128_to_i128(mag).ok_or_else(|| {
                        syn::Error::new_spanned(
                            expr,
                            format!(
                                "`{rule_name}` negative integer literal is smaller than `i128::MIN`"
                            ),
                        )
                    })?;
                    Ok(Some(ExactBound::Signed(signed)))
                }
                Expr::Lit(ExprLit {
                    lit: Lit::Float(lit_float),
                    ..
                }) => {
                    let v = -lit_float.base10_parse::<f64>().map_err(|_| {
                        syn::Error::new(
                            lit_float.span(),
                            format!("invalid floating-point literal in `{rule_name}`"),
                        )
                    })?;
                    if !v.is_finite() {
                        return Err(syn::Error::new_spanned(
                            expr,
                            format!(
                                "`{rule_name}` bound must be a finite number; `NaN` and `Infinity` are not allowed"
                            ),
                        ));
                    }
                    Ok(Some(ExactBound::Float(v)))
                }
                _ => Ok(None),
            }
        }
        Expr::Path(_) if is_non_finite_float_path(expr) => Err(syn::Error::new_spanned(
            expr,
            format!(
                "`{rule_name}` bound must be a finite number; `NaN` and `Infinity` are not allowed"
            ),
        )),
        Expr::Binary(ExprBinary {
            op: syn::BinOp::Div(_),
            right,
            ..
        }) if is_zero_float_lit(unwrap_expr_parens(right)) => Err(syn::Error::new_spanned(
            expr,
            format!(
                "`{rule_name}` bound divides by zero and produces a non-finite float (`NaN` / `Infinity`)"
            ),
        )),
        _ => Ok(None),
    }
}

fn unwrap_expr_parens(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Group(g) => expr = &g.expr,
            Expr::Paren(p) => expr = &p.expr,
            _ => return expr,
        }
    }
}

fn is_non_finite_float_path(expr: &Expr) -> bool {
    let Expr::Path(ExprPath { path, .. }) = expr else {
        return false;
    };
    let Some(last) = path.segments.last() else {
        return false;
    };
    matches!(
        last.ident.to_string().as_str(),
        "NAN" | "INFINITY" | "NEG_INFINITY"
    )
}

fn is_zero_float_lit(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Float(f), ..
        }) => f.base10_parse::<f64>().ok() == Some(0.0),
        Expr::Unary(ExprUnary {
            op: UnOp::Neg(_),
            expr: inner,
            ..
        }) => is_zero_float_lit(unwrap_expr_parens(inner)),
        _ => false,
    }
}

fn negate_u128_to_i128(mag: u128) -> Option<i128> {
    const I128_MIN_MAG: u128 = 1u128 << 127;
    match mag.cmp(&I128_MIN_MAG) {
        Ordering::Equal => Some(i128::MIN),
        Ordering::Less => Some(-(mag as i128)),
        Ordering::Greater => None,
    }
}

fn cmp_exact_bounds(a: ExactBound, b: ExactBound) -> Ordering {
    match (a, b) {
        (ExactBound::Unsigned(x), ExactBound::Unsigned(y)) => x.cmp(&y),
        (ExactBound::Signed(x), ExactBound::Signed(y)) => x.cmp(&y),
        (ExactBound::Signed(x), ExactBound::Unsigned(y)) => {
            if x < 0 {
                Ordering::Less
            } else {
                (x as u128).cmp(&y)
            }
        }
        (ExactBound::Unsigned(x), ExactBound::Signed(y)) => {
            if y < 0 {
                Ordering::Greater
            } else {
                x.cmp(&(y as u128))
            }
        }
        (ExactBound::Float(x), ExactBound::Float(y)) => x.total_cmp(&y),
        (ExactBound::Unsigned(x), ExactBound::Float(y)) => cmp_u128_f64(x, y),
        (ExactBound::Float(x), ExactBound::Unsigned(y)) => cmp_u128_f64(y, x).reverse(),
        (ExactBound::Signed(x), ExactBound::Float(y)) => cmp_i128_f64(x, y),
        (ExactBound::Float(x), ExactBound::Signed(y)) => cmp_i128_f64(y, x).reverse(),
    }
}

/// 精确比较 `u128` 与有限 `f64`，不把 `u128` 舍入为 `f64`。
fn cmp_u128_f64(int_val: u128, flt_val: f64) -> Ordering {
    if flt_val < 0.0 {
        return Ordering::Greater;
    }
    // `2^128` 在 IEEE-754 f64 中可精确表示；任何 `>= 2^128` 的有限 f64 严格大于全部 `u128`。
    const TWO_POW_128: f64 = 340282366920938463463374607431768211456.0;
    if flt_val >= TWO_POW_128 {
        return Ordering::Less;
    }
    let trunc = flt_val.trunc();
    let flt_int = trunc as u128;
    match int_val.cmp(&flt_int) {
        Ordering::Less => Ordering::Less,
        Ordering::Greater => Ordering::Greater,
        Ordering::Equal => {
            if flt_val > trunc {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        }
    }
}

fn cmp_i128_f64(int_val: i128, flt_val: f64) -> Ordering {
    if int_val >= 0 {
        cmp_u128_f64(int_val as u128, flt_val)
    } else if flt_val >= 0.0 {
        Ordering::Less
    } else {
        let abs_int = int_val.unsigned_abs();
        cmp_u128_f64(abs_int, -flt_val).reverse()
    }
}
