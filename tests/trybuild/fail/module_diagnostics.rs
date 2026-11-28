#[kastron::module(name = "")]
struct EmptyNameModule;

#[kastron::module(unknown_opt = "bad")]
struct UnknownArgModule;

#[kastron::module(prefix = "missing_leading_slash")]
struct BadPrefixModule;

#[kastron::module(provides = [""])]
struct EmptyServiceKeyModule;

#[kastron::module(name = "enum_mod")]
enum NotAStructEnum {
    Variant,
}

#[kastron::module(name = "fn_mod")]
fn not_a_struct_fn() {}

fn main() {}
