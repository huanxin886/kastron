#[kastron::module(name = "dup_a", name = "dup_b")]
struct DuplicateNameModule;

#[kastron::module(prefix = "/v1", prefix = "/v2")]
struct DuplicatePrefixModule;

#[kastron::module(crate = "::kastron", crate = "kastron")]
struct DuplicateCrateModule;

#[kastron::module(crate = "")]
struct EmptyCratePathModule;

#[kastron::module(crate = "not a::path")]
struct InvalidCratePathModule;

fn main() {}
