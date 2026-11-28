#[kastron::schema]
struct TupleNotSupported(String, u32);

#[kastron::post("/empty-scheme", access = "")]
async fn empty_scheme() -> &'static str {
    "no"
}

#[kastron::get("/wrong-case", access = "Public")]
async fn wrong_case_public() -> &'static str {
    "no"
}

fn main() {}
