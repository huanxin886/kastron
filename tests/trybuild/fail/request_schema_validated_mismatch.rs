#![allow(unused_imports)]

use kastron::{ApiOk, ValidJson, ValidatedJson};

#[kastron::schema]
pub struct InputA {
    #[validate(non_empty)]
    pub name: String,
}

#[kastron::schema]
pub struct InputB {
    #[validate(non_empty)]
    pub title: String,
}

#[kastron::post("/mispaired-valid-json", access = "public", request_schema_validated = InputA)]
async fn mispaired_valid_json(ValidJson(body): ValidJson<InputA>) -> ApiOk<String> {
    ApiOk::new(body.name)
}

#[kastron::post("/missing-validated-json", access = "public", request_schema_validated = InputA)]
async fn missing_validated_json() -> &'static str {
    "nope"
}

#[kastron::post("/wrong-inner-type", access = "public", request_schema_validated = InputA)]
async fn wrong_inner_type(ValidatedJson(body): ValidatedJson<InputB>) -> ApiOk<String> {
    ApiOk::new(body.title)
}

fn main() {}
