use kastron::{ApiOk, KastronApp, RawRequest, ValidJson, serde_json::Value};

#[kastron::post("/double-body", access = "public")]
async fn double_body_handler(
    ValidJson(json): ValidJson<Value>,
    _raw: RawRequest,
) -> ApiOk<Value> {
    ApiOk::new(json)
}

fn main() {
    let _ = KastronApp::builder().route_entry(double_body_handler_route());
}
