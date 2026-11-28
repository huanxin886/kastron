#[kastron::get("/missing-access")]
async fn missing_access_handler() -> &'static str {
    "denied"
}

fn main() {}
