use kastron as renamed_kastron;

#[renamed_kastron::schema(crate = "renamed_kastron", name = "RenamedEchoPayload")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchoPayload {
    #[validate(non_empty, length(max = 32))]
    #[schema(example = "hello-renamed", description = "Echo message")]
    pub message: String,
    #[validate(range(min = 1, max = 10))]
    #[schema(example = 2)]
    pub repeat: u8,
}

#[renamed_kastron::post(
    "/renamed-echo",
    access = "public",
    crate = "renamed_kastron",
    request_schema_validated = EchoPayload,
    response_schema = EchoPayload,
)]
pub async fn renamed_echo(
    renamed_kastron::ValidatedJson(payload): renamed_kastron::ValidatedJson<EchoPayload>,
) -> renamed_kastron::ApiOk<EchoPayload> {
    renamed_kastron::ApiOk::new(payload)
}

fn main() {
    let app = renamed_kastron::KastronApp::builder()
        .route_entry(renamed_echo_route())
        .build()
        .expect("renamed crate route builds");
    assert_eq!(app.routes().len(), 1);
    assert_eq!(
        <EchoPayload as renamed_kastron::KastronSchema>::schema_name(),
        "RenamedEchoPayload"
    );
}
