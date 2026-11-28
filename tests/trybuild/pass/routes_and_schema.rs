use std::sync::Arc;

use kastron::{
    ApiOk, KastronApp, KastronResult, State, StaticTokenVerifier, ValidatedJson,
};

#[kastron::schema]
#[derive(Clone, Debug)]
pub struct TagSpec {
    #[validate(length(min = 2, max = 16))]
    #[schema(example = "core", description = "Tag identifier")]
    pub code: String,
}

#[kastron::schema(name = "CreateWorkspaceRequest")]
#[derive(Clone, Debug, serde::Serialize)]
pub struct CreateWorkspaceInput {
    #[validate(length(min = 3, max = 32))]
    #[schema(example = "kastron-edge", description = "Workspace name")]
    pub name: String,
    #[validate(range(min = 1, max = 64))]
    #[schema(example = 8)]
    pub seats: u32,
    #[validate(non_empty)]
    #[schema(example = "team-sec")]
    pub owner: String,
    #[validate(length(min = 1, max = 5), nested)]
    pub tags: Vec<TagSpec>,
    #[validate(length(min = 2, max = 64))]
    #[schema(description = "Optional workspace note")]
    pub note: Option<String>,
}

#[kastron::schema]
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct WorkspaceResponse {
    #[schema(example = "ws_01")]
    pub id: String,
    #[schema(example = "kastron-edge")]
    pub name: String,
}

#[derive(Clone)]
pub struct AppCtx {
    pub prefix: Arc<str>,
}

#[kastron::get("/health", access = "public", summary = "Health probe", response_schema = String)]
pub async fn health() -> &'static str {
    "ok"
}

#[kastron::post(
    "/workspaces",
    access = "api_key",
    id = "create_workspace",
    summary = "Create workspace",
    description = "Creates a validated workspace",
    tags = ["workspaces", "v1"],
    operation_id = "createWorkspace",
    deprecated = false,
    max_body_bytes = 8192,
    request_schema_validated = CreateWorkspaceInput,
    response_schema = (201, WorkspaceResponse),
    state = AppCtx,
)]
pub async fn create_workspace(
    State(ctx): State<AppCtx>,
    ValidatedJson(input): ValidatedJson<CreateWorkspaceInput>,
) -> KastronResult<ApiOk<WorkspaceResponse>> {
    Ok(ApiOk::created(WorkspaceResponse {
        id: format!("{}_01", ctx.prefix),
        name: input.name,
    }))
}

fn main() {
    let app = KastronApp::builder_with_state::<AppCtx>()
        .auth_verifier(
            "api_key",
            StaticTokenVerifier::bearer("api_key").with_token("tok", "u1"),
        )
        .route_entry(health_route().with_state(()))
        .route_entry(create_workspace_route())
        .build_with_state(AppCtx {
            prefix: Arc::from("ws"),
        })
        .expect("app builds cleanly");
    assert_eq!(app.routes().len(), 2);
}
