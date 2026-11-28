use std::net::SocketAddr;

use kastron::{
    AccessPolicy, ApiOk, KastronApp, KastronResult, KastronServer, RawRequest, RouteSpec,
    StaticTokenVerifier, VerifiedCaller,
};

async fn health() -> ApiOk<&'static str> {
    ApiOk::new("ok")
}

async fn protected_raw(caller: VerifiedCaller, raw: RawRequest) -> KastronResult<ApiOk<String>> {
    let bytes = raw.into_limited_bytes(4096).await?;
    Ok(ApiOk::new(format!("{}:{}", caller.subject(), bytes.len())))
}

#[allow(dead_code)]
async fn _verify_server_signature(addr: SocketAddr, app: KastronApp) -> std::io::Result<()> {
    let server = KastronServer::bind(addr, app).await?;
    server.run().await
}

fn main() {
    let verifier = StaticTokenVerifier::bearer("bearer").with_token("tok", "svc-a");
    let app = KastronApp::builder()
        .auth_verifier("bearer", verifier)
        .route(
            RouteSpec::get("health", "/health", AccessPolicy::public()),
            health,
        )
        .route(
            RouteSpec::post("raw", "/raw", AccessPolicy::protected("bearer")),
            protected_raw,
        )
        .build()
        .expect("minimal consumer app builds cleanly");

    assert_eq!(app.routes().len(), 2);
}
