//! 独立外部消费方包重命名验证（`kastron_alias = { package = "kastron", features = ["full"] }`）。
//!
//! 核验 `#[kastron_alias::post(..., crate = "kastron_alias")]`、`#[kastron_alias::schema(crate = "kastron_alias")]`
//! 与 `#[kastron_alias::module(..., crate = "kastron_alias")]` 在真实 Cargo 包重命名场景下不硬编码 `::kastron`，
//! 并完成构建、校验、OpenAPI 3.1.0 生成与 `SnapshotPublisher` 热发布冒烟验证。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kastron_alias::{
    AccessPolicy, ApiKeyRecord, ApiKeyVerifier, ApiOk, DrainOutcome, InMemoryApiKeyStore,
    InMemoryAuditSink, KastronApp, KastronModule, KastronResult, ModuleContext, ModuleFuture,
    OpenApiConfig, OpenApiInfo, ReloadConfig, RouteGroup, ServiceKey, SnapshotCandidate,
    SnapshotPublisher, SnapshotVersion, ValidatedJson, VerifiedCaller, generate_openapi,
    mount_openapi_routes, validate_schema_examples,
};

#[kastron_alias::schema(crate = "kastron_alias")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingPayload {
    #[validate(length(min = 2, max = 64))]
    #[schema(example = "hello-alias", description = "Ping message")]
    pub message: String,
    #[validate(range(min = 1, max = 3))]
    #[schema(example = 2, description = "Repeat count")]
    pub repeat: u8,
}

#[kastron_alias::schema(crate = "kastron_alias")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingReply {
    #[schema(example = "hello-alias hello-alias", description = "Joined reply")]
    pub echoed: String,
    #[schema(example = "renamed-client", description = "Verified caller subject")]
    pub caller: String,
}

#[kastron_alias::get(
    "/health",
    access = "public",
    id = "renamed.health",
    summary = "Health probe",
    tags = ["renamed"],
    crate = "kastron_alias",
)]
pub async fn health() -> ApiOk<String> {
    ApiOk::new("ok".to_owned())
}

#[kastron_alias::post(
    "/ping",
    access = "api_key",
    id = "renamed.ping",
    summary = "Authenticated ping via renamed kastron_alias",
    tags = ["renamed"],
    operation_id = "renamedPing",
    max_body_bytes = 2048,
    request_schema_validated = PingPayload,
    response_schema = (200, PingReply),
    crate = "kastron_alias",
)]
pub async fn ping(
    caller: VerifiedCaller,
    ValidatedJson(input): ValidatedJson<PingPayload>,
) -> KastronResult<ApiOk<PingReply>> {
    let echoed = (0..input.repeat)
        .map(|_| input.message.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(ApiOk::new(PingReply {
        echoed,
        caller: caller.subject().to_owned(),
    }))
}

fn build_renamed_app() -> KastronApp {
    let store = Arc::new(InMemoryApiKeyStore::new());
    store
        .insert(
            ApiKeyRecord::from_secret("rk_01", "renamed_secret_99").with_subject("renamed-client"),
        )
        .expect("insert renamed consumer api key");

    let api = RouteGroup::new("/api/v1")
        .route_entry(health_route())
        .route_entry(ping_route());

    let builder = KastronApp::builder()
        .auth_verifier(
            "api_key",
            ApiKeyVerifier::from_shared_store("api_key", store),
        )
        .group(api);

    let info = OpenApiInfo::new("Renamed Consumer API", "0.1.0");
    mount_openapi_routes(builder, OpenApiConfig::new(info, AccessPolicy::public()))
        .build()
        .expect("renamed consumer app must build")
}

#[kastron_alias::get(
    "/status",
    access = "public",
    id = "renamed.module.status",
    crate = "kastron_alias"
)]
pub async fn module_status() -> ApiOk<String> {
    ApiOk::new("module-ready".to_owned())
}

#[derive(Debug)]
pub struct RenamedServiceTag(pub &'static str);

#[kastron_alias::module(
    name = "renamed_core",
    provides = ["core_banner", RenamedServiceTag],
    on_init = Self::init,
    on_shutdown = Self::shutdown,
    crate = "kastron_alias",
)]
pub struct RenamedCoreModule {
    trace: Arc<Mutex<Vec<&'static str>>>,
}

impl RenamedCoreModule {
    async fn init(&self, ctx: &ModuleContext) -> KastronResult<()> {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("init:core");
        ctx.services()
            .register(ServiceKey::named("core_banner"), Arc::new("v-renamed"))
            .map_err(|e| kastron_alias::KastronError::internal(e.to_string()))?;
        ctx.services()
            .register_type(Arc::new(RenamedServiceTag("renamed-ok")))
            .map_err(|e| kastron_alias::KastronError::internal(e.to_string()))?;
        Ok(())
    }

    fn shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        let trace = Arc::clone(&self.trace);
        Box::pin(async move {
            trace
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push("shutdown:core");
            Ok(())
        })
    }
}

#[kastron_alias::module(
    name = "renamed_api",
    prefix = "/ext",
    requires = ["core_banner", RenamedServiceTag],
    routes = [module_status_route],
    on_init = Self::init,
    on_shutdown = Self::shutdown,
    crate = "kastron_alias",
)]
pub struct RenamedApiModule {
    trace: Arc<Mutex<Vec<&'static str>>>,
}

impl RenamedApiModule {
    async fn init(&self, ctx: &ModuleContext) -> KastronResult<()> {
        let _tag = ctx
            .services()
            .require_type::<RenamedServiceTag>()
            .map_err(|e| kastron_alias::KastronError::internal(e.to_string()))?;
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("init:api");
        Ok(())
    }

    async fn shutdown(&self, _ctx: &ModuleContext) -> KastronResult<()> {
        self.trace
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push("shutdown:api");
        Ok(())
    }
}

async fn run_reload_module_smoke() -> SnapshotVersion {
    let trace = Arc::new(Mutex::new(Vec::new()));
    let audit = Arc::new(InMemoryAuditSink::new());
    let config = ReloadConfig::new()
        .with_drain_timeout(Duration::from_millis(200))
        .with_module_shutdown_timeout(Duration::from_millis(500));

    let v1_cand = SnapshotCandidate::new(KastronApp::builder())
        .with_module(RenamedApiModule {
            trace: Arc::clone(&trace),
        })
        .with_module(RenamedCoreModule {
            trace: Arc::clone(&trace),
        })
        .with_reason("renamed consumer bootstrap v1");

    let publisher = SnapshotPublisher::bootstrap(v1_cand, audit.clone(), config)
        .await
        .expect("renamed consumer SnapshotPublisher bootstrap must succeed");
    assert_eq!(publisher.current_version(), SnapshotVersion::new(1));
    assert!(
        publisher
            .current_snapshot()
            .routes()
            .iter()
            .any(|r| r.path == "/ext/status")
    );

    let v2_cand = SnapshotCandidate::new(KastronApp::builder())
        .with_module(RenamedApiModule {
            trace: Arc::clone(&trace),
        })
        .with_module(RenamedCoreModule {
            trace: Arc::clone(&trace),
        })
        .with_reason("renamed consumer publish v2");
    let handle = publisher
        .publish(v2_cand)
        .await
        .expect("renamed consumer hot publish v2 must succeed");
    assert_eq!(handle.version, SnapshotVersion::new(2));
    let v1_drain = handle.wait_drain().await;
    assert_eq!(v1_drain.outcome, DrainOutcome::Clean);
    assert_eq!(
        v1_drain.module_shutdown.shutdown_order,
        vec!["renamed_api", "renamed_core"]
    );

    let final_version = publisher.current_version();
    let final_drain = publisher.shutdown().await;
    assert_eq!(final_drain.outcome, DrainOutcome::Clean);
    assert_eq!(
        final_drain.module_shutdown.shutdown_order,
        vec!["renamed_api", "renamed_core"]
    );
    assert!(audit.len() >= 4);

    let log = trace.lock().unwrap_or_else(|p| p.into_inner()).clone();
    assert_eq!(
        log,
        vec![
            "init:core",
            "init:api",
            "init:core",
            "init:api",
            "shutdown:api",
            "shutdown:core",
            "shutdown:api",
            "shutdown:core",
        ]
    );

    // 验证宏生成的 trait 元信息可通过 `KastronModule` 公开接口读取。
    let core = RenamedCoreModule {
        trace: Arc::clone(&trace),
    };
    assert_eq!(core.name(), "renamed_core");
    assert_eq!(core.provides().len(), 2);

    final_version
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let app = build_renamed_app();
    let doc = generate_openapi(&app, &OpenApiInfo::new("Renamed Consumer API", "0.1.0"));
    assert_eq!(doc["openapi"], "3.1.0");
    assert!(doc["paths"]["/api/v1/ping"]["post"].is_object());
    let summary = validate_schema_examples(&app, Duration::from_secs(2))
        .expect("schema examples must pass offline validation");
    assert!(summary.checked_schemas >= 2);
    let reload_ver = run_reload_module_smoke().await;
    println!(
        "renamed-consumer ok: routes={}, openapi={}, reload_version={}",
        app.routes().len(),
        doc["openapi"],
        reload_ver
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use kastron_alias::{KastronSchema, KastronValidate};

    #[tokio::test]
    async fn renamed_macros_support_direct_call_validation_and_openapi() {
        let valid = PingPayload {
            message: "ok".to_owned(),
            repeat: 2,
        };
        assert!(valid.validate().is_ok());

        let invalid = PingPayload {
            message: "x".to_owned(),
            repeat: 9,
        };
        let errs = invalid.validate().expect_err("must reject invalid fields");
        assert_eq!(errs.violations().len(), 2);

        assert_eq!(PingPayload::schema_name(), "PingPayload");
        assert_eq!(PingReply::schema_name(), "PingReply");

        let caller = VerifiedCaller::new("renamed-client", "api_key");
        let reply = ping(caller, ValidatedJson(valid))
            .await
            .expect("direct handler call must succeed")
            .into_inner();
        assert_eq!(reply.echoed, "ok ok");
        assert_eq!(reply.caller, "renamed-client");

        let app = build_renamed_app();
        let doc = generate_openapi(&app, &OpenApiInfo::new("Renamed Consumer API", "0.1.0"));
        assert_eq!(doc["openapi"], "3.1.0");
        assert_eq!(
            doc["paths"]["/api/v1/ping"]["post"]["operationId"],
            "renamedPing"
        );
        validate_schema_examples(&app, Duration::from_secs(2))
            .expect("schema examples must validate");
    }

    #[tokio::test]
    async fn renamed_module_macro_and_snapshot_publisher_smoke() {
        let ver = run_reload_module_smoke().await;
        assert_eq!(ver, SnapshotVersion::new(2));
    }
}
