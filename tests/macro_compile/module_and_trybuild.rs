//! `#[kastron::module]` 运行时测试、trybuild 编译正反例套件与双特性门控验证。

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "reload")]
mod module_macro_runtime_suite {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use http::{Request, StatusCode, header};
    use kastron::{
        InitializedModules, KastronApp, KastronError, KastronModule, KastronResult, ModuleContext,
        ModuleFuture, ServiceContainer, ServiceKey,
    };

    use crate::send_request;

    #[derive(Debug)]
    struct DbPool(&'static str);

    #[kastron::get("/core-health", access = "public")]
    async fn core_health() -> &'static str {
        "core-ok"
    }

    #[kastron::get("/ping", access = "public")]
    async fn users_ping() -> &'static str {
        "users-ok"
    }

    #[kastron::module(
        provides = ["db_url", DbPool],
        routes = [core_health_route],
        on_init = Self::init,
        on_shutdown = Self::shutdown,
    )]
    struct CoreDbModule {
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl CoreDbModule {
        async fn init(&self, ctx: &ModuleContext) -> KastronResult<()> {
            ctx.services()
                .register(ServiceKey::named("db_url"), Arc::new("postgres://local"))
                .map_err(|e| KastronError::internal(e.to_string()))?;
            ctx.services()
                .register_type(Arc::new(DbPool("primary")))
                .map_err(|e| KastronError::internal(e.to_string()))?;
            self.events.lock().unwrap().push("init:core");
            Ok(())
        }

        fn shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
            Box::pin(async move {
                self.events.lock().unwrap().push("shutdown:core");
                Ok(())
            })
        }
    }

    #[kastron::module(
        name = "users_api",
        prefix = "/v1/users",
        requires = ["db_url", DbPool],
        routes = [users_ping_route],
        on_init = Self::init,
        on_shutdown = Self::shutdown,
    )]
    struct UsersApiModule {
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl UsersApiModule {
        async fn init(&self, ctx: &ModuleContext) -> KastronResult<()> {
            let url = ctx
                .services()
                .require::<&'static str>(ServiceKey::named("db_url"))
                .map_err(|e| KastronError::internal(e.to_string()))?;
            let pool = ctx
                .services()
                .require_type::<DbPool>()
                .map_err(|e| KastronError::internal(e.to_string()))?;
            assert_eq!(*url, "postgres://local");
            assert_eq!(pool.0, "primary");
            self.events.lock().unwrap().push("init:users");
            Ok(())
        }

        async fn shutdown(&self, _ctx: &ModuleContext) -> KastronResult<()> {
            self.events.lock().unwrap().push("shutdown:users");
            Ok(())
        }
    }

    #[kastron::module(name = "pruned", prefix = "/pruned", routes = [missing_route])]
    #[cfg(any())]
    struct PrunedModule {
        _dead: NonExistentPrunedType,
    }

    #[tokio::test]
    async fn module_macro_wires_topological_lifecycle_and_routes() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let users: Arc<dyn KastronModule> = Arc::new(UsersApiModule {
            events: Arc::clone(&events),
        });
        let core: Arc<dyn KastronModule> = Arc::new(CoreDbModule {
            events: Arc::clone(&events),
        });
        assert_eq!((core.name(), users.name()), ("CoreDbModule", "users_api"));

        let app = core
            .register_routes(users.register_routes(KastronApp::builder()))
            .build()
            .expect("macro module routes build cleanly");
        assert_eq!(app.routes().len(), 2);

        for (uri, expected) in [("/core-health", "core-ok"), ("/v1/users/ping", "users-ok")] {
            let req = Request::builder()
                .method("GET")
                .uri(uri)
                .header(header::HOST, "localhost")
                .body(Body::empty())
                .unwrap();
            let (status, body) = send_request(&app, req).await;
            assert_eq!(
                (status, body),
                (StatusCode::OK, serde_json::json!(expected))
            );
        }

        let ordered = kastron::resolve_module_order(vec![users, core], &[])
            .expect("topological order resolves");
        let initialized = InitializedModules::initialize(
            1,
            ordered,
            ServiceContainer::new(),
            Duration::from_secs(2),
        )
        .await
        .expect("topological init succeeds");
        assert_eq!(
            initialized.module_names(),
            vec!["CoreDbModule", "users_api"]
        );

        let report = initialized.shutdown(Duration::from_secs(2)).await;
        assert!(report.module_errors.is_empty());
        assert_eq!(report.shutdown_order, vec!["users_api", "CoreDbModule"]);
        assert_eq!(
            *events.lock().unwrap(),
            vec!["init:core", "init:users", "shutdown:users", "shutdown:core"]
        );
    }
}

#[test]
fn trybuild_compile_pass_and_compile_fail_suite() {
    let t = trybuild::TestCases::new();
    t.pass("tests/trybuild/pass/routes_and_schema.rs");
    t.pass("tests/trybuild/pass/renamed_crate.rs");
    t.pass("tests/trybuild/pass/recursive_cfg_and_hygiene.rs");
    #[cfg(feature = "reload")]
    {
        t.pass("tests/trybuild/pass/module_macro.rs");
        t.pass("tests/trybuild/pass/module_renamed_crate.rs");
        t.pass("tests/trybuild/pass/module_hygiene.rs");
    }
    t.compile_fail("tests/trybuild/fail/missing_access.rs");
    t.compile_fail("tests/trybuild/fail/invalid_schema_and_access.rs");
    t.compile_fail("tests/trybuild/fail/request_schema_validated_mismatch.rs");
    t.compile_fail("tests/trybuild/fail/schema_validation_diagnostics.rs");
    // `#[kastron::module]` 现已双特性门控（`macros + reload`），所有模块宏负例仅在 `reload` 开启时校验展开诊断。
    #[cfg(feature = "reload")]
    {
        t.compile_fail("tests/trybuild/fail/module_diagnostics.rs");
        t.compile_fail("tests/trybuild/fail/module_duplicate_and_crate_path.rs");
        t.compile_fail("tests/trybuild/fail/module_non_send_hook.rs");
    }
}

struct ExclusiveTempDir(PathBuf);

impl ExclusiveTempDir {
    fn create(prefix: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let (base, pid) = (std::env::temp_dir(), std::process::id());
        for _ in 0..64 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}_{pid}_{nanos}_{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Self(candidate),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    panic!(
                        "failed to create exclusive temp dir {}: {err}",
                        candidate.display()
                    )
                }
            }
        }
        panic!("exhausted attempts to allocate exclusive temp dir");
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for ExclusiveTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_consumer_check_fails(
    prefix: &str,
    kastron_dep_opts: &str,
    lib_rs: &str,
    expected_snippets: &[&str],
) {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scratch = ExclusiveTempDir::create(prefix);
    let scratch_dir = scratch.path();
    fs::create_dir_all(scratch_dir.join("src")).expect("create temp consumer src");
    let kastron_path_toml = manifest_dir.to_string_lossy().replace('\\', "/");
    let cargo_toml = format!(
        "[package]\nname = \"kastron-feature-gate-check\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\nkastron = {{ path = \"{kastron_path_toml}\", {kastron_dep_opts} }}\n"
    );
    fs::write(scratch_dir.join("Cargo.toml"), cargo_toml).expect("write temp Cargo.toml");
    let root_lock = manifest_dir.join("Cargo.lock");
    if root_lock.exists() {
        fs::copy(&root_lock, scratch_dir.join("Cargo.lock")).expect("copy Cargo.lock");
    }
    fs::write(scratch_dir.join("src/lib.rs"), lib_rs).expect("write temp src/lib.rs");
    let cargo_bin = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo_bin)
        .args(["check", "--offline", "--manifest-path"])
        .arg(scratch_dir.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", scratch_dir.join("target"))
        .output()
        .expect("invoke cargo check for feature-gated consumer");
    assert!(
        !output.status.success(),
        "expected compilation to fail for {prefix}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        expected_snippets.iter().any(|s| stderr.contains(s)),
        "unexpected compiler error output for {prefix}:\n{stderr}"
    );
}

#[test]
fn calling_route_macro_without_macros_feature_fails_to_compile() {
    assert_consumer_check_fails(
        "kastron_no_macros_compile_fail",
        "default-features = false",
        "#[kastron::get(\"/ping\", access = \"public\")]\npub async fn ping() -> &'static str { \"pong\" }\n",
        &[
            "could not find `get` in `kastron`",
            "cannot find attribute `get` in crate `kastron`",
        ],
    );
}

#[test]
fn calling_module_macro_without_reload_feature_fails_to_compile() {
    assert_consumer_check_fails(
        "kastron_no_reload_compile_fail",
        "default-features = false, features = [\"macros\"]",
        "#[kastron::module(name = \"demo\")]\npub struct DemoModule;\n",
        &[
            "could not find `module` in `kastron`",
            "cannot find attribute `module` in crate `kastron`",
        ],
    );
}

// `multiple_body_extractors` 与 `non_send_handler` 验证的是 rustc 内置 E0277 trait bound 拒编；
// 不同 Rust 版本（MSRV 1.85 与 stable 1.100+）对 `note: required by a bound` 的源码片段排版存在差异，
// 因此校验稳定的错误码与核心诊断片段，避免跨工具链误报同时保持同等拒编约束。
#[test]
fn handler_trait_bound_compile_fail_cases_are_rejected_across_toolchains() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let scratch = ExclusiveTempDir::create("kastron_e0277_compile_fail");
    let scratch_dir = scratch.path();
    fs::create_dir_all(scratch_dir.join("src/bin")).expect("create temp bin dir");

    let kastron_path_toml = manifest_dir.to_string_lossy().replace('\\', "/");
    let cargo_toml = format!(
        "[package]\nname = \"kastron-e0277-check\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\nkastron = {{ path = \"{kastron_path_toml}\", features = [\"full\"] }}\ntokio = {{ version = \"1\", default-features = false, features = [\"rt\"] }}\n"
    );
    fs::write(scratch_dir.join("Cargo.toml"), cargo_toml).expect("write temp Cargo.toml");
    let root_lock = manifest_dir.join("Cargo.lock");
    if root_lock.exists() {
        fs::copy(&root_lock, scratch_dir.join("Cargo.lock")).expect("copy Cargo.lock");
    }

    let cases: [(&str, &str, &[&str]); 2] = [
        (
            "multiple_body_extractors",
            include_str!("../trybuild/fail/multiple_body_extractors.rs"),
            &[
                "error[E0277]",
                "axum::handler::Handler<_, _>",
                "double_body_handler",
                "RouteEntry::<S>::new",
            ],
        ),
        (
            "non_send_handler",
            include_str!("../trybuild/fail/non_send_handler.rs"),
            &[
                "error[E0277]",
                "axum::handler::Handler<_, _>",
                "non_send_handler",
                "RouteEntry::<S>::new",
            ],
        ),
    ];

    for (bin_name, source, _) in &cases {
        fs::write(scratch_dir.join(format!("src/bin/{bin_name}.rs")), source)
            .expect("write temp bin source");
    }

    let cargo_bin = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    for (bin_name, _, required_snippets) in &cases {
        let output = Command::new(&cargo_bin)
            .args(["check", "--offline", "--manifest-path"])
            .arg(scratch_dir.join("Cargo.toml"))
            .args(["--bin", bin_name])
            .env("CARGO_TARGET_DIR", scratch_dir.join("target"))
            .output()
            .expect("invoke cargo check for E0277 compile-fail case");
        assert!(
            !output.status.success(),
            "expected compilation to fail for {bin_name}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        for snippet in *required_snippets {
            assert!(
                stderr.contains(snippet),
                "missing expected diagnostic `{snippet}` for {bin_name}:\n{stderr}"
            );
        }
    }
}
