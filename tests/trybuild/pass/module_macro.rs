use std::marker::PhantomData;
use std::sync::Arc;

use kastron::module::KastronModule;
use kastron::{KastronApp, KastronResult, ModuleContext, ModuleFuture, ServiceKey};

pub struct UsersService;
pub struct AuthService;

#[kastron::get("/list", access = "public")]
async fn list_users() -> &'static str {
    "users"
}

#[kastron::post("/create", access = "public")]
async fn create_user() -> &'static str {
    "created"
}

#[kastron::get("/health", access = "public")]
async fn health_check() -> &'static str {
    "ok"
}

fn init_boxed<'a>(_m: &'a HealthModule, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
    Box::pin(async { Ok(()) })
}

fn shutdown_boxed<'a>(_m: &'a UsersModule, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
    Box::pin(async { Ok(()) })
}

#[kastron::module(
    name = "users",
    prefix = "/v1/users",
    provides = ["users_cache", UsersService],
    requires = ["db_pool", AuthService],
    routes = [list_users_route, create_user_route()],
    on_init = Self::init_async,
    on_shutdown = shutdown_boxed,
)]
pub struct UsersModule {
    pub tag: Arc<str>,
}

impl UsersModule {
    async fn init_async(&self, _ctx: &ModuleContext) -> KastronResult<()> {
        let _ = &self.tag;
        Ok(())
    }
}

#[kastron::module(
    routes = [health_check_route],
    on_init = init_boxed,
    on_shutdown = Self::shutdown_async,
)]
pub struct HealthModule;

impl HealthModule {
    async fn shutdown_async(&self, _ctx: &ModuleContext) -> KastronResult<()> {
        Ok(())
    }
}

#[kastron::module]
pub struct MinimalTupleModule(pub u32);

#[kastron::module(provides = [T])]
pub struct GenericModule<T: Send + Sync + 'static>(pub PhantomData<fn() -> T>);

#[kastron::module(
    name = "disabled",
    prefix = "/disabled",
    provides = [NonExistentService],
    routes = [non_existent_route],
    on_init = non_existent_init,
)]
#[cfg(any())]
pub struct DisabledModule {
    pub ghost: NonExistentType,
}

fn main() {
    let users = UsersModule {
        tag: Arc::from("u1"),
    };
    let health = HealthModule;
    let minimal = MinimalTupleModule(1);
    let generic = GenericModule::<UsersService>(PhantomData);

    assert_eq!(users.name(), "users");
    assert_eq!(
        users.provides(),
        &[ServiceKey::named("users_cache"), ServiceKey::of::<UsersService>()]
    );
    assert_eq!(
        users.requires(),
        &[ServiceKey::named("db_pool"), ServiceKey::of::<AuthService>()]
    );
    assert_eq!(health.name(), "HealthModule");
    assert_eq!(minimal.name(), "MinimalTupleModule");
    assert_eq!(generic.provides(), &[ServiceKey::of::<UsersService>()]);

    let builder = KastronApp::builder();
    let builder = users.register_routes(builder);
    let builder = health.register_routes(builder);
    let app = builder.build().expect("module routes build cleanly");
    assert_eq!(app.routes().len(), 3);
}
