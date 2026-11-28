use std::marker::PhantomData;

use kastron::module::KastronModule;
use kastron::{KastronApp, KastronResult, ModuleContext, RouteEntry};

#[kastron::get("/ping", access = "public")]
async fn hygiene_ping() -> &'static str {
    "hygiene-ok"
}

fn __kastron_builder() -> RouteEntry<()> {
    hygiene_ping_route()
}

async fn __kastron_ctx<T>(_module: &T, _ctx: &ModuleContext) -> KastronResult<()> {
    Ok(())
}

#[kastron::module(
    name = "lifetime_a_hygiene",
    prefix = "/v1/hygiene",
    routes = [__kastron_builder],
    on_init = __kastron_ctx,
    on_shutdown = __kastron_ctx,
)]
pub struct LifetimeAHygieneModule<'a: 'static> {
    pub label: &'a str,
}

#[kastron::module(
    name = "reserved_lifetime_hygiene",
    routes = [__kastron_builder()],
    on_init = __kastron_ctx,
    on_shutdown = __kastron_ctx,
)]
pub struct ReservedLifetimeModule<'a: 'static, '__kastron_mod: 'static> {
    pub marker: PhantomData<(&'a str, &'__kastron_mod str)>,
}

fn main() {
    let m1 = LifetimeAHygieneModule { label: "ok" };
    let m2 = ReservedLifetimeModule {
        marker: PhantomData,
    };
    assert_eq!(m1.name(), "lifetime_a_hygiene");
    assert_eq!(m2.name(), "reserved_lifetime_hygiene");

    let app1 = m1
        .register_routes(KastronApp::builder())
        .build()
        .expect("lifetime_a hygiene module routes must build cleanly");
    assert_eq!(app1.routes().len(), 1);
    assert_eq!(app1.routes()[0].path, "/v1/hygiene/ping");

    let app2 = m2
        .register_routes(KastronApp::builder())
        .build()
        .expect("reserved lifetime hygiene module routes must build cleanly");
    assert_eq!(app2.routes().len(), 1);
    assert_eq!(app2.routes()[0].path, "/ping");
}
