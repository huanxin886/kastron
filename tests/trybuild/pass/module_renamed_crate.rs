use kastron as renamed_kastron;

use renamed_kastron::{KastronApp, KastronModule, KastronResult, ModuleContext, ModuleFuture, ServiceKey};

pub struct ExtService;

#[renamed_kastron::get("/ping", access = "public", crate = "renamed_kastron")]
pub async fn ping() -> &'static str {
    "pong"
}

#[renamed_kastron::module(
    name = "renamed_mod",
    prefix = "/ext",
    provides = ["ext_svc", ExtService],
    requires = ["core_svc"],
    routes = [ping_route],
    on_init = Self::init,
    on_shutdown = Self::shutdown,
    crate = "renamed_kastron",
)]
pub struct RenamedModule;

impl RenamedModule {
    async fn init(&self, _ctx: &ModuleContext) -> KastronResult<()> {
        Ok(())
    }

    fn shutdown<'a>(&'a self, _ctx: &'a ModuleContext) -> ModuleFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

fn main() {
    let module = RenamedModule;
    assert_eq!(module.name(), "renamed_mod");
    assert_eq!(
        module.provides(),
        &[ServiceKey::named("ext_svc"), ServiceKey::of::<ExtService>()]
    );
    assert_eq!(module.requires(), &[ServiceKey::named("core_svc")]);

    let app = module
        .register_routes(KastronApp::builder())
        .build()
        .expect("renamed module routes build");
    assert_eq!(app.routes().len(), 1);
}
