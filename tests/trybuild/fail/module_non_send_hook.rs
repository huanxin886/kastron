// 验证 `#[kastron::module]` 对 `on_init` / `on_shutdown` 返回非 `Send` Future 的精准编译拒绝。
//
// 保持首个属性位于第 10 行之后，使全部诊断与 `note` 行号同为两位数，
// 避免 rustc 1.85.0 与 1.95.0 在一位数/两位数混合栏宽对齐上的格式差异。

use std::rc::Rc;

use kastron::{KastronResult, ModuleContext};

#[kastron::module(
    name = "non_send_init",
    on_init = Self::init_non_send,
)]
pub struct NonSendInitModule;

impl NonSendInitModule {
    async fn init_non_send(&self, _ctx: &ModuleContext) -> KastronResult<()> {
        let local = Rc::new(String::from("not-send"));
        tokio::task::yield_now().await;
        let _ = local.len();
        Ok(())
    }
}

#[kastron::module(
    name = "non_send_shutdown",
    on_shutdown = Self::shutdown_non_send,
)]
pub struct NonSendShutdownModule;

impl NonSendShutdownModule {
    async fn shutdown_non_send(&self, _ctx: &ModuleContext) -> KastronResult<()> {
        let local = Rc::new(String::from("not-send"));
        tokio::task::yield_now().await;
        let _ = local.len();
        Ok(())
    }
}

fn main() {}
