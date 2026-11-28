pub(crate) mod bindings;
pub(crate) mod compile;
pub mod engine;
pub(crate) mod epoch;
pub(crate) mod guards;
pub(crate) mod registry;
pub mod types;

#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_hardening;
#[cfg(test)]
mod tests_security;

pub use engine::WasmRuntime;
pub use guards::{CompileObserver, PluginRegistrationHandle};
pub use types::{
    CompiledPluginHandle, RegistrationId, WasmInvokeInput, WasmInvokeOutput, WasmRuntimeStats,
};
