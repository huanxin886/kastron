use wasmtime::component::{
    ComponentType, InstancePre, Lift, Linker, Lower, TypedFunc, WasmList, WasmStr,
};
use wasmtime::{AsContextMut, Result as WasmtimeResult};

use crate::host::state::{
    InvocationState, host_http_call_impl, host_kv_get_impl, host_log_impl, host_now_unix_ms_impl,
};

pub(crate) const WIT_HOST_API_INTERFACE: &str = "kastron:plugin/host-api@1.0.0";
pub(crate) const WIT_TYPES_INTERFACE: &str = "kastron:plugin/types@1.0.0";
const WIT_EXPORT_HANDLE: &str = "handle";

/// Host -> Guest 方向头字段（调用方已通过宿主预算校验，安全执行 `Lower`）。
#[derive(ComponentType, Lower, Clone, Debug)]
#[component(record)]
pub(crate) struct LowerHeader {
    pub(crate) name: String,
    pub(crate) value: String,
}

/// Host -> Guest 方向 `plugin-request` 记录，严格对齐 `wit/kastron-plugin-v1.wit`。
#[derive(ComponentType, Lower, Clone, Debug)]
#[component(record)]
pub(crate) struct LowerPluginRequest {
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) query: Option<String>,
    pub(crate) headers: Vec<LowerHeader>,
    pub(crate) body: Vec<u8>,
    #[component(name = "caller-subject")]
    pub(crate) caller_subject: Option<String>,
    #[component(name = "caller-scheme")]
    pub(crate) caller_scheme: Option<String>,
}

/// Host -> Guest 方向 `host-http-response` 记录。
#[derive(ComponentType, Lower, Clone, Debug)]
#[component(record)]
pub(crate) struct LowerHostHttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<LowerHeader>,
    pub(crate) body: Vec<u8>,
}

/// Host -> Guest 方向 `host-error` 变体。
#[derive(ComponentType, Lower, Clone, Debug)]
#[component(variant)]
pub(crate) enum LowerHostError {
    #[component(name = "permission-denied")]
    PermissionDenied(String),
    #[component(name = "quota-exceeded")]
    QuotaExceeded(String),
    #[component(name = "invalid-argument")]
    InvalidArgument(String),
    #[component(name = "timeout")]
    Timeout,
    #[component(name = "cancelled")]
    Cancelled,
    #[component(name = "upstream-failed")]
    UpstreamFailed(String),
}

/// Guest -> Host 方向 `log-level` 枚举（由 `#[derive(Lift)]` 反序列化构造）。
#[derive(ComponentType, Lift, Clone, Copy, Debug)]
#[component(enum)]
#[repr(u8)]
#[allow(dead_code)]
pub(crate) enum RawLogLevel {
    #[component(name = "trace")]
    Trace,
    #[component(name = "debug")]
    Debug,
    #[component(name = "info")]
    Info,
    #[component(name = "warn")]
    Warn,
    #[component(name = "error")]
    Error,
}

/// Guest -> Host 零堆分配头字段游标，防止 `list<header>` 指针别名 OOM 放大。
#[derive(ComponentType, Lift)]
#[component(record)]
pub(crate) struct RawWitHeader {
    pub(crate) name: WasmStr,
    pub(crate) value: WasmStr,
}

/// Guest -> Host 零堆分配 `host-http-request` 游标。
#[derive(ComponentType, Lift)]
#[component(record)]
pub(crate) struct RawHostHttpRequest {
    pub(crate) method: WasmStr,
    pub(crate) url: WasmStr,
    pub(crate) headers: WasmList<RawWitHeader>,
    pub(crate) body: WasmList<u8>,
}

/// Guest -> Host 零堆分配 `plugin-response` 游标。
#[derive(ComponentType, Lift)]
#[component(record)]
pub(crate) struct RawPluginResponse {
    pub(crate) status: u16,
    pub(crate) headers: WasmList<RawWitHeader>,
    pub(crate) body: WasmList<u8>,
}

/// Guest -> Host 零堆分配 `plugin-error` 游标。
#[derive(ComponentType, Lift)]
#[component(record)]
pub(crate) struct RawPluginError {
    pub(crate) status: u16,
    pub(crate) code: WasmStr,
    pub(crate) message: WasmStr,
}

pub(crate) type HandleTypedFunc =
    TypedFunc<(LowerPluginRequest,), (Result<RawPluginResponse, RawPluginError>,)>;

/// 将 `kastron:plugin/host-api@1.0.0` 的零堆分配异步宿主函数注册到 Wasmtime `Linker`。
pub(crate) fn add_kastron_host_to_linker(
    linker: &mut Linker<InvocationState>,
) -> WasmtimeResult<()> {
    // 兼容仅声明导入 `kastron:plugin/types@1.0.0` 实例的组件。
    let _ = linker.instance(WIT_TYPES_INTERFACE)?;

    let mut host_api = linker.instance(WIT_HOST_API_INTERFACE)?;
    host_api.func_wrap_async("log", |store, (level, message): (RawLogLevel, WasmStr)| {
        Box::new(host_log_impl(store, level, message))
    })?;
    host_api.func_wrap_async("kv-get", |store, (key,): (WasmStr,)| {
        Box::new(host_kv_get_impl(store, key))
    })?;
    host_api.func_wrap_async("http-call", |store, (req,): (RawHostHttpRequest,)| {
        Box::new(host_http_call_impl(store, req))
    })?;
    host_api.func_wrap_async("now-unix-ms", |store, (): ()| {
        Box::new(host_now_unix_ms_impl(store))
    })?;
    Ok(())
}

/// 已预链接的 `kastron-handler` Component 句柄，每次调用复用只读 `InstancePre` 实例化。
pub(crate) struct KastronHandlerPre<T> {
    instance_pre: InstancePre<T>,
}

impl<T: Send + 'static> KastronHandlerPre<T> {
    pub(crate) fn new(instance_pre: InstancePre<T>) -> WasmtimeResult<Self> {
        // 编译期即核验组件必须导出 `handle` 函数，避免延迟至请求期暴露导出缺失。
        if instance_pre
            .component()
            .export_index(None, WIT_EXPORT_HANDLE)
            .is_none()
        {
            return Err(wasmtime::Error::msg(
                "wasm component does not export required `handle` function",
            ));
        }
        Ok(Self { instance_pre })
    }

    pub(crate) async fn instantiate_handle(
        &self,
        mut store: impl AsContextMut<Data = T>,
    ) -> WasmtimeResult<HandleTypedFunc> {
        let instance = self.instance_pre.instantiate_async(&mut store).await?;
        instance.get_typed_func(&mut store, WIT_EXPORT_HANDLE)
    }
}
