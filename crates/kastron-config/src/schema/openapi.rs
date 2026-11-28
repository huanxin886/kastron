use kastron::{AccessPolicy, DocsUiMode, OpenApiConfig, OpenApiInfo};
use serde::{Deserialize, Serialize};

use crate::error::{ConfigError, ConfigResult};

/// `[openapi].docs_ui_mode` 文档页渲染模式，严格对齐 `kastron::DocsUiMode` 真实变体。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenApiDocsUiMode {
    Disabled,
    #[default]
    InlineMinimal,
    #[serde(alias = "scalar")]
    ScalarCdn,
    #[serde(alias = "swagger")]
    SwaggerCdn,
}

/// `[[openapi.servers]]` OpenAPI 3.1 服务器地址条目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenApiServerConfig {
    pub url: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// `[openapi]` OpenAPI 3.1 规范与文档查看器配置。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OpenApiSectionConfig {
    pub enabled: bool,
    pub title: String,
    pub version: String,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub servers: Vec<OpenApiServerConfig>,
    pub docs_ui_mode: OpenApiDocsUiMode,
    pub spec_path: String,
    pub docs_path: String,
    pub spec_route_id: String,
    pub docs_route_id: String,
    pub include_self_routes: bool,
    pub scalar_script_url: Option<String>,
    pub scalar_integrity: Option<String>,
    pub swagger_css_url: Option<String>,
    pub swagger_css_integrity: Option<String>,
    pub swagger_bundle_js_url: Option<String>,
    pub swagger_bundle_js_integrity: Option<String>,
}

impl Default for OpenApiSectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            title: "Kastron API".to_string(),
            version: "0.1.0".to_string(),
            summary: None,
            description: None,
            servers: Vec::new(),
            docs_ui_mode: OpenApiDocsUiMode::InlineMinimal,
            spec_path: kastron::openapi::DEFAULT_OPENAPI_JSON_PATH.to_string(),
            docs_path: kastron::openapi::DEFAULT_OPENAPI_DOCS_PATH.to_string(),
            spec_route_id: kastron::openapi::DEFAULT_OPENAPI_JSON_ROUTE_ID.to_string(),
            docs_route_id: kastron::openapi::DEFAULT_OPENAPI_DOCS_ROUTE_ID.to_string(),
            include_self_routes: false,
            scalar_script_url: None,
            scalar_integrity: None,
            swagger_css_url: None,
            swagger_css_integrity: None,
            swagger_bundle_js_url: None,
            swagger_bundle_js_integrity: None,
        }
    }
}

impl OpenApiSectionConfig {
    pub fn validate(&self) -> ConfigResult<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.title.trim().is_empty() {
            return Err(ConfigError::validation(
                "openapi",
                "title",
                "must not be empty",
            ));
        }
        if self.version.trim().is_empty() {
            return Err(ConfigError::validation(
                "openapi",
                "version",
                "must not be empty",
            ));
        }
        if self.spec_route_id.trim().is_empty() {
            return Err(ConfigError::validation(
                "openapi",
                "spec_route_id",
                "must not be empty",
            ));
        }
        for (idx, srv) in self.servers.iter().enumerate() {
            if srv.url.trim().is_empty() || srv.url.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
                return Err(ConfigError::validation(
                    "openapi",
                    format!("servers[{idx}].url"),
                    "must be a non-empty printable ASCII URL without whitespace",
                ));
            }
        }
        validate_route_path("openapi", "spec_path", &self.spec_path)?;
        if self.docs_ui_mode != OpenApiDocsUiMode::Disabled {
            if self.docs_route_id.trim().is_empty() {
                return Err(ConfigError::validation(
                    "openapi",
                    "docs_route_id",
                    "must not be empty",
                ));
            }
            if self.docs_route_id == self.spec_route_id {
                return Err(ConfigError::validation(
                    "openapi",
                    "docs_route_id",
                    "docs_route_id must differ from spec_route_id",
                ));
            }
            validate_route_path("openapi", "docs_path", &self.docs_path)?;
            if self.docs_path == self.spec_path {
                return Err(ConfigError::validation(
                    "openapi",
                    "docs_path",
                    "docs_path must differ from spec_path",
                ));
            }
        }
        let _ = self.resolve_docs_ui_mode()?;
        Ok(())
    }

    pub fn to_openapi_info(&self) -> ConfigResult<OpenApiInfo> {
        self.validate()?;
        let mut info = OpenApiInfo::new(self.title.clone(), self.version.clone());
        if let Some(summary) = &self.summary {
            info = info.summary(summary.clone());
        }
        if let Some(desc) = &self.description {
            info = info.description(desc.clone());
        }
        for srv in &self.servers {
            info = info.server(srv.url.clone(), srv.description.clone());
        }
        Ok(info)
    }

    pub fn to_openapi_config(&self, access: AccessPolicy) -> ConfigResult<OpenApiConfig> {
        let info = self.to_openapi_info()?;
        let mut cfg = OpenApiConfig::new(info, access)
            .json_path(self.spec_path.clone())
            .json_route_id(self.spec_route_id.clone())
            .docs_route_id(self.docs_route_id.clone())
            .include_self_routes(self.include_self_routes);
        match self.resolve_docs_ui_mode()? {
            None => {
                cfg = cfg.without_docs();
            }
            Some(mode) => {
                cfg = cfg.docs_path(self.docs_path.clone()).docs_ui(mode);
            }
        }
        Ok(cfg)
    }

    fn resolve_docs_ui_mode(&self) -> ConfigResult<Option<DocsUiMode>> {
        match self.docs_ui_mode {
            OpenApiDocsUiMode::Disabled => Ok(None),
            OpenApiDocsUiMode::InlineMinimal => Ok(Some(DocsUiMode::InlineMinimal)),
            OpenApiDocsUiMode::ScalarCdn => {
                let script_url = self.scalar_script_url.as_deref().ok_or_else(|| {
                    ConfigError::validation(
                        "openapi",
                        "scalar_script_url",
                        "required when docs_ui_mode = \"scalar_cdn\"",
                    )
                })?;
                let integrity = self.scalar_integrity.as_deref().ok_or_else(|| {
                    ConfigError::validation(
                        "openapi",
                        "scalar_integrity",
                        "required when docs_ui_mode = \"scalar_cdn\"",
                    )
                })?;
                let mode = DocsUiMode::scalar_cdn_pinned(script_url, integrity)
                    .map_err(|reason| ConfigError::validation("openapi", "docs_ui_mode", reason))?;
                Ok(Some(mode))
            }
            OpenApiDocsUiMode::SwaggerCdn => {
                let css_url = self.swagger_css_url.as_deref().ok_or_else(|| {
                    ConfigError::validation(
                        "openapi",
                        "swagger_css_url",
                        "required when docs_ui_mode = \"swagger_cdn\"",
                    )
                })?;
                let css_integrity = self.swagger_css_integrity.as_deref().ok_or_else(|| {
                    ConfigError::validation(
                        "openapi",
                        "swagger_css_integrity",
                        "required when docs_ui_mode = \"swagger_cdn\"",
                    )
                })?;
                let bundle_js_url = self.swagger_bundle_js_url.as_deref().ok_or_else(|| {
                    ConfigError::validation(
                        "openapi",
                        "swagger_bundle_js_url",
                        "required when docs_ui_mode = \"swagger_cdn\"",
                    )
                })?;
                let bundle_js_integrity =
                    self.swagger_bundle_js_integrity.as_deref().ok_or_else(|| {
                        ConfigError::validation(
                            "openapi",
                            "swagger_bundle_js_integrity",
                            "required when docs_ui_mode = \"swagger_cdn\"",
                        )
                    })?;
                let mode = DocsUiMode::swagger_cdn_pinned(
                    css_url,
                    css_integrity,
                    bundle_js_url,
                    bundle_js_integrity,
                )
                .map_err(|reason| ConfigError::validation("openapi", "docs_ui_mode", reason))?;
                Ok(Some(mode))
            }
        }
    }
}

/// 对齐核心 `KastronAppBuilder` 静态路由路径校验规则，提前拦截会在 `build()` 失败的路径。
pub(crate) fn validate_route_path(
    section: &'static str,
    field: &str,
    path: &str,
) -> ConfigResult<()> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(ConfigError::validation(
            section,
            field,
            "path must start with '/'",
        ));
    }
    if path.contains("//") {
        return Err(ConfigError::validation(
            section,
            field,
            "path must not contain duplicate slashes '//'",
        ));
    }
    if path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.contains('{')
        || path.contains('}')
    {
        return Err(ConfigError::validation(
            section,
            field,
            "static route path must not contain '\\', '?', '#', '{', or '}'",
        ));
    }
    if path.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(ConfigError::validation(
            section,
            field,
            "path must contain only printable ASCII URI characters",
        ));
    }
    if path != "/" {
        for seg in path[1..].split('/') {
            let lower = seg.to_ascii_lowercase();
            if seg == "."
                || seg == ".."
                || lower.contains("%2e")
                || lower.contains("%2f")
                || lower.contains("%5c")
                || lower.contains("%00")
            {
                return Err(ConfigError::validation(
                    section,
                    field,
                    "path must not contain dot or encoded path traversal segments",
                ));
            }
            if seg.starts_with(':') || seg.starts_with('*') {
                return Err(ConfigError::validation(
                    section,
                    field,
                    "static route path must not contain ':param' or '*wildcard' segments",
                ));
            }
        }
    }
    Ok(())
}
