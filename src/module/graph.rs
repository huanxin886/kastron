use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::Arc;

use crate::core::error::run_in_sanitized_panic_scope;
use crate::module::{KastronModule, ModuleError, ServiceKey};

/// 经脱敏边界安全采集的模块只读元信息快照，避免后续流程反复调用外部 trait 钩子触发未捕获 panic。
pub(crate) struct SanitizedModuleMeta {
    pub(crate) name: &'static str,
    pub(crate) provides: &'static [ServiceKey],
    pub(crate) requires: &'static [ServiceKey],
}

pub(crate) fn extract_module_meta(
    idx: usize,
    module: &Arc<dyn KastronModule>,
) -> Result<SanitizedModuleMeta, ModuleError> {
    let name = run_in_sanitized_panic_scope(|| module.name()).map_err(|()| {
        ModuleError::MetadataPanicked {
            index: idx,
            hook: "name",
        }
    })?;
    let provides = run_in_sanitized_panic_scope(|| module.provides()).map_err(|()| {
        ModuleError::MetadataPanicked {
            index: idx,
            hook: "provides",
        }
    })?;
    let requires = run_in_sanitized_panic_scope(|| module.requires()).map_err(|()| {
        ModuleError::MetadataPanicked {
            index: idx,
            hook: "requires",
        }
    })?;
    Ok(SanitizedModuleMeta {
        name,
        provides,
        requires,
    })
}

/// 对模块列表执行显式 `provides`/`requires` 依赖校验与确定性 Kahn 拓扑排序。
///
/// 静态检测空模块名、重名、重复服务提供者、自依赖、缺失依赖与任意环路依赖，
/// 并将所有 `name`/`provides`/`requires` 调用包入脱敏 panic 边界，全部返回结构化 [`ModuleError`]。
pub fn resolve_module_order(
    modules: Vec<Arc<dyn KastronModule>>,
    pre_registered: &[ServiceKey],
) -> Result<Vec<Arc<dyn KastronModule>>, ModuleError> {
    let n = modules.len();
    let mut metas = Vec::with_capacity(n);
    for (idx, module) in modules.iter().enumerate() {
        metas.push(extract_module_meta(idx, module)?);
    }

    let mut seen_names: HashSet<&'static str> = HashSet::with_capacity(n);
    let mut providers: HashMap<ServiceKey, usize> = HashMap::new();
    let pre_set: HashSet<ServiceKey> = pre_registered.iter().copied().collect();

    for (idx, meta) in metas.iter().enumerate() {
        let name = meta.name;
        if name.trim().is_empty() {
            return Err(ModuleError::EmptyModuleName);
        }
        if !seen_names.insert(name) {
            return Err(ModuleError::DuplicateModuleName {
                name: name.to_owned(),
            });
        }

        for &service in meta.provides {
            if pre_set.contains(&service) {
                return Err(ModuleError::DuplicateServiceProvider {
                    service: service.name().to_owned(),
                    first_module: "<host>".to_owned(),
                    second_module: name.to_owned(),
                });
            }
            if let Some(&first_idx) = providers.get(&service) {
                return Err(ModuleError::DuplicateServiceProvider {
                    service: service.name().to_owned(),
                    first_module: metas[first_idx].name.to_owned(),
                    second_module: name.to_owned(),
                });
            }
            providers.insert(service, idx);
        }
    }

    // 邻接表：provider -> consumers（去重以防单模块依赖同一提供者的多个服务导致入度重复计数）。
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut in_degree: Vec<usize> = vec![0; n];

    for (idx, meta) in metas.iter().enumerate() {
        let mut seen_providers_for_node: HashSet<usize> = HashSet::new();
        for &req_service in meta.requires {
            if pre_set.contains(&req_service) {
                continue;
            }
            let Some(&provider_idx) = providers.get(&req_service) else {
                return Err(ModuleError::MissingDependency {
                    module: meta.name.to_owned(),
                    service: req_service.name().to_owned(),
                });
            };
            if provider_idx == idx {
                let name = meta.name.to_owned();
                return Err(ModuleError::CyclicDependency {
                    cycle: vec![name.clone(), name],
                });
            }
            if seen_providers_for_node.insert(provider_idx) {
                adj[provider_idx].push(idx);
                in_degree[idx] += 1;
            }
        }
    }

    // 使用最小堆按原注册序号打破平局，保证拓扑序完全确定。
    let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    for (idx, &deg) in in_degree.iter().enumerate() {
        if deg == 0 {
            ready.push(Reverse(idx));
        }
    }

    let mut ordered_indices = Vec::with_capacity(n);
    while let Some(Reverse(u)) = ready.pop() {
        ordered_indices.push(u);
        for &v in &adj[u] {
            in_degree[v] -= 1;
            if in_degree[v] == 0 {
                ready.push(Reverse(v));
            }
        }
    }

    if ordered_indices.len() != n {
        let cycle = extract_cycle_iterative(&metas, &adj, &in_degree);
        return Err(ModuleError::CyclicDependency { cycle });
    }

    let mut slots: Vec<Option<Arc<dyn KastronModule>>> = modules.into_iter().map(Some).collect();
    let ordered = ordered_indices
        .into_iter()
        .map(|idx| slots[idx].take().expect("unique topological index"))
        .collect();
    Ok(ordered)
}

/// 使用显式堆分配 DFS 栈从残留子图中提取首条具体环路，杜绝超深依赖图触发调用栈溢出。
fn extract_cycle_iterative(
    metas: &[SanitizedModuleMeta],
    adj: &[Vec<usize>],
    remaining_in_degree: &[usize],
) -> Vec<String> {
    let n = metas.len();
    // 0 = 未访问, 1 = 当前活跃路径栈中, 2 = 已完成探索
    let mut color = vec![0u8; n];
    let mut path_pos = vec![usize::MAX; n];
    let mut path: Vec<usize> = Vec::new();
    let mut frames: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if remaining_in_degree[start] == 0 || color[start] != 0 {
            continue;
        }
        color[start] = 1;
        path_pos[start] = path.len();
        path.push(start);
        frames.push((start, 0));

        while let Some((u, edge_idx)) = frames.last_mut() {
            let u_val = *u;
            if *edge_idx < adj[u_val].len() {
                let v = adj[u_val][*edge_idx];
                *edge_idx += 1;
                if remaining_in_degree[v] == 0 {
                    continue;
                }
                if color[v] == 1 {
                    let pos = path_pos[v];
                    let mut cycle: Vec<String> = path[pos..]
                        .iter()
                        .map(|&idx| metas[idx].name.to_owned())
                        .collect();
                    cycle.push(metas[v].name.to_owned());
                    return cycle;
                }
                if color[v] == 0 {
                    color[v] = 1;
                    path_pos[v] = path.len();
                    path.push(v);
                    frames.push((v, 0));
                }
            } else {
                frames.pop();
                path.pop();
                path_pos[u_val] = usize::MAX;
                color[u_val] = 2;
            }
        }
    }

    (0..n)
        .filter(|&i| remaining_in_degree[i] > 0)
        .map(|i| metas[i].name.to_owned())
        .collect()
}
