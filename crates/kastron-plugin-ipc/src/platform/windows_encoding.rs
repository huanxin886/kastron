use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use crate::config::{validate_allowed_peer_sid, validate_sid_format};
use crate::error::IpcResult;

/// 外部低权限侧车接入管道的最小数据读写权限掩码：
/// `FILE_READ_DATA | FILE_WRITE_DATA | FILE_READ_EA | FILE_WRITE_EA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE`
/// 明确排除 `FILE_CREATE_PIPE_INSTANCE (0x0004)`，防止外部低权限账号抢注同名管道新实例。
pub(crate) const EXTERNAL_PIPE_DATA_ACCESS_MASK: &str = "0x0012019b";

/// 构造严格受限的 Named Pipe SDDL（含受保护 DACL 与 Low Integrity 强制标签）。
///
/// - `D:P` 阻止继承父容器权限；
/// - 宿主 SID 持 `GA`；
/// - 可选外部低权限 SID 严格校验非宽泛/非内置组 SID，仅授排除 `FILE_CREATE_PIPE_INSTANCE` 的 `0x0012019b`；
/// - `S:(ML;;NW;;;LW)` 允许 Low Integrity (`S-1-16-4096`) 沙箱侧车连接读写该管道，同时仍阻止 Untrusted 写入。
pub fn build_restricted_pipe_sddl(
    host_sid: &str,
    extra_allowed_sid: Option<&str>,
) -> IpcResult<String> {
    validate_sid_format(host_sid)?;
    let dacl = match extra_allowed_sid {
        Some(extra) if extra != host_sid => {
            validate_allowed_peer_sid(extra)?;
            format!("D:P(A;;GA;;;{host_sid})(A;;{EXTERNAL_PIPE_DATA_ACCESS_MASK};;;{extra})")
        }
        Some(extra) => {
            validate_allowed_peer_sid(extra)?;
            format!("D:P(A;;GA;;;{host_sid})")
        }
        None => format!("D:P(A;;GA;;;{host_sid})"),
    };
    Ok(format!("{dacl}S:(ML;;NW;;;LW)"))
}

pub(crate) fn encode_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn encode_wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// 构造符合 Windows `CREATE_UNICODE_ENVIRONMENT` 规范的有序 UTF-16 环境块。
pub(crate) fn build_unicode_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    if env.is_empty() {
        return vec![0, 0];
    }
    let mut pairs: Vec<(&String, &String)> = env.iter().collect();
    pairs.sort_by_key(|(a, _)| a.to_ascii_uppercase());
    let mut block = Vec::new();
    for (k, v) in pairs {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

/// 按 Windows `CommandLineToArgvW` 规则转义可执行文件路径与参数。
pub(crate) fn build_windows_command_line(executable: &Path, args: &[String]) -> String {
    let mut cmd = String::new();
    push_quoted_windows_arg(&mut cmd, &executable.to_string_lossy());
    for arg in args {
        cmd.push(' ');
        push_quoted_windows_arg(&mut cmd, arg);
    }
    cmd
}

fn push_quoted_windows_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty() || arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}
