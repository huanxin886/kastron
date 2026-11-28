#[cfg(not(windows))]
compile_error!(
    "kastron-plugin-ipc currently targets Windows as its first-class platform (Named Pipe SDDL + Restricted Token + Low Integrity + Job Object). Linux UDS support is planned for a subsequent milestone."
);

#[forbid(unsafe_code)]
pub mod pipe;
#[forbid(unsafe_code)]
pub mod sandbox;
#[forbid(unsafe_code)]
pub(crate) mod windows_encoding;
pub(crate) mod windows_ffi;

pub use pipe::{
    PeerAuthPolicy, SecurePipeServer, VerifiedPeer, connect_pipe, connect_pipe_verified,
    generate_pipe_name, split_pipe_client, split_pipe_server,
};
pub use sandbox::{
    LaunchSpec, ManagedSidecar, SidecarLauncher, compute_file_sha256, verify_binary_policy,
};
pub use windows_encoding::build_restricted_pipe_sddl;
pub use windows_ffi::{
    close_stdin_handle, current_process_user_sid, grant_low_integrity_label_to_dir,
    is_process_alive, named_pipe_server_pid, process_user_sid, random_bytes,
};
