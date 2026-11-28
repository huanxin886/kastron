pub mod totp;
pub mod verifier;

#[cfg(test)]
mod tests;

pub use totp::{
    MAX_TOTP_WINDOW_STEPS, TOTP_DIGITS, TOTP_PERIOD_SECS, UnixClockFn, compute_totp_for_step,
    compute_totp_token, default_unix_clock, sha256_bytes, verify_totp_matching_steps,
    verify_totp_window,
};
pub use verifier::{
    DEFAULT_HX_AUTH_SCHEME, HxApiKeyTotpVerifier, HxAuthPolicy, X_API_KEY_HEADER,
    X_TOTP_TOKEN_HEADER,
};
