// Unattended access for the eHubt fleet (branded Windows and Android clients).
//
// A per-install token enrols the device once. After that a key of its own lets it report a new
// permanent password after every session, and lets eHubt take the access away again. `state`
// decides what to do next; `client` does it. Passwords, tokens and keys are never logged.

#[cfg(any(windows, target_os = "android"))]
mod client;
#[cfg(any(windows, target_os = "android"))]
mod state;

#[cfg(any(windows, target_os = "android"))]
pub use client::*;

#[cfg(not(any(windows, target_os = "android")))]
mod unsupported {
    pub fn start() {}
    pub fn session_changed() {}
    pub fn is_managed() -> bool {
        false
    }
    pub fn receive_token(_token: String) -> bool {
        false
    }
}
#[cfg(not(any(windows, target_os = "android")))]
pub use unsupported::*;
