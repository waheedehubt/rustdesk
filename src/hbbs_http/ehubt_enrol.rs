// One-shot eHubt enrolment for branded Windows/Android fleet clients.
//
// Runs in the server process beside the hbbs sync. Once the device id is
// server-confirmed it generates a unique strong permanent password, reports it to
// the eHubt platform, and only then sets it locally -- so a device the panel does
// not yet know about never becomes reachable. No-op if already enrolled or if no
// per-install enrolment token was provided. The password and token are never
// logged.

#[cfg(any(windows, target_os = "android"))]
use hbb_common::{
    config::{Config, LocalConfig},
    log,
    rand::{rngs::OsRng, RngCore},
    tokio,
};

#[cfg(any(windows, target_os = "android"))]
const ENROL_URL: &str = "https://app.ehubt.io/api/remote-devices/enroll";
#[cfg(any(windows, target_os = "android"))]
const ENROLLED_FLAG: &str = "ehubt-enrolled";
#[cfg(any(windows, target_os = "android"))]
const ENROL_TOKEN_OPTION: &str = "ehubt-enrolment-token";
#[cfg(any(windows, target_os = "android"))]
const PASSWORD_LEN: usize = 24;
#[cfg(any(windows, target_os = "android"))]
const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
// Cap for the retry backoff, so a device that never finishes binding stops hammering
// the endpoint every 30s forever and settles to one attempt per this interval.
#[cfg(any(windows, target_os = "android"))]
const MAX_RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_secs(15 * 60);

// At most one enrolment worker per process: start() may be called more than once
// (at service start, and again when the token arrives over IPC), and two concurrent
// workers could report two different passwords and leave the local one out of step.
#[cfg(any(windows, target_os = "android"))]
static WORKER_STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this device has completed eHubt enrolment. Used both to skip the worker
/// and to gate unattended approve mode (see common::load_custom_client).
#[cfg(any(windows, target_os = "android"))]
pub fn is_enrolled() -> bool {
    LocalConfig::get_option(ENROLLED_FLAG) == "Y"
}

/// Store a per-install enrolment token (forwarded from the CLI over service IPC) and
/// start the worker. No-op on non-fleet platforms. Ignored once the device is enrolled,
/// so a later token cannot re-enrol it or leave an unused secret on disk. Returns true
/// if the token was accepted (stored + worker started), false if ignored, so the caller
/// can ACK accepted-vs-ignored without echoing the token.
pub fn receive_token(token: String) -> bool {
    #[cfg(any(windows, target_os = "android"))]
    {
        if is_enrolled() {
            log::warn!("Ignoring enrolment token: device already enrolled");
            return false;
        }
        LocalConfig::set_option(ENROL_TOKEN_OPTION.to_owned(), token);
        start();
        true
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = token;
        false
    }
}

/// Start the enrolment worker. No-op on non-fleet platforms, when already
/// enrolled, when no per-install enrolment token is present, or if already running.
pub fn start() {
    #[cfg(any(windows, target_os = "android"))]
    {
        if is_enrolled() {
            return;
        }
        if LocalConfig::get_option(ENROL_TOKEN_OPTION).trim().is_empty() {
            return;
        }
        if WORKER_STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        // Clear the flag when the worker exits so a fresh token (e.g. re-sent after a
        // 401) can start it again, while a concurrent start() is still refused. A Drop
        // guard resets it even if the worker thread panics, so a one-off failure cannot
        // wedge enrolment for the rest of the process lifetime.
        std::thread::spawn(|| {
            struct Reset;
            impl Drop for Reset {
                fn drop(&mut self) {
                    WORKER_STARTED.store(false, std::sync::atomic::Ordering::SeqCst);
                }
            }
            let _reset = Reset;
            enrol_worker();
        });
    }
}

#[cfg(any(windows, target_os = "android"))]
enum EnrolOutcome {
    Done,
    Stop,
    Retry,
}

#[cfg(any(windows, target_os = "android"))]
#[tokio::main(flavor = "current_thread")]
async fn enrol_worker() {
    let mut delay = RETRY_INTERVAL;
    loop {
        match try_enrol_once().await {
            EnrolOutcome::Done | EnrolOutcome::Stop => return,
            EnrolOutcome::Retry => {
                tokio::time::sleep(delay).await;
                delay = std::cmp::min(delay * 2, MAX_RETRY_INTERVAL);
            }
        }
    }
}

#[cfg(any(windows, target_os = "android"))]
async fn try_enrol_once() -> EnrolOutcome {
    if is_enrolled() {
        return EnrolOutcome::Done;
    }
    let token = LocalConfig::get_option(ENROL_TOKEN_OPTION);
    let token = token.trim();
    if token.is_empty() {
        return EnrolOutcome::Stop;
    }
    // A static admin policy, not a transient fault: if permanent-password change is
    // disabled we could never persist the credential locally, so stop instead of POSTing
    // (and thereby storing server-side) a fresh password on every retry. The token is
    // left in place so a later policy change + restart can still enrol.
    if Config::is_disable_change_permanent_password() {
        log::error!("eHubt enrolment: permanent password change is disabled; not enrolling");
        return EnrolOutcome::Stop;
    }
    // Bind the reported password to the server-confirmed id, so eHubt keys it by
    // the same id the device actually registers under.
    if !Config::get_key_confirmed() {
        return EnrolOutcome::Retry;
    }
    let id = Config::get_id();
    if id.is_empty() {
        return EnrolOutcome::Retry;
    }
    let password = gen_password();
    let body = serde_json::json!({ "device_id": id, "password": password }).to_string();
    // Strict HTTPS client: it validates the eHubt certificate and never downgrades
    // verification or falls back to a raw TCP tunnel -- this request carries a
    // credential, so a TLS failure must fail the request, not weaken it.
    let client = match crate::hbbs_http::create_http_client_async_with_url_strict(ENROL_URL).await {
        Ok(client) => client,
        Err(err) => {
            log::warn!("eHubt enrolment: strict HTTPS client unavailable; retrying: {err}");
            return EnrolOutcome::Retry;
        }
    };
    // Report to eHubt first; only persist the password locally on success, so the
    // device never ends up reachable with a password the panel does not have.
    let resp = client
        .post(ENROL_URL)
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .timeout(std::time::Duration::from_secs(20))
        .body(body)
        .send()
        .await;
    match resp {
        Ok(r) => match r.status().as_u16() {
            200 => {
                if set_permanent_password(&password) {
                    LocalConfig::set_option(ENROLLED_FLAG.to_owned(), "Y".to_owned());
                    // Single-use: drop the token so it is not left on disk.
                    LocalConfig::set_option(ENROL_TOKEN_OPTION.to_owned(), "".to_owned());
                    log::info!("eHubt enrolment complete");
                    EnrolOutcome::Done
                } else {
                    log::error!("eHubt enrolment reported ok but local password set failed; retrying");
                    EnrolOutcome::Retry
                }
            }
            status @ (401 | 409) => {
                // 401: invalid / expired / spent / revoked enrolment token.
                // 409: device already enrolled server-side, needs an admin reset.
                // Neither becomes valid by retrying, so drop the token and stop.
                LocalConfig::set_option(ENROL_TOKEN_OPTION.to_owned(), "".to_owned());
                log::error!("eHubt enrolment rejected (status {status}): terminal, dropping token");
                EnrolOutcome::Stop
            }
            status => {
                log::warn!("eHubt enrolment unexpected status {status}; retrying");
                EnrolOutcome::Retry
            }
        },
        // Includes TLS/verification errors: retry, never weaken the request.
        Err(err) => {
            log::warn!("eHubt enrolment request failed; retrying: {err}");
            EnrolOutcome::Retry
        }
    }
}

#[cfg(any(windows, target_os = "android"))]
fn gen_password() -> String {
    // 62-char alphabet; reject bytes >= 248 (62*4) so the modulo is unbiased.
    // Uses only OsRng::fill_bytes (a CSPRNG) to stay independent of the rand
    // version hbb_common pins.
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(PASSWORD_LEN);
    let mut buf = [0u8; 32];
    while out.len() < PASSWORD_LEN {
        OsRng.fill_bytes(&mut buf);
        for &b in buf.iter() {
            if b < 248 {
                out.push(CHARS[(b % 62) as usize] as char);
                if out.len() == PASSWORD_LEN {
                    break;
                }
            }
        }
    }
    out
}

#[cfg(any(windows, target_os = "android"))]
fn set_permanent_password(password: &str) -> bool {
    if Config::is_disable_change_permanent_password() {
        log::error!("eHubt enrolment: permanent password change is disabled");
        return false;
    }
    crate::trusted_devices::config::set_password(password).unwrap_or_else(|err| {
        log::error!("eHubt enrolment: set permanent password failed: {err}");
        false
    })
}
