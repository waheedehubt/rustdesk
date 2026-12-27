use super::state::{valid_token, Call, Env, Reply, State, Worker};
use base::config::keys;
use hbb_common::{
    anyhow::Context,
    bail,
    config::{self, decode_permanent_password_h1_from_storage, store_path, Config},
    log, password_security,
    rand::{rngs::OsRng, RngCore},
    sodiumoxide::crypto::hash::sha256,
    tokio, toml, ResultType,
};
use std::{
    collections::HashMap,
    io::ErrorKind,
    path::Path,
    sync::{Condvar, Mutex, Once},
    time::{Duration, Instant},
};

const API_URL: &str = "https://app.ehubt.io/api/remote-devices";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
// For everything a request needs, such as the name lookup and finding out which TLS works.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Signal {
    wake: bool,
    session_changed: bool,
}

static SIGNAL: Mutex<Signal> = Mutex::new(Signal {
    wake: false,
    session_changed: false,
});
static WAKE: Condvar = Condvar::new();

// In its own file beside the password, not in the shared options: those are readable over IPC.
static STATE: Mutex<Option<State>> = Mutex::new(None);

fn state_file_name() -> String {
    format!("{}_ehubt.toml", crate::get_app_name())
}

/// None if there is a file that cannot be read, which does not mean "never enrolled". An empty one
/// is what losing power can leave; it is never saved like that.
fn load_state(file: &Path) -> Option<State> {
    let map = read_toml::<HashMap<String, String>>(file).and_then(|map| match map {
        Some(map) if map.is_empty() => bail!("empty file"),
        map => Ok(map.unwrap_or_default()),
    });
    match map {
        Ok(map) => Some(State::from_map(&map)),
        Err(err) => {
            log::error!("eHubt: could not read the enrolment state: {err}");
            None
        }
    }
}

/// None if there is no such file.
fn read_toml<T: serde::de::DeserializeOwned>(file: &Path) -> ResultType<Option<T>> {
    match std::fs::read_to_string(file) {
        // The parser's own message would quote the line, which may hold a key.
        Ok(text) => Ok(Some(toml::from_str(&text).ok().context("invalid file")?)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn cached(state: &mut Option<State>) -> Option<&mut State> {
    if state.is_none() {
        *state = load_state(&Config::path(state_file_name()));
    }
    state.as_mut()
}

fn read_state() -> Option<State> {
    cached(&mut STATE.lock().unwrap()).cloned()
}

fn update_state(change: &mut dyn FnMut(&mut State)) -> bool {
    let mut cache = STATE.lock().unwrap();
    let Some(current) = cached(&mut cache) else {
        return false;
    };
    let mut state = current.clone();
    change(&mut state);
    if *current == state {
        return true;
    }
    if let Err(err) = store_path(Config::path(state_file_name()), state.to_map()) {
        log::error!("eHubt: could not save the enrolment state: {err}");
        return false;
    }
    *current = state;
    true
}

/// Whether this device has completed eHubt enrolment. Also gates unattended approve mode (see
/// common::load_custom_client).
pub fn is_enrolled() -> bool {
    read_state().map_or(false, |state| state.enrolled)
}

/// Whether eHubt has ever set this device's password, so that no older copy of it may come back.
pub fn is_managed() -> bool {
    read_state().map_or(true, |state| state.managed)
}

/// Store a per-install enrolment token (forwarded from the CLI over service IPC) and wake the
/// worker. A device that is enrolled already keeps what it has until eHubt accepts the token.
/// False if it is not a token or could not be saved.
pub fn receive_token(token: String) -> bool {
    let token = token.trim();
    let saved = valid_token(token) && update_state(&mut |state| state.token = token.to_owned());
    if saved {
        wake(false);
    }
    saved
}

/// An authenticated session has opened or closed.
pub fn session_changed() {
    wake(true);
}

fn wake(session_changed: bool) {
    let mut signal = SIGNAL.lock().unwrap();
    signal.wake = true;
    signal.session_changed |= session_changed;
    WAKE.notify_one();
}

/// Returns early on a signal; true if a session changed.
fn wait(timeout: Option<Duration>) -> bool {
    let signal = SIGNAL.lock().unwrap();
    let mut signal = match timeout {
        Some(timeout) => {
            WAKE.wait_timeout_while(signal, timeout, |s| !s.wake)
                .unwrap()
                .0
        }
        None => WAKE.wait_while(signal, |s| !s.wake).unwrap(),
    };
    std::mem::take(&mut *signal).session_changed
}

/// Start the one worker of this process. It sleeps until there is a token or an enrolment.
pub fn start() {
    static STARTED: Once = Once::new();
    STARTED.call_once(|| {
        std::thread::spawn(|| {
            let started = Instant::now();
            let mut worker = Worker::default();
            let mut session_changed = false;
            loop {
                let timeout = worker.step(&mut Device, started.elapsed(), session_changed);
                session_changed = wait(timeout);
            }
        });
    });
}

struct Device;

impl Env for Device {
    fn load(&self) -> Option<State> {
        read_state()
    }

    fn update(&mut self, change: &mut dyn FnMut(&mut State)) -> bool {
        update_state(change)
    }

    fn device_id(&self) -> Option<String> {
        let id = Config::get_id();
        (Config::get_key_confirmed() && !id.is_empty()).then_some(id)
    }

    fn random(&mut self, len: usize) -> String {
        // 62-char alphabet; reject bytes >= 248 (62*4) so the modulo is unbiased.
        const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut out = String::with_capacity(len);
        let mut buf = [0u8; 32];
        while out.len() < len {
            OsRng.fill_bytes(&mut buf);
            let usable = buf.iter().filter(|b| **b < 248).take(len - out.len());
            out.extend(usable.map(|b| CHARS[(b % 62) as usize] as char));
        }
        out
    }

    fn jitter(&mut self, max: Duration) -> Duration {
        Duration::from_millis(OsRng.next_u64() % (max.as_millis() as u64 + 1))
    }

    fn post(&mut self, call: Call, bearer: &str, body: &[(&str, &str)]) -> Reply {
        match send(call, bearer, body) {
            Ok(reply) => {
                if reply.status != 200 {
                    log::warn!("eHubt {call:?}: status {}", reply.status);
                } else if call != Call::Check {
                    log::info!("eHubt {call:?}: done");
                }
                reply
            }
            Err(err) => {
                log::warn!("eHubt {call:?} failed: {err}");
                Reply::default()
            }
        }
    }

    fn session_active(&self) -> bool {
        !crate::server::AUTHED_CONNS.lock().unwrap().is_empty()
    }

    fn connection_open(&self) -> bool {
        !crate::Connection::alive_conns().is_empty()
    }

    fn set_password(&mut self, password: &str) -> bool {
        let set = crate::trusted_devices::config::set_password(password).unwrap_or_else(|err| {
            log::error!("eHubt: could not change the permanent password: {err}");
            false
        });
        // `Config` only logs a failed write, and the old password would be back after a restart.
        if !set || password_saved() {
            return set;
        }
        if password.is_empty() {
            // Removing it again writes nothing, because it is gone from memory. A new salt does,
            // and nothing uses that without a password. Setting a password always writes.
            Config::set_salt(&self.random(16));
        }
        let saved = password_saved();
        if !saved {
            log::error!("eHubt: could not save the change of the permanent password");
        }
        saved
    }

    fn sha256(&self, text: &str) -> String {
        hex::encode(sha256::hash(text.as_bytes()).0)
    }

    fn password_fingerprint(&self) -> Option<String> {
        let (storage, salt) = Config::get_local_permanent_password_storage_and_salt();
        if storage.is_empty() {
            return None;
        }
        let mut material = match decode_permanent_password_h1_from_storage(&storage) {
            Some(h1) => h1.to_vec(),
            None => storage.into_bytes(),
        };
        material.extend_from_slice(salt.as_bytes());
        Some(crate::encode64(sha256::hash(&material).0))
    }

    fn password_change_disabled(&self) -> bool {
        Config::is_disable_change_permanent_password()
    }

    fn renew_one_time_password(&mut self) {
        password_security::update_temporary_password();
        // A lost connection can use the one it came in with again for a while.
        crate::Connection::forget_recent_sessions();
    }

    fn close_connections(&mut self) {
        // Not only the authenticated ones: a peer that has passed the password check may still be
        // waiting for its two-factor code.
        let conns = crate::Connection::alive_conns();
        crate::hbbs_http::sync::disconnect(conns.clone());
        let started = Instant::now();
        while started.elapsed() < CLOSE_TIMEOUT
            && crate::Connection::alive_conns()
                .iter()
                .any(|conn| conns.contains(conn))
        {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn end_unattended(&mut self) {
        config::OVERWRITE_SETTINGS
            .write()
            .unwrap()
            .remove(keys::OPTION_APPROVE_MODE);
    }
}

/// Whether the file holds the password that is in use, or none if there is none.
fn password_saved() -> bool {
    #[derive(Default, serde_derive::Deserialize)]
    #[serde(default)]
    struct Saved {
        password: String,
        salt: String,
    }
    let (password, salt) = Config::get_local_permanent_password_storage_and_salt();
    read_toml::<Saved>(&Config::file()).map_or(false, |saved| {
        let saved = saved.unwrap_or_default();
        saved.password == password && (password.is_empty() || saved.salt == salt)
    })
}

fn send(call: Call, bearer: &str, body: &[(&str, &str)]) -> ResultType<Reply> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let reply = runtime
        .block_on(async { tokio::time::timeout(CALL_TIMEOUT, request(call, bearer, body)).await });
    // Dropping it would wait for a name lookup that hangs.
    runtime.shutdown_background();
    reply?
}

async fn request(call: Call, bearer: &str, body: &[(&str, &str)]) -> ResultType<Reply> {
    let path = match call {
        Call::Enroll => "enroll",
        Call::Check => "device/check",
        Call::Rotate => "device/rotate",
        Call::ResetDone => "device/reset-done",
    };
    let url = format!("{API_URL}/{path}");
    let body: HashMap<_, _> = body.iter().copied().collect();
    // Validates the certificate and never falls back to an unverified connection: this request
    // carries a credential, so a TLS failure must fail it.
    let response = crate::hbbs_http::create_http_client_async_with_url_strict_no_redirect(&url)
        .await?
        .post(&url)
        .header("Authorization", format!("Bearer {bearer}"))
        .header("Content-Type", "application/json")
        .header("Accept", "application/json")
        .timeout(REQUEST_TIMEOUT)
        .body(serde_json::to_string(&body)?)
        .send()
        .await?;
    let status = response.status().as_u16();
    let json: serde_json::Value =
        serde_json::from_slice(&response.bytes().await?).unwrap_or_default();
    Ok(Reply {
        status,
        ok: json["ok"].as_bool().unwrap_or_default(),
        action: json["action"].as_str().unwrap_or_default().to_owned(),
        close_sessions: json["close_sessions"].as_bool().unwrap_or_default(),
        poll_seconds: json["poll_seconds"].as_u64().unwrap_or_default(),
    })
}

/// Uninstall: remove the access eHubt set up from the service's stopped configuration. Only
/// `managed` stays, so a later install cannot import an older password from a user profile. A
/// device that was never enrolled keeps its own password.
#[cfg(windows)]
pub fn forget(config_dir: &Path) -> ResultType<()> {
    let state_file = config_dir.join(state_file_name());
    if !state_file.exists() {
        return Ok(());
    }
    let managed = load_state(&state_file).map_or(true, |state| state.managed);
    if managed {
        let file = config_dir.join(format!("{}.toml", crate::get_app_name()));
        let config: Config = config::load_path(file.clone());
        if !config.is_empty() {
            let mut config = serde_json::to_value(config)?;
            config["password"] = "".into();
            store_path(file, serde_json::from_value::<Config>(config)?)?;
        }
    }
    if !managed {
        return Ok(std::fs::remove_file(state_file)?);
    }
    let left = State {
        managed,
        ..Default::default()
    };
    store_path(state_file, left.to_map())
}
