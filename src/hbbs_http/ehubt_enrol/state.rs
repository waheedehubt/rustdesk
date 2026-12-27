// Decides what an eHubt fleet client does next: enrol, rotate the password, or reset.
//
// Standard library only and no app types, so CI can run the tests below in seconds with
// `rustc --test`, without building the app. Everything that touches the real device or the
// network goes through `Env`.

use std::{collections::HashMap, time::Duration};

const PASSWORD_LEN: usize = 24;
const DEVICE_KEY_LEN: usize = 48;
const RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(15 * 60);
// After a 401 for the device key. Never wipes anything: a server fault must not be able to
// remove access from the whole fleet.
const REFUSED_RETRY: Duration = Duration::from_secs(60 * 60);
// The first few may only mean that eHubt has not caught up with a new enrolment yet.
const FIRST_REFUSED_RETRY: Duration = Duration::from_secs(60);
const FIRST_REFUSALS: u32 = 3;
const MIN_POLL: u64 = 60;
const MAX_POLL: u64 = 60 * 60;
// A controlling peer whose link dies retries with the password it already has, so rotating the
// moment a session closes would lock out its own reconnect.
const ROTATE_GRACE: Duration = Duration::from_secs(60);
// eHubt remembers whoever was given the old password in the last seconds before it changed, and
// asks again until that is over.
const CLOSED_CHECK: Duration = Duration::from_secs(8);
const CLOSE_ROUNDS: u32 = 3;

/// eHubt's tokens are 40 letters and digits. Anything else could not even be sent.
pub fn valid_token(token: &str) -> bool {
    (16..=128).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Persisted state. Deliberately not `Debug`: it holds the token and the device key.
#[derive(Clone, Default, PartialEq)]
pub struct State {
    /// This device has been enrolled at some point, so the service's own password (or its
    /// absence) must not be replaced by an older copy from a user profile.
    pub managed: bool,
    pub enrolled: bool,
    pub token: String,
    /// Sent with the token; replaces `device_key` once eHubt accepts it.
    pub new_key: String,
    /// The id this device enrolled with, which it keeps using towards eHubt if its own changes.
    pub device_id: String,
    pub device_key: String,
    /// Fingerprint of the last password eHubt confirmed.
    pub fingerprint: String,
    /// SHA-256 of that password, which is random and too long to guess.
    pub applied: String,
    pub rotate_pending: bool,
    /// Someone who knew the current password lost access: rotate without waiting for sessions,
    /// then close them.
    pub close_sessions: bool,
    /// That was done on a device without a password, which cannot rotate. eHubt keeps asking, and
    /// repeating it would end sessions that somebody accepted since.
    pub sessions_closed: bool,
    pub reset_pending: bool,
}

impl State {
    pub fn from_map(map: &HashMap<String, String>) -> Self {
        let text = |key: &str| map.get(key).cloned().unwrap_or_default();
        let flag = |key: &str| map.get(key).map_or(false, |v| v == "Y");
        Self {
            managed: flag("managed"),
            enrolled: flag("enrolled"),
            token: text("token"),
            new_key: text("new-key"),
            device_id: text("device-id"),
            device_key: text("device-key"),
            fingerprint: text("fingerprint"),
            applied: text("applied"),
            rotate_pending: flag("rotate-pending"),
            close_sessions: flag("close-sessions"),
            sessions_closed: flag("sessions-closed"),
            reset_pending: flag("reset-pending"),
        }
    }

    pub fn to_map(&self) -> HashMap<String, String> {
        let mut map = HashMap::new();
        for (key, set) in [
            ("managed", self.managed),
            ("enrolled", self.enrolled),
            ("rotate-pending", self.rotate_pending),
            ("close-sessions", self.close_sessions),
            ("sessions-closed", self.sessions_closed),
            ("reset-pending", self.reset_pending),
        ] {
            if set {
                map.insert(key.to_owned(), "Y".to_owned());
            }
        }
        for (key, value) in [
            ("token", &self.token),
            ("new-key", &self.new_key),
            ("device-id", &self.device_id),
            ("device-key", &self.device_key),
            ("fingerprint", &self.fingerprint),
            ("applied", &self.applied),
        ] {
            if !value.is_empty() {
                map.insert(key.to_owned(), value.clone());
            }
        }
        map
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Call {
    Enroll,
    Check,
    Rotate,
    ResetDone,
}

/// `status` is 0 when no response arrived.
#[derive(Default)]
pub struct Reply {
    pub status: u16,
    /// eHubt's own `ok`, which some other page answering 200 does not have.
    pub ok: bool,
    pub action: String,
    pub close_sessions: bool,
    pub poll_seconds: u64,
}

impl Reply {
    fn done(&self) -> bool {
        self.status == 200 && self.ok
    }
}

pub trait Env {
    /// None if there is a saved state that cannot be read.
    fn load(&self) -> Option<State>;
    /// Load, change and save as one step. False if the result could not be saved.
    fn update(&mut self, change: &mut dyn FnMut(&mut State)) -> bool;
    /// The device id, once the server has confirmed it.
    fn device_id(&self) -> Option<String>;
    fn random(&mut self, len: usize) -> String;
    fn jitter(&mut self, max: Duration) -> Duration;
    fn post(&mut self, call: Call, bearer: &str, body: &[(&str, &str)]) -> Reply;
    fn session_active(&self) -> bool;
    /// Any connection at all, also one that is still logging in.
    fn connection_open(&self) -> bool;
    /// An empty password removes it. True only once it is saved as well.
    fn set_password(&mut self, password: &str) -> bool;
    fn sha256(&self, text: &str) -> String;
    /// None when the device has no permanent password of its own.
    fn password_fingerprint(&self) -> Option<String>;
    fn password_change_disabled(&self) -> bool;
    /// Close every connection there is now, and give them some time to end.
    fn close_connections(&mut self);
    /// No one-time password that somebody saw or used before may open another session.
    fn renew_one_time_password(&mut self);
    /// Stop forcing password-only approval.
    fn end_unattended(&mut self);
}

#[derive(Default)]
pub struct Worker {
    // Reused until both sides hold it, so a retry after a lost response reports the same one.
    password: Option<String>,
    enrol_password: Option<String>,
    // The token `next_enrol` is about: a newer one does not wait.
    tried_token: String,
    rotate: bool,
    close: bool,
    // A reset is due even if that could not be saved.
    resetting: bool,
    // During a reset: every connection was closed after the password had gone.
    reset_closed: bool,
    // The `applied` for which the one-time password was renewed while nobody was connected.
    renewed_for: String,
    next_enrol: Duration,
    next_check: Duration,
    next_rotate: Duration,
    failures: u32,
    refusals: u32,
}

/// Ends only once the one-time password was renewed with nobody there to see it: somebody can
/// connect while the others are being closed. False if a connection is left.
fn close_all(env: &mut dyn Env) -> bool {
    env.renew_one_time_password();
    for _ in 0..CLOSE_ROUNDS {
        if !env.connection_open() {
            return true;
        }
        env.close_connections();
        env.renew_one_time_password();
    }
    !env.connection_open()
}

impl Worker {
    /// Do whatever is due and return how long to wait, or None to wait for a signal.
    pub fn step(
        &mut self,
        env: &mut dyn Env,
        now: Duration,
        session_changed: bool,
    ) -> Option<Duration> {
        let Some(mut state) = env.load() else {
            return Some(self.backoff(env));
        };
        if state.device_id.is_empty() && !state.device_key.is_empty() {
            let Some(id) = env.device_id() else {
                return Some(self.backoff(env));
            };
            env.update(&mut |s| s.device_id = id.clone());
            state.device_id = id;
        }
        if state.reset_pending || self.resetting {
            return self.reset(env, &state);
        }
        if !state.token.is_empty() && (state.token != self.tried_token || now >= self.next_enrol) {
            self.tried_token = state.token.clone();
            self.enrol(env, &state, now);
            state = env.load().unwrap_or(state);
        }
        let enrol_in = if state.token.is_empty() {
            None
        } else if state.token != self.tried_token {
            Some(Duration::ZERO)
        } else {
            Some(self.next_enrol.saturating_sub(now))
        };
        if !state.enrolled {
            return enrol_in;
        }
        let wait = self.managed(env, &state, now, session_changed);
        Some(enrol_in.map_or(wait, |enrol_in| enrol_in.min(wait)))
    }

    fn backoff(&mut self, env: &mut dyn Env) -> Duration {
        let delay = std::cmp::min(RETRY * 2u32.pow(self.failures.min(5)), MAX_RETRY);
        self.failures += 1;
        delay + env.jitter(delay / 10)
    }

    fn refused(&mut self) -> Duration {
        self.refusals = self.refusals.saturating_add(1);
        if self.refusals <= FIRST_REFUSALS {
            FIRST_REFUSED_RETRY
        } else {
            REFUSED_RETRY
        }
    }

    /// eHubt holds `password`; make this device match. False means try again. `identity` is the
    /// id and key of a new enrolment.
    fn confirm(
        &mut self,
        env: &mut dyn Env,
        now: Duration,
        password: &str,
        identity: Option<(&str, &str)>,
        close: bool,
    ) -> bool {
        let set = env.set_password(password);
        // After the change, so nobody can come back with the old one, but also if it failed: they
        // have lost their access either way.
        let left = close && !close_all(env);
        if !set {
            return false;
        }
        let fingerprint = env.password_fingerprint().unwrap_or_default();
        let applied = env.sha256(password);
        let saved = env.update(&mut |s| {
            if let Some((id, key)) = identity {
                s.device_id = id.to_owned();
                s.device_key = key.to_owned();
                s.new_key.clear();
                s.token.clear();
            }
            s.managed = true;
            s.enrolled = true;
            s.fingerprint = fingerprint.clone();
            s.applied = applied.clone();
            s.rotate_pending = left;
            s.close_sessions = left;
        });
        if saved {
            self.password = None;
            self.enrol_password = None;
            self.rotate = left;
            self.close = left;
            self.refusals = 0;
            // After a new enrolment eHubt does not ask again to close whoever is left, so rotate
            // once more: that closes them too.
            if left {
                self.next_rotate = now + self.backoff(env);
            } else {
                self.failures = 0;
            }
            // Tell eHubt soon, or it would ask again to close the sessions of whoever connects
            // next. Not while there is a connection: it could not be told then.
            self.next_check = now
                + if env.connection_open() {
                    Duration::from_secs(MIN_POLL)
                } else if close {
                    CLOSED_CHECK
                } else {
                    Duration::ZERO
                };
        }
        saved
    }

    /// Also for a device that is enrolled already: it keeps what it has until eHubt accepts.
    fn enrol(&mut self, env: &mut dyn Env, state: &State, now: Duration) {
        // A static admin policy: the password could never be set here, so do not report one.
        if env.password_change_disabled() {
            self.next_enrol = now + REFUSED_RETRY;
            return;
        }
        let Some(id) = env.device_id() else {
            self.next_enrol = now + self.backoff(env);
            return;
        };
        let mut key = state.new_key.clone();
        if key.is_empty() {
            key = env.random(DEVICE_KEY_LEN);
            // Never report a key that a restart would lose.
            if !env.update(&mut |s| s.new_key = key.clone()) {
                self.next_enrol = now + self.backoff(env);
                return;
            }
        }
        let password = self
            .enrol_password
            .get_or_insert_with(|| env.random(PASSWORD_LEN))
            .clone();
        let body = [
            ("device_id", id.as_str()),
            ("password", password.as_str()),
            ("device_key", key.as_str()),
        ];
        // If an earlier attempt was accepted and only its response was lost, eHubt accepts this
        // one too, even once the token has expired: the key is the same.
        let reply = env.post(Call::Enroll, &state.token, &body);
        let finished = match reply.status {
            // Enrolling again takes the place of a reset, so it ends the open sessions too.
            200 if reply.ok => self.confirm(
                env,
                now,
                &password,
                Some((id.as_str(), key.as_str())),
                state.enrolled,
            ),
            401 | 409 => {
                // Refused for good. Keep a newer token that arrived meanwhile.
                let dropped = env.update(&mut |s| {
                    if s.token == state.token {
                        s.token.clear();
                    }
                });
                if dropped {
                    self.enrol_password = None;
                    self.failures = 0;
                }
                dropped
            }
            _ => false,
        };
        if !finished {
            self.next_enrol = now + self.backoff(env);
        }
    }

    fn managed(
        &mut self,
        env: &mut dyn Env,
        state: &State,
        now: Duration,
        session_changed: bool,
    ) -> Duration {
        self.rotate |= state.rotate_pending;
        self.close |= state.close_sessions;
        if session_changed {
            // Saved as soon as a session opens, so losing power during it still rotates later.
            self.request_rotation(env);
            if !self.close {
                self.next_rotate = now + ROTATE_GRACE;
            }
        }
        if now >= self.next_check && self.check(env, state, now) {
            return self.start_reset(env);
        }
        match env.password_fingerprint() {
            // Removed on the device itself: respect that until it is enrolled again.
            None => {
                if self.close {
                    if !close_all(env) {
                        let wait = self.backoff(env);
                        return wait.min(self.next_check.saturating_sub(now));
                    }
                    self.close = false;
                    env.update(&mut |s| {
                        s.close_sessions = false;
                        s.sessions_closed = true;
                    });
                }
                if self.rotate {
                    self.rotate = false;
                    env.update(&mut |s| s.rotate_pending = false);
                }
            }
            // Changed on the device itself, so eHubt no longer holds the right one.
            Some(current) if current != state.fingerprint && !self.rotate => {
                self.request_rotation(env)
            }
            Some(_) => {}
        }
        if self.rotate && (self.close || !env.session_active()) {
            if now >= self.next_rotate && self.rotate_now(env, state, now) {
                return self.start_reset(env);
            }
            if self.rotate {
                return self.next_check.min(self.next_rotate).saturating_sub(now);
            }
        }
        self.next_check.saturating_sub(now)
    }

    fn request_rotation(&mut self, env: &mut dyn Env) {
        self.rotate = true;
        env.update(&mut |s| s.rotate_pending = true);
    }

    /// True if eHubt asks for a reset.
    fn check(&mut self, env: &mut dyn Env, state: &State, now: Duration) -> bool {
        let mut body = vec![("device_id", state.device_id.as_str())];
        // Tells eHubt that everybody it gave an earlier password to is out for good. The first
        // time that includes the one-time password, which they could read during their session. The
        // connections are looked at last: one that opens after this cannot be theirs.
        let current = env.password_fingerprint();
        if !state.applied.is_empty()
            && current.as_ref() == Some(&state.fingerprint)
            && !env.connection_open()
        {
            if self.renewed_for != state.applied {
                env.renew_one_time_password();
            }
            if !env.connection_open() {
                self.renewed_for = state.applied.clone();
                body.push(("applied", state.applied.as_str()));
            }
        }
        let reply = env.post(Call::Check, &state.device_key, &body);
        self.next_check = now
            + if reply.done() {
                self.failures = 0;
                self.refusals = 0;
                let poll = Duration::from_secs(reply.poll_seconds.clamp(MIN_POLL, MAX_POLL));
                poll + env.jitter(poll / 10)
            } else if reply.status == 401 {
                self.refused()
            } else {
                self.backoff(env)
            };
        if !reply.done() {
            return false;
        }
        let closed = state.sessions_closed && current.is_none();
        if reply.action == "rotate" {
            self.request_rotation(env);
            // One that eHubt already holds would not count as a change.
            self.password = None;
            if reply.close_sessions && !closed {
                self.close = true;
                self.next_rotate = now;
                env.update(&mut |s| s.close_sessions = true);
            }
        }
        // Once that request has ended, or there is a password to rotate again, the next one counts.
        if !(closed && reply.close_sessions) {
            env.update(&mut |s| s.sessions_closed = false);
        }
        reply.action == "reset"
    }

    /// True if eHubt refuses because a reset is waiting.
    fn rotate_now(&mut self, env: &mut dyn Env, state: &State, now: Duration) -> bool {
        if env.password_change_disabled() {
            self.next_rotate = now + REFUSED_RETRY;
            return false;
        }
        let password = self
            .password
            .get_or_insert_with(|| env.random(PASSWORD_LEN))
            .clone();
        let body = [
            ("device_id", state.device_id.as_str()),
            ("password", password.as_str()),
        ];
        // Local only after 200. If that response is lost, `rotate` stays set and this repeats
        // with the same password until both sides hold it.
        let reply = env.post(Call::Rotate, &state.device_key, &body);
        match reply.status {
            200 if reply.ok && self.confirm(env, now, &password, None, self.close) => {}
            401 => self.next_rotate = now + self.refused(),
            409 if reply.action == "reset" => return true,
            _ => self.next_rotate = now + self.backoff(env),
        }
        false
    }

    fn start_reset(&mut self, env: &mut dyn Env) -> Duration {
        self.resetting = true;
        env.update(&mut |s| s.reset_pending = true);
        Duration::ZERO
    }

    fn reset(&mut self, env: &mut dyn Env, state: &State) -> Option<Duration> {
        if state.enrolled {
            // Password first, so a session closed below cannot simply come back. Until it is gone
            // they are closed all the same, at every try.
            let removed = env.set_password("");
            if !self.reset_closed {
                self.reset_closed = close_all(env) && env.password_fingerprint().is_none();
            }
            if !removed || !self.reset_closed {
                return Some(self.backoff(env));
            }
            env.end_unattended();
            let saved = env.update(&mut |s| {
                s.reset_pending = true;
                s.enrolled = false;
                s.rotate_pending = false;
                s.close_sessions = false;
                s.sessions_closed = false;
                s.fingerprint.clear();
                s.applied.clear();
            });
            if !saved {
                return Some(self.backoff(env));
            }
        }
        if !state.device_key.is_empty() {
            let body = [("device_id", state.device_id.as_str())];
            let reply = env.post(Call::ResetDone, &state.device_key, &body);
            if !reply.done() && reply.status != 401 {
                return Some(self.backoff(env));
            }
        }
        let saved = env.update(&mut |s| {
            s.device_id.clear();
            s.device_key.clear();
            s.reset_pending = false;
        });
        if !saved {
            return Some(self.backoff(env));
        }
        // Start clean: a token that arrived during the reset enrols straight away.
        *self = Self::default();
        Some(Duration::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "123456789";

    /// The eHubt side of the contract, plus the faults a real network adds.
    #[derive(Default)]
    struct Server {
        token: String,
        password: String,
        device_id: String,
        device_key: String,
        // Of a device that enrolled again while its reset was waiting.
        replaced_key: String,
        spent_token: String,
        reset: bool,
        action: String,
        close_sessions: bool,
        // The last password that somebody who lost access was given.
        lost_password: String,
        applied: Option<String>,
        poll_seconds: u64,
        lose_responses: u32,
        fail_with: Option<u16>,
        refuse_key: bool,
        // Something else answers 200.
        other_page: bool,
        calls: Vec<Call>,
    }

    impl Server {
        fn handle(&mut self, call: Call, bearer: &str, body: &HashMap<String, String>) -> u16 {
            let same_device = self.device_id == body["device_id"];
            if call == Call::Enroll {
                let key = &body["device_key"];
                // Accepted even after the token has expired.
                let retry = same_device && self.device_key == *key && self.spent_token == bearer;
                if !retry && (self.token.is_empty() || bearer != self.token) {
                    return 401;
                }
                if !retry && same_device && !self.device_key.is_empty() {
                    if !self.reset {
                        return 409;
                    }
                    if self.device_key != *key {
                        self.replaced_key = self.device_key.clone();
                    }
                }
                self.device_id = body["device_id"].clone();
                self.spent_token = bearer.to_owned();
                self.device_key = key.clone();
                self.password = body["password"].clone();
                self.reset = false;
                return 200;
            }
            assert!(same_device);
            if self.is_replaced(bearer) {
                if call == Call::ResetDone {
                    self.replaced_key.clear();
                }
                return if call == Call::Rotate { 409 } else { 200 };
            }
            if self.refuse_key || self.device_key.is_empty() || bearer != self.device_key {
                return 401;
            }
            match call {
                Call::Rotate if self.reset => 409,
                Call::Rotate => {
                    // The same password again is accepted but is not a change.
                    if self.password != body["password"] {
                        self.password = body["password"].clone();
                        if !self.close_sessions {
                            self.action.clear();
                        }
                    }
                    200
                }
                Call::ResetDone => {
                    self.device_key.clear();
                    self.reset = false;
                    200
                }
                _ => {
                    // Only this proves that whoever had an earlier password is out.
                    self.applied = body.get("applied").cloned();
                    if self.applied == Some(sha256(&self.password))
                        && self.close_sessions
                        && self.password != self.lost_password
                    {
                        self.close_sessions = false;
                        self.action.clear();
                    }
                    200
                }
            }
        }

        fn is_replaced(&self, bearer: &str) -> bool {
            !self.replaced_key.is_empty() && bearer == self.replaced_key
        }
    }

    fn sha256(text: &str) -> String {
        format!("sha256-{text}")
    }

    #[derive(Default)]
    struct Fake {
        id: String,
        state: State,
        unreadable: bool,
        server: Server,
        password: String,
        // What a restart would bring back.
        saved_password: String,
        sessions: u32,
        logging_in: u32,
        // The local password at the moment connections were closed.
        closed_with: Vec<String>,
        // Rounds of closing that a connection survives.
        slow_to_close: u32,
        connect_during_close: bool,
        // Somebody connected since the one-time password was renewed.
        one_time_seen: bool,
        renewals: u32,
        // The last password eHubt was told about.
        reported: Option<String>,
        pinned: bool,
        fail_set_password: u32,
        fail_save_password: u32,
        fail_update: bool,
        fail_enrolment: bool,
        connect_during_rotate: bool,
        change_disabled: bool,
        counter: usize,
    }

    impl Env for Fake {
        fn load(&self) -> Option<State> {
            (!self.unreadable).then(|| self.state.clone())
        }
        fn update(&mut self, change: &mut dyn FnMut(&mut State)) -> bool {
            if self.fail_update || self.unreadable {
                return false;
            }
            change(&mut self.state);
            // Everything has to survive the trip to disk.
            self.state = State::from_map(&self.state.to_map());
            true
        }
        fn device_id(&self) -> Option<String> {
            Some(self.id.clone())
        }
        fn random(&mut self, len: usize) -> String {
            self.counter += 1;
            format!("{:0len$}", self.counter)
        }
        fn jitter(&mut self, _max: Duration) -> Duration {
            Duration::ZERO
        }
        fn post(&mut self, call: Call, bearer: &str, body: &[(&str, &str)]) -> Reply {
            self.server.calls.push(call);
            if call == Call::Rotate && std::mem::take(&mut self.connect_during_rotate) {
                self.sessions += 1;
            }
            if call == Call::ResetDone {
                assert!(self.password.is_empty() && self.saved_password.is_empty());
            }
            if call == Call::Enroll && self.fail_enrolment {
                return Reply::default();
            }
            let other_page = self.server.other_page.then_some(200);
            if let Some(status) = self.server.fail_with.or(other_page) {
                return Reply {
                    status,
                    ..Default::default()
                };
            }
            if let Some((_, applied)) = body.iter().find(|(key, _)| *key == "applied") {
                if self.reported.as_deref() != Some(*applied) {
                    assert!(!self.one_time_seen);
                    self.reported = Some(applied.to_string());
                }
            }
            let replaced = self.server.is_replaced(bearer);
            let body = body
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let status = self.server.handle(call, bearer, &body);
            if self.server.lose_responses > 0 {
                self.server.lose_responses -= 1;
                return Reply::default();
            }
            let action = if self.server.reset || replaced {
                "reset".to_owned()
            } else {
                self.server.action.clone()
            };
            Reply {
                status,
                ok: status == 200,
                action,
                close_sessions: self.server.close_sessions,
                poll_seconds: self.server.poll_seconds,
            }
        }
        fn session_active(&self) -> bool {
            self.sessions > 0
        }
        fn connection_open(&self) -> bool {
            self.sessions + self.logging_in > 0
        }
        fn set_password(&mut self, password: &str) -> bool {
            if self.fail_set_password > 0 {
                self.fail_set_password -= 1;
                return false;
            }
            self.password = password.to_owned();
            if self.fail_save_password > 0 {
                self.fail_save_password -= 1;
                return false;
            }
            self.saved_password = password.to_owned();
            true
        }
        fn sha256(&self, text: &str) -> String {
            sha256(text)
        }
        fn password_fingerprint(&self) -> Option<String> {
            (!self.password.is_empty()).then(|| format!("fp-{}", self.password))
        }
        fn password_change_disabled(&self) -> bool {
            self.change_disabled
        }
        fn close_connections(&mut self) {
            if !self.connection_open() {
                return;
            }
            self.closed_with.push(self.password.clone());
            if self.slow_to_close > 0 {
                self.slow_to_close -= 1;
                return;
            }
            self.sessions = u32::from(std::mem::take(&mut self.connect_during_close));
            self.logging_in = 0;
        }
        fn renew_one_time_password(&mut self) {
            self.renewals += 1;
            self.one_time_seen = self.connection_open();
        }
        fn end_unattended(&mut self) {
            self.pinned = false;
        }
    }

    /// A device, its worker and a clock.
    struct Device {
        env: Fake,
        worker: Worker,
        now: Duration,
        signal: bool,
    }

    impl Device {
        fn new() -> Self {
            Self {
                env: Fake {
                    id: ID.to_owned(),
                    ..Default::default()
                },
                worker: Worker::default(),
                now: Duration::ZERO,
                signal: false,
            }
        }

        fn enrolled() -> Self {
            let mut device = Self::new();
            device.give_token("token-1");
            device.run(1);
            assert!(device.env.state.enrolled);
            device.assert_match();
            device
        }

        fn give_token(&mut self, token: &str) {
            self.env.server.token = token.to_owned();
            self.env.state.token = token.to_owned();
        }

        /// Run the worker for `seconds` of its own time.
        fn run(&mut self, seconds: u64) {
            let end = self.now + Duration::from_secs(seconds);
            for _ in 0..10_000 {
                let signal = std::mem::take(&mut self.signal);
                let sessions = self.env.sessions;
                let wait = self.worker.step(&mut self.env, self.now, signal);
                if self.env.sessions > sessions {
                    // The signal cuts the wait short.
                    self.signal = true;
                    continue;
                }
                match wait {
                    Some(wait) if self.now + wait <= end => self.now += wait,
                    _ => {
                        self.now = end;
                        return;
                    }
                }
            }
            panic!("the worker is spinning");
        }

        fn restart(&mut self) {
            self.worker = Worker::default();
            self.now = Duration::ZERO;
        }

        fn open_session(&mut self) {
            self.env.sessions += 1;
            self.env.one_time_seen = true;
            self.signal = true;
        }

        fn close_session(&mut self) {
            self.env.sessions -= 1;
            self.signal = true;
        }

        fn count(&self, call: Call) -> usize {
            self.env.server.calls.iter().filter(|c| **c == call).count()
        }

        fn assert_match(&self) {
            assert!(!self.env.password.is_empty());
            assert!(self.env.password == self.env.server.password);
        }
    }

    #[test]
    fn first_enrolment_sets_the_reported_password() {
        let device = Device::enrolled();
        assert_eq!(device.env.password.len(), PASSWORD_LEN);
        assert_eq!(device.env.state.device_key.len(), DEVICE_KEY_LEN);
        assert!(device.env.state.token.is_empty());
        assert!(device.env.state.managed);
        assert_eq!(device.count(Call::Enroll), 1);
        assert_eq!(device.count(Call::Check), 1);
    }

    #[test]
    fn lost_enrolment_response_is_retried_with_the_same_key() {
        let mut device = Device::new();
        device.give_token("token-1");
        device.env.server.lose_responses = 1;
        device.run(1);
        assert!(!device.env.state.enrolled);
        assert!(device.env.password.is_empty());
        let key = device.env.state.new_key.clone();
        device.restart();
        device.run(1);
        assert!(device.env.state.enrolled);
        assert!(device.env.state.device_key == key);
        device.assert_match();
    }

    #[test]
    fn lost_enrolment_response_recovers_after_the_token_expired() {
        let mut device = Device::new();
        device.give_token("token-1");
        device.env.server.lose_responses = 1;
        device.run(1);
        device.env.server.token.clear();
        device.run(60);
        assert!(device.env.state.enrolled);
        device.assert_match();
    }

    #[test]
    fn refused_token_is_dropped_and_leaves_the_device_alone() {
        let mut device = Device::new();
        device.env.password = "the owner's own password".to_owned();
        device.env.state.token = "wrong".to_owned();
        device.env.server.token = "token-1".to_owned();
        device.run(24 * 3600);
        assert!(device.env.state.token.is_empty());
        assert!(!device.env.state.enrolled);
        assert_eq!(device.count(Call::Enroll), 1);
        assert_eq!(device.env.password, "the owner's own password");
        // A good token still works, without a restart.
        device.give_token("token-1");
        device.run(1);
        assert!(device.env.state.enrolled);
    }

    #[test]
    fn device_already_enrolled_by_another_key_is_refused() {
        let mut device = Device::new();
        device.give_token("token-1");
        device.env.server.device_id = ID.to_owned();
        device.env.server.device_key = "someone else".to_owned();
        device.run(24 * 3600);
        assert_eq!(device.count(Call::Enroll), 1);
        assert!(!device.env.state.enrolled);
        assert!(device.env.password.is_empty());
    }

    #[test]
    fn enrolment_retries_while_the_server_cannot_answer() {
        for status in [0, 422, 500, 503] {
            let mut device = Device::new();
            device.give_token("token-1");
            device.env.server.fail_with = Some(status);
            device.run(3600);
            let tries = device.count(Call::Enroll);
            assert!((4..12).contains(&tries), "{status}: {tries}");
            device.env.server.fail_with = None;
            device.run(1000);
            assert!(device.env.state.enrolled);
            device.assert_match();
        }
    }

    #[test]
    fn nothing_is_sent_if_the_key_cannot_be_saved_or_the_password_not_set() {
        let mut device = Device::new();
        device.give_token("token-1");
        device.env.fail_update = true;
        device.run(3600);
        assert!(device.env.server.calls.is_empty());

        let mut device = Device::new();
        device.give_token("token-1");
        device.env.change_disabled = true;
        device.run(3600);
        assert!(device.env.server.calls.is_empty());
    }

    #[test]
    fn a_device_never_enrolled_is_left_alone() {
        let mut device = Device::new();
        device.env.password = "the owner's own password".to_owned();
        device.open_session();
        device.run(3600);
        device.close_session();
        device.run(24 * 3600);
        assert!(device.env.server.calls.is_empty());
        assert_eq!(device.env.password, "the owner's own password");
        assert!(device.env.state == State::default());
    }

    #[test]
    fn password_rotates_after_the_last_session_closes() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.open_session();
        device.run(7200);
        device.close_session();
        device.run(7200);
        assert_eq!(device.count(Call::Rotate), 0);
        device.close_session();
        device.run(59);
        assert!(device.env.password == first);
        device.run(1);
        assert!(device.env.password != first);
        device.assert_match();
        device.run(24 * 3600);
        assert_eq!(device.count(Call::Rotate), 1);
    }

    #[test]
    fn a_reconnect_within_the_grace_period_postpones_rotation() {
        let mut device = Device::enrolled();
        device.open_session();
        device.run(10);
        device.close_session();
        device.run(30);
        device.open_session();
        device.run(7200);
        assert_eq!(device.count(Call::Rotate), 0);
        device.close_session();
        device.run(60);
        assert_eq!(device.count(Call::Rotate), 1);
        device.assert_match();
    }

    #[test]
    fn losing_power_during_a_session_still_rotates() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.run(5);
        device.env.sessions = 0;
        device.restart();
        device.run(1);
        assert!(device.env.password != first);
        device.assert_match();
    }

    #[test]
    fn rotation_requested_by_the_server_waits_for_the_session() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.env.server.action = "rotate".to_owned();
        device.run(3600);
        assert!(device.env.password == first);
        device.close_session();
        device.run(60);
        assert!(device.env.password != first);
        device.assert_match();
    }

    #[test]
    fn lost_rotation_response_ends_with_both_sides_equal() {
        for restart in [false, true] {
            let mut device = Device::enrolled();
            device.env.state.rotate_pending = true;
            device.restart();
            // No check in the first minute, so the lost response is the rotation's.
            device.worker.next_check = Duration::from_secs(60);
            device.env.server.lose_responses = 1;
            device.run(1);
            assert!(device.env.password != device.env.server.password);
            if restart {
                device.restart();
            }
            device.run(60);
            device.assert_match();
            assert!(!device.env.state.rotate_pending);
        }
    }

    #[test]
    fn local_failure_after_the_server_stored_it_ends_with_both_sides_equal() {
        let mut device = Device::enrolled();
        device.env.server.action = "rotate".to_owned();
        device.env.fail_set_password = 3;
        device.run(3600);
        device.assert_match();
        assert_eq!(device.env.fail_set_password, 0);
        assert!(!device.env.state.rotate_pending);
    }

    #[test]
    fn reset_removes_access_then_a_new_token_enrols_without_a_restart() {
        let mut device = Device::enrolled();
        let old_key = device.env.state.device_key.clone();
        device.env.pinned = true;
        device.open_session();
        device.run(5);
        device.env.server.reset = true;
        device.run(3600);
        assert!(device.env.password.is_empty());
        assert!(!device.env.pinned);
        // The password was already gone when the sessions were closed.
        assert_eq!(device.env.closed_with, [""]);
        assert_eq!(device.env.sessions, 0);
        assert_eq!(device.count(Call::ResetDone), 1);
        let left = State {
            managed: true,
            ..Default::default()
        };
        assert!(device.env.state == left);

        device.give_token("token-2");
        device.run(1);
        assert!(device.env.state.enrolled);
        assert!(device.env.state.device_key != old_key);
        device.assert_match();
    }

    #[test]
    fn reset_keeps_its_key_until_the_server_hears_about_it() {
        let mut device = Device::enrolled();
        device.env.server.reset = true;
        device.env.state.reset_pending = true;
        device.env.server.fail_with = Some(503);
        device.run(3600);
        assert!(device.env.password.is_empty());
        assert!(!device.env.state.enrolled);
        assert!(!device.env.state.device_key.is_empty());
        // Accepted now, used once the reset is finished.
        device.give_token("token-2");
        device.restart();
        device.env.server.fail_with = None;
        device.run(1);
        assert!(device.count(Call::ResetDone) > 1);
        assert!(device.env.state.enrolled);
        device.assert_match();
    }

    #[test]
    fn reset_retries_if_the_password_cannot_be_removed() {
        let mut device = Device::enrolled();
        device.env.server.reset = true;
        device.env.fail_set_password = 2;
        device.restart();
        device.run(1);
        assert_eq!(device.count(Call::ResetDone), 0);
        assert!(device.env.state.enrolled);
        device.run(3600);
        assert!(device.env.password.is_empty());
        assert_eq!(device.count(Call::ResetDone), 1);
    }

    #[test]
    fn rotation_refused_by_a_pending_reset_resets() {
        let mut device = Device::enrolled();
        // Far enough apart that the rotation hears about the reset before a check does.
        device.env.server.poll_seconds = MAX_POLL;
        device.restart();
        device.open_session();
        device.run(1);
        device.close_session();
        device.env.server.reset = true;
        device.run(60);
        assert_eq!(device.count(Call::Rotate), 1);
        assert!(device.env.password.is_empty());
        assert!(!device.env.state.enrolled);
    }

    #[test]
    fn a_conflict_without_a_reset_never_removes_access() {
        let mut device = Device::enrolled();
        device.env.state.rotate_pending = true;
        device.env.server.fail_with = Some(409);
        device.restart();
        device.run(24 * 3600);
        assert!(!device.env.password.is_empty());
        assert!(device.env.state.enrolled);
        device.env.server.fail_with = None;
        device.run(3600);
        device.assert_match();
    }

    #[test]
    fn an_unrecognised_key_never_removes_access() {
        let mut device = Device::enrolled();
        let password = device.env.password.clone();
        let state = device.env.state.clone();
        device.env.server.fail_with = Some(401);
        device.restart();
        device.env.server.calls.clear();
        device.run(24 * 3600);
        assert!(device.env.password == password);
        assert!(device.env.state == state);
        // Quickly at first, then every hour.
        assert_eq!(device.count(Call::Check), 27);
        // A rotation that is due survives it too, and completes afterwards.
        device.open_session();
        device.run(1);
        device.close_session();
        device.run(24 * 3600);
        assert!(device.env.password == password);
        device.env.server.fail_with = None;
        device.run(3600);
        assert!(device.env.password != password);
        device.assert_match();
    }

    #[test]
    fn a_password_removed_on_the_device_is_not_put_back() {
        let mut device = Device::enrolled();
        device.env.password.clear();
        device.env.server.action = "rotate".to_owned();
        device.open_session();
        device.run(5);
        device.close_session();
        device.run(24 * 3600);
        assert!(device.env.password.is_empty());
        assert_eq!(device.count(Call::Rotate), 0);
    }

    #[test]
    fn a_reset_still_finishes_when_the_password_is_already_gone() {
        let mut device = Device::enrolled();
        device.env.password.clear();
        device.env.server.reset = true;
        device.run(3600);
        assert_eq!(device.count(Call::ResetDone), 1);
        assert!(!device.env.state.enrolled);
        assert!(device.env.state.device_key.is_empty());
    }

    #[test]
    fn a_new_enrolment_not_recognised_yet_is_checked_again_soon() {
        let mut device = Device::new();
        device.give_token("token-1");
        device.env.server.refuse_key = true;
        device.run(100);
        assert!(device.env.state.enrolled);
        device.env.server.refuse_key = false;
        device.env.server.action = "rotate".to_owned();
        device.run(30);
        assert_eq!(device.count(Call::Rotate), 1);
        device.assert_match();
    }

    fn revoke(device: &mut Device) {
        device.env.server.lost_password = device.env.server.password.clone();
        device.env.server.action = "rotate".to_owned();
        device.env.server.close_sessions = true;
    }

    #[test]
    fn lost_access_rotates_during_the_session_and_then_closes_it() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        device.run(60);
        assert!(device.env.password != first);
        device.assert_match();
        assert_eq!(device.env.sessions, 0);
        // Closed only once the new password was in place.
        assert!(device.env.closed_with == [device.env.password.clone()]);
        assert!(!device.env.state.close_sessions);
        device.run(10);
        // A later session is not closed.
        device.open_session();
        device.run(7200);
        assert_eq!(device.env.sessions, 1);
    }

    #[test]
    fn lost_access_is_retried_without_waiting_for_the_session() {
        for restart in [false, true] {
            let mut device = Device::enrolled();
            let first = device.env.password.clone();
            device.env.server.poll_seconds = MAX_POLL;
            device.env.state.rotate_pending = true;
            device.env.state.close_sessions = true;
            device.worker.next_check = Duration::from_secs(3600);
            device.env.server.lose_responses = 1;
            device.env.sessions = 1;
            device.run(1);
            assert!(device.env.password == first);
            assert_eq!(device.env.sessions, 1);
            if restart {
                device.restart();
            }
            // Somebody connecting meanwhile does not postpone it either.
            device.open_session();
            device.run(60);
            assert!(device.env.password != first);
            device.assert_match();
            assert_eq!(device.env.sessions, 0);
        }
    }

    #[test]
    fn lost_access_without_a_password_closes_sessions_once() {
        let mut device = Device::enrolled();
        device.env.password.clear();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        device.run(120);
        assert_eq!(device.env.sessions, 0);
        // eHubt keeps asking, but a session somebody accepts afterwards is left alone.
        device.open_session();
        device.run(7200);
        device.restart();
        device.run(7200);
        assert_eq!(device.env.sessions, 1);
        assert_eq!(device.env.closed_with.len(), 1);
        assert!(device.env.password.is_empty());
    }

    #[test]
    fn lost_access_closes_the_session_if_the_password_is_removed_before_it_rotates() {
        let mut device = Device::enrolled();
        device.open_session();
        device.run(5);
        // Asked to close, but eHubt cannot take the new password yet.
        device.env.state.rotate_pending = true;
        device.env.state.close_sessions = true;
        device.env.server.fail_with = Some(503);
        device.run(60);
        assert_eq!(device.env.sessions, 1);
        device.env.password.clear();
        device.run(3600);
        assert_eq!(device.env.sessions, 0);
        assert_eq!(device.env.closed_with.len(), 1);
    }

    #[test]
    fn a_later_loss_of_access_closes_sessions_again() {
        let mut device = Device::enrolled();
        device.env.password.clear();
        device.open_session();
        revoke(&mut device);
        device.run(120);
        assert_eq!(device.env.sessions, 0);
        device.env.server.close_sessions = false;
        device.run(120);
        device.open_session();
        revoke(&mut device);
        device.run(120);
        assert_eq!(device.env.sessions, 0);
        assert_eq!(device.env.closed_with.len(), 2);
    }

    #[test]
    fn a_new_request_during_a_retry_uses_a_new_password() {
        let mut device = Device::enrolled();
        device.env.state.rotate_pending = true;
        device.worker.next_check = Duration::from_secs(20);
        device.env.server.lose_responses = 1;
        device.run(1);
        let shown = device.env.server.password.clone();
        assert!(device.env.password != shown);
        revoke(&mut device);
        device.run(60);
        assert!(device.env.password != shown);
        assert!(device.env.server.action.is_empty());
        device.assert_match();
    }

    #[test]
    fn lost_access_closes_the_session_even_if_the_password_cannot_be_set() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        device.env.fail_set_password = 1;
        device.run(60);
        assert_eq!(device.env.sessions, 0);
        // Nothing is forgotten if the service stops before it could be set.
        assert!(device.env.password == first);
        assert!(device.env.state.close_sessions && device.env.state.rotate_pending);
        device.env.sessions = 1;
        device.restart();
        device.run(1);
        assert_eq!(device.env.sessions, 0);
        assert!(device.env.password != first);
        assert!(!device.env.state.close_sessions);
        device.assert_match();
    }

    #[test]
    fn a_session_opened_during_a_rotation_causes_another() {
        let mut device = Device::enrolled();
        device.env.server.action = "rotate".to_owned();
        device.env.connect_during_rotate = true;
        device.run(7200);
        assert_eq!(device.env.sessions, 1);
        assert_eq!(device.count(Call::Rotate), 1);
        let during = device.env.password.clone();
        assert!(device.env.state.rotate_pending);
        device.close_session();
        device.run(60);
        assert_eq!(device.count(Call::Rotate), 2);
        assert!(device.env.password != during);
        device.assert_match();
    }

    #[test]
    fn a_password_changed_on_the_device_waits_for_the_session() {
        let mut device = Device::enrolled();
        device.open_session();
        device.run(5);
        device.env.password = "changed here".to_owned();
        device.run(7200);
        assert_eq!(device.count(Call::Rotate), 0);
        device.close_session();
        device.run(60);
        assert_eq!(device.count(Call::Rotate), 1);
        device.assert_match();
    }

    #[test]
    fn enrolment_never_sends_a_rotation() {
        for status in [401, 409] {
            let mut device = Device::new();
            device.give_token("token-1");
            device.open_session();
            device.env.server.fail_with = Some(status);
            device.run(24 * 3600);
            assert!(device.env.server.calls == [Call::Enroll]);
            assert!(device.env.state.token.is_empty());
        }
    }

    #[test]
    fn a_password_changed_on_the_device_is_replaced() {
        let mut device = Device::enrolled();
        device.env.password = "older copy".to_owned();
        device.restart();
        device.run(1);
        assert!(device.env.password != "older copy");
        device.assert_match();
    }

    #[test]
    fn the_password_in_use_is_reported_only_when_that_proves_something() {
        let mut device = Device::enrolled();
        let password = device.env.password.clone();
        assert_eq!(device.env.server.applied, Some(sha256(&password)));
        let mut check = |change: &dyn Fn(&mut Fake), reported: bool| {
            device.env.password = password.clone();
            device.env.sessions = 0;
            device.env.logging_in = 0;
            change(&mut device.env);
            // Only the check: a changed password would be replaced straight after it.
            device.env.change_disabled = true;
            device.restart();
            device.run(1);
            assert_eq!(device.env.server.applied.is_some(), reported);
        };
        check(&|_| {}, true);
        check(&|env| env.sessions = 1, false);
        check(&|env| env.logging_in = 1, false);
        check(&|env| env.password = "changed here".to_owned(), false);
        check(&|env| env.password.clear(), false);
        check(&|_| {}, true);
    }

    #[test]
    fn a_rotation_is_reported_straight_away() {
        let mut device = Device::enrolled();
        device.env.server.poll_seconds = MAX_POLL;
        device.restart();
        device.open_session();
        device.run(1);
        device.close_session();
        device.env.server.calls.clear();
        device.run(60);
        assert!(device.env.server.calls == [Call::Rotate, Call::Check]);
        assert_eq!(
            device.env.server.applied,
            Some(sha256(&device.env.password))
        );
    }

    #[test]
    fn lost_access_is_not_forgotten_while_the_old_password_still_works() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        // Twice in a row eHubt stores a password that the device never hears about.
        for _ in 0..2 {
            device.worker.next_check = device.now + Duration::from_secs(10);
            device.worker.next_rotate = device.now;
            device.worker.rotate = true;
            device.worker.close = true;
            device.env.server.lose_responses = 1;
            device.run(5);
            assert!(device.env.server.password != device.env.password);
            device.worker.password = None;
        }
        assert!(device.env.password == first);
        assert!(device.env.server.close_sessions);
        assert_eq!(device.env.sessions, 1);
        device.run(120);
        assert_eq!(device.env.sessions, 0);
        assert!(!device.env.server.close_sessions);
        device.assert_match();
        assert!(device.env.closed_with == [device.env.password.clone()]);
    }

    #[test]
    fn lost_access_does_not_wait_for_an_earlier_retry() {
        let mut device = Device::enrolled();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        // eHubt asked before, and the next try is far off.
        device.worker.close = true;
        device.worker.rotate = true;
        device.worker.next_rotate = Duration::from_secs(900);
        device.run(60);
        assert_eq!(device.env.sessions, 0);
        device.assert_match();
    }

    #[test]
    fn a_reset_is_confirmed_only_once_the_removal_is_saved() {
        let mut device = Device::enrolled();
        device.open_session();
        device.env.server.reset = true;
        device.env.fail_save_password = 3;
        device.restart();
        device.run(60);
        assert_eq!(device.count(Call::ResetDone), 0);
        assert!(!device.env.saved_password.is_empty());
        assert_eq!(device.env.sessions, 0);
        device.run(3600);
        assert_eq!(device.count(Call::ResetDone), 1);
        assert!(!device.env.state.enrolled);
        assert_eq!(device.env.closed_with, [""]);
    }

    #[test]
    fn a_reset_that_cannot_be_saved_still_ends_access() {
        let mut device = Device::enrolled();
        device.open_session();
        device.env.server.reset = true;
        device.env.fail_update = true;
        device.restart();
        device.run(3600);
        assert!(device.env.password.is_empty());
        assert_eq!(device.env.sessions, 0);
        assert_eq!(device.count(Call::ResetDone), 0);
        // Closed once, not at every try: a session somebody accepts now is left alone.
        device.env.sessions = 1;
        device.run(3600);
        assert_eq!(device.env.sessions, 1);
        assert_eq!(device.env.closed_with, [""]);
        device.env.fail_update = false;
        device.run(3600);
        assert_eq!(device.count(Call::ResetDone), 1);
        assert!(!device.env.state.enrolled && !device.env.state.reset_pending);
    }

    #[test]
    fn a_reset_closes_sessions_even_if_the_password_cannot_be_removed() {
        let mut device = Device::enrolled();
        let password = device.env.password.clone();
        device.open_session();
        device.env.server.reset = true;
        device.env.fail_set_password = 2;
        device.restart();
        device.run(1);
        assert_eq!(device.env.sessions, 0);
        assert!(device.env.password == password);
        // Somebody comes back with it before it is gone, each time.
        device.env.sessions = 1;
        device.run(40);
        assert_eq!(device.env.fail_set_password, 0);
        assert!(device.env.password == password);
        assert_eq!(device.env.sessions, 0);
        device.env.sessions = 1;
        device.run(3600);
        assert_eq!(device.env.sessions, 0);
        assert!(device.env.closed_with == [password.clone(), password, String::new()]);
        assert_eq!(device.count(Call::ResetDone), 1);
    }

    #[test]
    fn a_device_whose_id_changed_keeps_talking_as_before() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.env.id = "987654321".to_owned();
        device.open_session();
        device.run(5);
        device.close_session();
        device.run(3600);
        // The fake server accepts no other id.
        assert!(device.env.password != first);
        device.assert_match();
        device.env.server.reset = true;
        device.run(3600);
        assert_eq!(device.count(Call::ResetDone), 1);
        assert!(!device.env.state.enrolled);
    }

    #[test]
    fn a_device_whose_id_changed_can_be_enrolled_again() {
        let mut device = Device::enrolled();
        let old = device.env.state.clone();
        let first = device.env.password.clone();
        device.env.id = "987654321".to_owned();
        device.open_session();
        device.run(5);
        device.give_token("token-2");
        device.signal = true;
        device.run(10);
        assert!(device.env.state.device_id == "987654321");
        assert!(device.env.state.device_key != old.device_key);
        assert!(device.env.state.token.is_empty() && device.env.state.new_key.is_empty());
        assert!(device.env.password != first);
        assert_eq!(device.env.sessions, 0);
        device.assert_match();
        assert_eq!(
            device.env.server.applied,
            Some(sha256(&device.env.password))
        );
    }

    #[test]
    fn a_refused_token_changes_nothing_on_an_enrolled_device() {
        for token in ["not ehubt's", "token-2"] {
            let mut device = Device::enrolled();
            let password = device.env.password.clone();
            let old = device.env.state.clone();
            device.open_session();
            device.run(5);
            // 401 for one, and 409 for the other because no reset was asked for.
            device.env.server.token = "token-2".to_owned();
            device.env.state.token = token.to_owned();
            device.signal = true;
            device.run(1);
            assert_eq!(device.count(Call::Enroll), 2);
            assert!(device.env.state.token.is_empty());
            assert!(device.env.state.device_key == old.device_key);
            assert!(device.env.state.device_id == old.device_id);
            assert!(device.env.state.fingerprint == old.fingerprint);
            assert!(device.env.password == password);
            assert_eq!(device.env.sessions, 1);
            device.close_session();
            device.run(60);
            assert_eq!(device.count(Call::Rotate), 1);
            device.assert_match();
        }
    }

    #[test]
    fn enrolling_again_takes_the_place_of_a_waiting_reset() {
        for lose_responses in [0, 1] {
            let mut device = Device::enrolled();
            let first = device.env.password.clone();
            device.env.server.poll_seconds = MAX_POLL;
            device.restart();
            device.open_session();
            device.run(5);
            device.env.server.reset = true;
            device.env.server.lose_responses = lose_responses;
            device.give_token("token-2");
            device.signal = true;
            device.run(3 * 3600);
            assert!(device.env.state.enrolled);
            assert!(device.env.state.token.is_empty());
            assert!(device.env.password != first);
            assert_eq!(device.env.sessions, 0);
            assert!(!device.env.server.reset);
            device.assert_match();
        }
    }

    #[test]
    fn a_token_that_cannot_be_used_yet_holds_nothing_else_up() {
        let mut device = Device::enrolled();
        let first = device.env.password.clone();
        device.open_session();
        device.run(5);
        device.env.fail_enrolment = true;
        device.give_token("token-2");
        revoke(&mut device);
        device.run(120);
        assert!(device.env.password != first);
        assert_eq!(device.env.sessions, 0);
        device.assert_match();
        assert!(!device.env.state.token.is_empty());
    }

    #[test]
    fn another_page_answering_200_counts_for_nothing() {
        let mut device = Device::new();
        device.give_token("token-1");
        device.env.server.other_page = true;
        device.run(3600);
        assert!(!device.env.state.enrolled);
        assert!(device.env.password.is_empty());

        let mut device = Device::enrolled();
        let password = device.env.password.clone();
        device.env.state.rotate_pending = true;
        device.env.server.other_page = true;
        device.restart();
        device.run(3600);
        assert!(device.count(Call::Rotate) > 1);
        assert!(device.env.password == password);
        device.env.state.reset_pending = true;
        device.run(3600);
        assert!(device.count(Call::ResetDone) > 1);
        assert!(device.env.state.reset_pending && !device.env.state.device_key.is_empty());
    }

    #[test]
    fn a_state_that_cannot_be_read_is_tried_again() {
        let mut device = Device::enrolled();
        device.env.unreadable = true;
        device.restart();
        device.env.server.calls.clear();
        device.run(3600);
        assert!(device.env.server.calls.is_empty());
        device.env.unreadable = false;
        device.run(1000);
        assert!(device.count(Call::Check) > 0);
        assert!(device.env.state.enrolled);
        device.assert_match();
    }

    #[test]
    fn a_one_time_password_seen_during_a_session_is_renewed_before_it_is_forgotten() {
        let mut device = Device::enrolled();
        device.open_session();
        device.env.renewals = 0;
        device.run(3600);
        // Not under somebody who is connected.
        assert_eq!(device.env.renewals, 0);
        device.close_session();
        device.run(60);
        assert_eq!(device.count(Call::Rotate), 1);
        assert!(device.env.reported == Some(sha256(&device.env.password)));
        assert!(!device.env.one_time_seen);
        // Once for each password; after that the shop's own one is left alone.
        let renewals = device.env.renewals;
        device.run(24 * 3600);
        assert_eq!(device.env.renewals, renewals);
    }

    #[test]
    fn a_reset_is_not_confirmed_while_a_connection_is_left() {
        let mut device = Device::enrolled();
        device.open_session();
        device.env.server.reset = true;
        device.env.slow_to_close = CLOSE_ROUNDS + 1;
        device.restart();
        device.run(1);
        assert!(device.env.password.is_empty());
        assert_eq!(device.env.sessions, 1);
        assert_eq!(device.count(Call::ResetDone), 0);
        device.run(60);
        assert_eq!(device.env.sessions, 0);
        assert_eq!(device.count(Call::ResetDone), 1);
        assert!(!device.env.state.enrolled);
    }

    #[test]
    fn enrolling_again_closes_until_nobody_is_left() {
        for restart in [false, true] {
            let mut device = Device::enrolled();
            device.env.sessions = 1;
            device.env.server.reset = true;
            device.env.slow_to_close = CLOSE_ROUNDS + 1;
            device.give_token("token-2");
            device.run(1);
            assert_eq!(device.count(Call::Enroll), 2);
            assert!(device.env.state.enrolled && device.env.state.close_sessions);
            assert_eq!(device.env.sessions, 1);
            if restart {
                device.restart();
            }
            device.run(60);
            assert_eq!(device.env.sessions, 0);
            assert!(!device.env.state.close_sessions && !device.env.state.rotate_pending);
            assert_eq!(device.count(Call::Rotate), 1);
            device.assert_match();
        }
    }

    #[test]
    fn whoever_connects_while_the_others_are_closed_is_closed_too() {
        for reset in [false, true] {
            let mut device = Device::enrolled();
            device.open_session();
            device.run(5);
            device.env.server.reset = reset;
            if !reset {
                revoke(&mut device);
            }
            device.env.connect_during_close = true;
            device.run(60);
            assert!(!device.env.connect_during_close);
            assert_eq!(device.env.sessions, 0);
            assert_eq!(device.env.closed_with.len(), 2);
            assert!(!device.env.one_time_seen);
            assert_eq!(device.count(Call::ResetDone), usize::from(reset));
        }
    }

    #[test]
    fn lost_access_without_a_password_closes_until_nobody_is_left() {
        let mut device = Device::enrolled();
        device.env.password.clear();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        device.env.slow_to_close = CLOSE_ROUNDS + 1;
        device.run(60);
        assert_eq!(device.env.sessions, 1);
        assert!(device.env.state.close_sessions && !device.env.state.sessions_closed);
        device.run(60);
        assert_eq!(device.env.sessions, 0);
        assert!(!device.env.state.close_sessions && device.env.state.sessions_closed);
    }

    #[test]
    fn a_forced_close_is_followed_by_a_check_a_little_later() {
        let mut device = Device::enrolled();
        device.open_session();
        device.run(5);
        revoke(&mut device);
        // Up to the second of the check that closes it.
        device.run(54);
        assert_eq!(device.env.sessions, 0);
        device.env.server.calls.clear();
        device.run(7);
        assert!(device.env.server.calls.is_empty());
        assert!(device.env.server.close_sessions);
        device.run(1);
        assert!(device.env.server.calls == [Call::Check]);
        assert!(!device.env.server.close_sessions);
    }

    #[test]
    fn a_refused_token_that_cannot_be_dropped_is_not_sent_without_a_pause() {
        let mut device = Device::new();
        device.env.server.token = "token-1".to_owned();
        device.env.state.token = "wrong".to_owned();
        device.env.state.new_key = "k".repeat(DEVICE_KEY_LEN);
        device.env.fail_update = true;
        device.run(3600);
        let tries = device.count(Call::Enroll);
        assert!((4..12).contains(&tries), "{tries}");
    }

    #[test]
    fn a_key_saved_without_its_device_id_still_works() {
        let mut device = Device::enrolled();
        device.env.state.device_id.clear();
        device.env.server.reset = true;
        device.restart();
        device.run(1);
        assert_eq!(device.count(Call::ResetDone), 1);
        assert!(!device.env.state.enrolled);

        let mut device = Device::enrolled();
        device.env.state.device_id.clear();
        device.restart();
        device.run(1);
        assert!(device.env.state.device_id == ID);
    }

    #[test]
    fn only_something_like_a_token_is_accepted() {
        assert!(valid_token(&"aZ09".repeat(10)));
        for token in ["", "short", "two words of a token", "a-token-with-dashes"] {
            assert!(!valid_token(token), "{token}");
        }
        assert!(!valid_token(&format!("{}\n", "a".repeat(40))));
        assert!(!valid_token(&"é".repeat(20)));
        assert!(!valid_token(&"a".repeat(129)));
    }

    #[test]
    fn polling_stays_within_its_limits() {
        for (asked, checks) in [(0, 61), (5, 61), (600, 7), (u64::MAX, 2)] {
            let mut device = Device::enrolled();
            device.env.server.poll_seconds = asked;
            device.restart();
            device.env.server.calls.clear();
            device.run(3600);
            assert_eq!(device.count(Call::Check), checks, "{asked}");
        }
    }
}
