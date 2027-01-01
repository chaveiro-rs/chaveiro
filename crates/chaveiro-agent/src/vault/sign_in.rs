// SPDX-License-Identifier: GPL-3.0-or-later

//! Logging in to a vault's server and out of it, by password, API key or single sign-on.
//! The commands that ask for the login are in [`login`](super::login).

use std::any::Any;
use std::collections::BTreeSet;
use std::fmt;
use std::sync::{MutexGuard, PoisonError};

use super::account::account_handoff;
use super::{
    ApiKey, KeptWarnings, LoginMethod, SecurityKeyChallenge, VaultAccount, VaultChange, VaultError,
    VaultService, VaultState, VaultWarning,
};

/// The login of `account`, or why it has none.
fn logging_in(account: &mut dyn VaultAccount) -> Result<&mut dyn VaultLogin, LoginError> {
    account.login_capability().ok_or_else(|| {
        LoginError::Unavailable(
            "(vault login): expected a vault with an account on a server | received: one \
             that has none, such as a database file; unlock it instead"
                .to_owned(),
        )
    })
}

/// The code a server asks for as the second step of a login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeRequest {
    /// From an authenticator app.
    Authenticator,
    /// From an email that [`VaultService::send_login_email`] asks the server to send.
    Email {
        /// Where it goes, as far as the server reveals it: `j***@example.com`.
        address: Option<String>,
    },
    /// From an email the server already sent, because it has not seen this device before.
    NewDevice,
    /// The one-time password a YubiKey types when touched.
    YubiKey,
    /// A security key's signature over the server's challenge. The code of the answer is
    /// [`SecurityKeyChallenge::answer`].
    SecurityKey(Box<SecurityKeyChallenge>),
}

/// A code the user typed for a [`CodeRequest`].
#[derive(Clone, PartialEq, Eq)]
pub struct LoginCode {
    /// What the code answers.
    pub request: CodeRequest,
    /// The code. Short-lived, and still not for logs.
    pub code: String,
}

impl fmt::Debug for LoginCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginCode").field("request", &self.request).finish_non_exhaustive()
    }
}

/// Why a login did not go through. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    /// The server does not know this email with this master password.
    WrongCredentials,
    /// The password was right; the server wants this code as well.
    CodeRequired(CodeRequest),
    /// The code was refused.
    WrongCode,
    /// The server offers weaker key derivation settings than the ones this device knows
    /// for the account, or other ones. Nothing was sent. The text says which; a login
    /// told to accept the change goes through.
    KdfChanged(String),
    /// The account takes no password login: it has to use single sign-on.
    SsoRequired {
        /// The refusal, with the server's words.
        reason: String,
        /// What `vault login --sso` needs after it here, if anything.
        argument: Option<String>,
    },
    /// Anything else, in words that name what was expected and what was found.
    Unavailable(String),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongCredentials => f.write_str("wrong email or master password"),
            Self::CodeRequired(request) => write!(f, "a code is required: {request:?}"),
            Self::WrongCode => f.write_str("the code was refused"),
            Self::KdfChanged(reason)
            | Self::SsoRequired { reason, .. }
            | Self::Unavailable(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for LoginError {}

account_handoff! {
    /// What the network half of a login brought back, unlocked with the master password but
    /// not applied. Only the account that started the login knows what is inside.
    FetchedLogin
}

/// The part of a login that runs without the account: the network calls and the key
/// derivation. From the `start_` methods of [`VaultAccount`].
pub type LoginStep<T> = Box<dyn FnOnce() -> T + Send>;

/// How an API key login, halfway, unlocks what it downloaded: without the account and
/// without the network. Implemented by what each account's own start hands over.
pub trait DownloadUnlock: Send {
    /// Derives the master key from `password` and opens the download with it, for
    /// [`VaultLogin::finish_login`]. `accept_kdf_change` goes past
    /// [`LoginError::KdfChanged`].
    fn unlock_vault(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin;
}

/// An API key login halfway, from [`VaultLogin::start_api_key_login`]: the server took
/// the key; the master password has yet to open the vault. What is inside holds the key
/// and is wiped when dropped.
pub struct PendingLogin {
    email: String,
    inner: Box<dyn DownloadUnlock>,
    /// The items [`VaultService`] kept out of its lists as trashed when the download began:
    /// the ones the download says the truth about.
    trashed_before: BTreeSet<String>,
}

impl PendingLogin {
    /// Wraps what an account's own start returned, for the account of `email`.
    #[must_use]
    pub fn new(email: String, inner: impl DownloadUnlock + 'static) -> Self {
        Self { email, inner: Box::new(inner), trashed_before: BTreeSet::new() }
    }

    /// The account the key belongs to, as the server names it.
    #[must_use]
    pub fn email(&self) -> &str {
        &self.email
    }

    /// Unlocks the download with the master password, as [`DownloadUnlock::unlock_vault`].
    /// It can be tried again with another password.
    #[must_use]
    pub fn unlock(&self, password: &str, accept_kdf_change: bool) -> FetchedLogin {
        self.inner.unlock_vault(password, accept_kdf_change)
    }
}

impl fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingLogin").field("email", &self.email).finish_non_exhaustive()
    }
}

/// The network half that starts a single sign-on, run without the account.
pub type SsoStart = LoginStep<Result<Box<dyn BrowserSignIn>, LoginError>>;

/// A single sign-on waiting for the browser, from [`VaultLogin::start_sso_login`].
/// Implemented by what each account's own start hands over.
pub trait BrowserSignIn: Send {
    /// The address the browser has to open.
    fn authorize_url(&self) -> &str;

    /// The `state` the redirect back must carry.
    fn state(&self) -> &str;

    /// Trades the code the browser brought back for the encrypted vault, without the
    /// account. `second_step` answers an earlier [`LoginError::CodeRequired`], with the
    /// same code of the browser. What it returns is unlocked with the master password.
    fn redeem(
        &self,
        code: &str,
        second_step: Option<&LoginCode>,
    ) -> Result<PendingLogin, LoginError>;
}

/// What a vault with an account on a server adds: the login and the logout.
pub trait VaultLogin {
    /// Starts a login with email and master password and returns its network half, which
    /// logs in to the server, downloads the vault and unlocks it. Run that without the
    /// account, then hand what it returns to [`VaultLogin::finish_login`]. `code`
    /// answers an earlier [`LoginError::CodeRequired`]. `accept_kdf_change` goes past
    /// [`LoginError::KdfChanged`].
    fn start_login(
        &self,
        email: &str,
        password: &str,
        code: Option<&LoginCode>,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<FetchedLogin>, LoginError>;

    /// Applies a login back from the network, replacing what this device held, checked
    /// again against what it holds now. Returns warnings as [`VaultAccount::unlock`]
    /// does. For an API key login, [`LoginError::WrongCredentials`] means a wrong master
    /// password; its [`PendingLogin`] can be unlocked again.
    fn finish_login(&mut self, fetched: FetchedLogin) -> Result<Vec<VaultWarning>, LoginError>;

    /// Starts asking the server to email the code for [`CodeRequest::Email`]; the step it
    /// returns does it, without the account.
    fn start_login_email(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<LoginStep<Result<(), LoginError>>, LoginError>;

    /// Starts an API key login; the step it returns sends the key and downloads the
    /// encrypted vault, without the account. Nothing on the device changes.
    /// [`LoginError::WrongCredentials`] means the server refused the key. The master
    /// password then goes to [`PendingLogin::unlock`], and what that returns to
    /// [`VaultLogin::finish_login`], which keeps the key to renew the session with.
    fn start_api_key_login(
        &self,
        key: ApiKey,
    ) -> Result<LoginStep<Result<PendingLogin, LoginError>>, LoginError>;

    /// Starts a single sign-on; the step it returns asks the server for the address the
    /// browser has to open, which comes back to `redirect_uri`. `organization` is the
    /// organization's SSO identifier. Nothing on the device changes.
    fn start_sso_login(
        &self,
        organization: Option<String>,
        redirect_uri: String,
    ) -> Result<SsoStart, LoginError>;

    /// How the account on this device logged in, when it is known.
    fn login_method(&self) -> Option<LoginMethod>;

    /// Why the token store could not say, at open, how the account logged in; reported
    /// as the sync problem until a sync reads the store again.
    fn token_store_problem(&self) -> Option<String> {
        None
    }

    /// Removes the account from this device: its offline copy and its session. The
    /// account is logged out afterwards even when something could not be removed.
    fn logout(&mut self) -> Result<(), VaultError>;
}

impl VaultService {
    /// Records why the keyring was passed over for files when the account's token store
    /// was chosen, if that can be why the account has no session: it was found needing a
    /// login as the agent started, which an empty file store explains as well as a server
    /// that ended the session. An account that found its tokens keeps nothing: the files
    /// hold what it uses, and a login the server wants later is the server's. Until the
    /// next login or logout, [`VaultService::keyring_problem`] says it.
    pub fn note_keyring_problem(&self, problem: Option<String>) {
        let login_wanted = matches!(
            self.state(),
            VaultState::Locked { login_required: true, .. }
                | VaultState::Unlocked { login_required: true, .. }
        );
        *self.keyring_problem.lock().unwrap_or_else(PoisonError::into_inner) =
            problem.filter(|_| login_wanted);
    }

    /// Why the keyring may hold the session this account lacks, if
    /// [`VaultService::note_keyring_problem`] was given a reason and no login or logout
    /// came since.
    #[must_use]
    pub fn keyring_problem(&self) -> Option<String> {
        self.keyring_problem.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn login_turn(&self) -> MutexGuard<'_, ()> {
        self.login_turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The reason of the lock the latest login applied when it came back, because a lock
    /// was asked for while it was on the network; `None` when it applied no lock. Taken
    /// once, by whoever records the login.
    pub fn take_lock_applied_by_login(&self) -> Option<String> {
        self.lock_requests().applied_by_login.take()
    }

    /// Logs in, as [`VaultLogin::start_login`] and [`VaultLogin::finish_login`]. The
    /// account is held only to start and to finish: the key list, the status and
    /// signatures go on while the server answers and the master key is derived. One
    /// login runs at a time; another waits for it.
    pub fn login(
        &self,
        email: &str,
        password: &str,
        code: Option<&LoginCode>,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        let _turn = self.login_turn();
        let (step, lock_requests, trashed_before) = {
            let mut account = self.account();
            let step = logging_in(account.as_mut())
                .and_then(|login| login.start_login(email, password, code, accept_kdf_change));
            (step, self.lock_requests().count, self.trashed().clone())
        };
        self.logged_in(step.map(|step| step()), lock_requests, &trashed_before)
    }

    /// Applies a login back from the network, password or API key, and what it leaves
    /// behind. A lock asked for since `lock_requests` were counted wins: the login is
    /// applied, then the vault locked before anyone sees it unlocked. The items
    /// `trashed_before` the login was sent are listed again when its copy holds them.
    fn logged_in(
        &self,
        fetched: Result<FetchedLogin, LoginError>,
        lock_requests: u64,
        trashed_before: &BTreeSet<String>,
    ) -> Result<(), LoginError> {
        let mut locked_since = false;
        let result = fetched.and_then(|fetched| {
            let mut account = self.account();
            // Noted first: a login that fails late may still have changed the account.
            self.closings().note("a logout or a login");
            let reported = logging_in(account.as_mut())?.finish_login(fetched)?;
            // Another account, or the same one anew: nothing kept from before applies.
            let mut kept = KeptWarnings::default();
            kept.take(reported);
            // Kept under the account, as `lock` clears the change notice: a lock coming
            // in between would otherwise be undone by this login's report.
            *self.kept_warnings() = kept;
            // The copy is the server's, trash included, as after a sync. It may be older than
            // an item trashed since the login was sent, which stays out.
            self.trashed().retain(|id| !trashed_before.contains(id));
            let mut requests = self.lock_requests();
            requests.applied_by_login = None;
            if requests.count != lock_requests {
                // As in `lock`: the login unlocked the account, and this is the last
                // chance to read the custom fields before the lock hides them.
                if account.state().is_unlocked() {
                    *self.certificates.lock().unwrap_or_else(PoisonError::into_inner) =
                        account.ssh_key_certificates();
                }
                account.lock();
                requests.applied_by_login = requests.latest_reason.clone();
                drop(requests);
                self.kept_warnings().locked();
                locked_since = true;
            }
            drop(account);
            Ok(())
        });
        if result.is_ok() {
            self.set_sync_problem(None);
            // The login's tokens are in the store this run uses.
            self.note_keyring_problem(None);
            self.password_proved();
            self.mark_used();
        }
        // A login that fails late may still have changed what the device holds.
        self.announce(VaultChange::Replaced);
        if locked_since {
            self.announce(VaultChange::Locked);
        }
        result
    }

    /// Asks the server to email a login code, as [`VaultLogin::start_login_email`],
    /// without holding the account while the server answers. It waits for a login under
    /// way, whose KDF the hash it sends must be checked against.
    pub fn send_login_email(
        &self,
        email: &str,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        let _turn = self.login_turn();
        let send = logging_in(self.account().as_mut())?.start_login_email(
            email,
            password,
            accept_kdf_change,
        )?;
        send()
    }

    /// Sends an API key, as [`VaultLogin::start_api_key_login`], without holding the
    /// account while the server answers.
    pub fn start_api_key_login(&self, key: ApiKey) -> Result<PendingLogin, LoginError> {
        let _turn = self.login_turn();
        let start = logging_in(self.account().as_mut())?.start_api_key_login(key)?;
        self.downloading(start)
    }

    /// Ends the browser's part of a single sign-on, as [`BrowserSignIn::redeem`].
    pub fn redeem_sign_in(
        &self,
        sign_in: &dyn BrowserSignIn,
        code: &str,
        second_step: Option<&LoginCode>,
    ) -> Result<PendingLogin, LoginError> {
        self.downloading(|| sign_in.redeem(code, second_step))
    }

    /// Runs `download`, noting which items were kept out as trashed before it.
    fn downloading(
        &self,
        download: impl FnOnce() -> Result<PendingLogin, LoginError>,
    ) -> Result<PendingLogin, LoginError> {
        let trashed_before = self.trashed().clone();
        Ok(PendingLogin { trashed_before, ..download()? })
    }

    /// Starts a single sign-on, as [`VaultLogin::start_sso_login`], without holding the
    /// account while the server answers. What it returns ends with
    /// [`VaultService::finish_downloaded_login`].
    pub fn start_sso_login(
        &self,
        organization: Option<String>,
        redirect_uri: String,
    ) -> Result<Box<dyn BrowserSignIn>, LoginError> {
        let _turn = self.login_turn();
        let start =
            logging_in(self.account().as_mut())?.start_sso_login(organization, redirect_uri)?;
        start()
    }

    /// Finishes an API key login or a single sign-on: unlocks what `pending` downloaded with the master
    /// password without the account, then applies it as [`VaultLogin::finish_login`].
    /// After [`LoginError::WrongCredentials`], a wrong master password, `pending` can be
    /// finished again. A lock asked for while the key is derived wins, as for
    /// [`VaultService::login`].
    pub fn finish_downloaded_login(
        &self,
        pending: &PendingLogin,
        password: &str,
        accept_kdf_change: bool,
    ) -> Result<(), LoginError> {
        let _turn = self.login_turn();
        let lock_requests = {
            let _account = self.account();
            self.lock_requests().count
        };
        let fetched = Ok(pending.unlock(password, accept_kdf_change));
        self.logged_in(fetched, lock_requests, &pending.trashed_before)
    }

    /// How the account logged in, as [`VaultLogin::login_method`].
    #[must_use]
    pub fn login_method(&self) -> Option<LoginMethod> {
        self.account().login_capability().and_then(|login| login.login_method())
    }

    /// Removes the account from this device, as [`VaultLogin::logout`].
    pub fn logout(&self) -> Result<(), VaultError> {
        let result = {
            let mut account = self.account();
            self.closings().note("a logout or a login");
            logging_in(account.as_mut())
                .map_err(|error| VaultError::Unavailable(error.to_string()))
                .and_then(|login| login.logout())
        };
        self.certificates.lock().unwrap_or_else(PoisonError::into_inner).clear();
        self.set_sync_problem(None);
        self.note_keyring_problem(None);
        *self.kept_warnings() = KeptWarnings::default();
        self.announce(VaultChange::Replaced);
        result
    }
}

#[cfg(test)]
mod tests;
