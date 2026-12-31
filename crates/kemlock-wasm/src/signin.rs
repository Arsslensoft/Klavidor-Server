//! The values of the combined sign-in and the move of an account to `opaque2`
//! (docs/opaque2-pq-spec.md, 4.6 to 4.10). The session key and the move key stay here: the page
//! sees only the MACs made with them.
//!
//! A sign-in leaves a handle to its session key. It makes the device MAC and checks the server's
//! identity MAC, and only a proven identity can start a move. A move keeps what it needs of the
//! password and checks by itself that the new record opens the new wrap to the root key the
//! account holds: the last message of its trial sign-in, which the commit needs, is given out only
//! after that.

use kemlock_crypto::{
    hash, kx1, opaque,
    opaque2::{self, ClientLogin2, ClientRegistration2},
    password_wrap, sig2, sign_in,
    sk1::SECRET_KEY_LEN,
    sk2::SECRET_KEY_LEN as SECRET_KEY_V2_LEN,
};
use zeroize::Zeroizing;

use crate::{
    error::Error,
    session::{Session, Slot, Unlocked},
};

/// The session key of a sign-in that finished.
pub(crate) struct SignInKey {
    /// 1 for `opaque1`, 2 for `opaque2`: the identity MAC's label says which.
    protocol: u8,
    key: Zeroizing<[u8; sign_in::SESSION_KEY_LEN]>,
    /// The server's identity key, once its MAC proved it.
    identity: Option<Vec<u8>>,
}

/// An account's move between two of its messages.
pub(crate) struct Move {
    move_key: Zeroizing<[u8; sign_in::MOVE_KEY_LEN]>,
    /// The Argon2id output, which wraps the root key with the export key.
    password_key: Zeroizing<[u8; 32]>,
    /// What OPAQUE takes: the password key, or what it makes with the Secret Key.
    auth_secret: Zeroizing<[u8; 32]>,
    /// The identity key the sign-in proved.
    identity: Vec<u8>,
    step: Step,
}

enum Step {
    Begun,
    Registering {
        email: String,
        epoch: u32,
        server_kx1: kx1::PublicKey,
        state: Box<ClientRegistration2>,
    },
    Trying {
        login: Box<ClientLogin2>,
        account_id: [u8; 16],
        key_version: u32,
        /// The wrap that was sent to the server.
        wrapped: Vec<u8>,
    },
}

/// A finished sign-in: the message for the server, and the handles of the export key and of the
/// session key.
pub(crate) struct SignedIn {
    pub(crate) finalization: Vec<u8>,
    pub(crate) export_key: u32,
    pub(crate) session: u32,
}

/// The new record of a move and what goes with it to the server.
pub(crate) struct MoveRecord {
    pub(crate) upload: Vec<u8>,
    pub(crate) wrapped_root_key: Vec<u8>,
    pub(crate) key_version: u32,
    pub(crate) record_mac: Vec<u8>,
    pub(crate) login_request: Vec<u8>,
}

impl Session {
    /// The last message of a sign-in with either protocol. Consumes `state`; fails when the
    /// password was wrong or the server's answer was a fake one. `secret` is the handle the
    /// sign-in started with.
    pub(crate) fn sign_in_finish(
        &mut self,
        protocol: u8,
        state: u32,
        secret: u32,
        response: &[u8],
    ) -> Result<SignedIn, Error> {
        let mut session_key = Zeroizing::new([0u8; sign_in::SESSION_KEY_LEN]);
        let (finalization, export_key) = match protocol {
            1 => {
                let state = self.take_login(state)?;
                let secret = self.master(secret)?;
                let (finalization, key, export_key) =
                    opaque::client_login_finish(state, secret.as_slice(), response)?;
                if key.len() != session_key.len() {
                    return Err(Error::Invalid);
                }
                session_key.copy_from_slice(&key);
                (finalization, export_key)
            }
            2 => {
                let state = self.take_login2(state)?;
                let secret = self.master(secret)?;
                let (finalization, key, export_key) =
                    opaque2::client_login_finish(state, secret.as_slice(), response)?;
                session_key.copy_from_slice(key.as_slice());
                (finalization.to_vec(), export_key)
            }
            _ => return Err(Error::Invalid),
        };
        let export_key = self.insert(Slot::Export(export_key))?;
        let session = self.insert(Slot::SignIn(SignInKey {
            protocol,
            key: session_key,
            identity: None,
        }))?;
        Ok(SignedIn {
            finalization,
            export_key,
            session,
        })
    }

    #[cfg(all(test, target_arch = "wasm32"))]
    pub(crate) fn insert_sign_in_key(
        &mut self,
        protocol: u8,
        key: [u8; sign_in::SESSION_KEY_LEN],
    ) -> Result<u32, Error> {
        self.insert(Slot::SignIn(SignInKey {
            protocol,
            key: Zeroizing::new(key),
            identity: None,
        }))
    }

    fn sign_in_key(&mut self, handle: u32) -> Result<&mut SignInKey, Error> {
        match self.slots.get_mut(&handle) {
            Some(Slot::SignIn(key)) => Ok(key),
            _ => Err(Error::Invalid),
        }
    }

    /// The finish call's `deviceMac`, for the thumbprint of this device's DPoP key.
    pub(crate) fn sign_in_device_mac(
        &mut self,
        session: u32,
        jkt: &str,
    ) -> Result<Vec<u8>, Error> {
        Ok(sign_in::device_mac(&self.sign_in_key(session)?.key, jkt).to_vec())
    }

    /// Whether the server's `identity.mac` is the one of this sign-in, in constant time. When it
    /// is, `identity_public` is the key a move of this sign-in trusts.
    pub(crate) fn sign_in_identity_ok(
        &mut self,
        session: u32,
        identity_public: &[u8],
        mac: &[u8],
    ) -> Result<bool, Error> {
        let signed_in = self.sign_in_key(session)?;
        let expected = sign_in::identity_mac(signed_in.protocol, &signed_in.key, identity_public)?;
        let ok = hash::ct_eq(&expected, mac);
        if ok {
            signed_in.identity = Some(identity_public.to_vec());
        }
        Ok(ok)
    }

    /// Starts a move from a sign-in whose server proved its identity: makes the move key, copies
    /// the password key and the OPAQUE secret (unlocking consumes them) and drops the session
    /// key. Returns the move's handle.
    pub(crate) fn account_move_begin(
        &mut self,
        session: u32,
        password_key: u32,
        auth_secret: u32,
    ) -> Result<u32, Error> {
        let password_key = self.master(password_key)?;
        let auth_secret = self.master(auth_secret)?;
        let signed_in = self.sign_in_key(session)?;
        let identity = signed_in.identity.clone().ok_or(Error::Invalid)?;
        let move_key = sign_in::move_key(&signed_in.key);
        let handle = self.insert(Slot::Move(Box::new(Move {
            move_key,
            password_key,
            auth_secret,
            identity,
            step: Step::Begun,
        })))?;
        self.slots.remove(&session);
        Ok(handle)
    }

    /// Flips a byte of the wrap a move has sent, as a fault between its two halves would.
    #[cfg(all(test, target_arch = "wasm32"))]
    pub(crate) fn change_sent_wrap(&mut self, handle: u32) {
        match self.slots.get_mut(&handle) {
            Some(Slot::Move(moving)) => match &mut moving.step {
                Step::Trying { wrapped, .. } => wrapped[0] ^= 1,
                _ => panic!("the move is not at its trial"),
            },
            _ => panic!("no such move"),
        }
    }

    /// Takes a move out of the table: a step that fails leaves nothing of it behind.
    fn take_move(&mut self, handle: u32) -> Result<Box<Move>, Error> {
        match self.slots.remove(&handle) {
            Some(Slot::Move(moving)) => Ok(moving),
            Some(other) => {
                self.slots.insert(handle, other);
                Err(Error::Invalid)
            }
            None => Err(Error::Invalid),
        }
    }

    /// The new record's registration request, for the active epoch's key alone when the identity
    /// key the sign-in proved signed it.
    pub(crate) fn account_move_register_start(
        &mut self,
        handle: u32,
        email: &str,
        epoch: u32,
        server_kx1_public: &[u8],
        server_kx1_sig: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let mut moving = self.take_move(handle)?;
        if !matches!(moving.step, Step::Begun) {
            return Err(Error::Invalid);
        }
        let server_kx1 = kx1::PublicKey::from_bytes(server_kx1_public)?;
        let identity = sig2::PublicKey::from_bytes(&moving.identity)?;
        opaque2::verify_server_kx1_public(epoch, &server_kx1, server_kx1_sig, &identity)?;
        let (state, request) = opaque2::client_registration_start(
            moving.auth_secret.as_slice(),
            &opaque::credential_id(email),
            epoch,
            &server_kx1,
        )?;
        moving.step = Step::Registering {
            email: email.to_owned(),
            epoch,
            server_kx1,
            state: Box::new(state),
        };
        self.slots.insert(handle, Slot::Move(moving));
        Ok(request)
    }

    /// Finishes the new record, wraps the root key of the open account `account_id` under its
    /// export key, MACs both and makes the trial sign-in's first message.
    pub(crate) fn account_move_record(
        &mut self,
        handle: u32,
        response: &[u8],
        account_id: &[u8; 16],
    ) -> Result<MoveRecord, Error> {
        let moving = self.take_move(handle)?;
        let Move {
            move_key,
            password_key,
            auth_secret,
            identity,
            step:
                Step::Registering {
                    email,
                    epoch,
                    server_kx1,
                    state,
                },
        } = *moving
        else {
            return Err(Error::Invalid);
        };
        let unlocked = self.unlocked()?;
        if unlocked.account_id != *account_id {
            return Err(Error::Invalid);
        }
        let (upload, export_key) =
            opaque2::client_registration_finish(*state, auth_secret.as_slice(), response)?;
        let wrapped = wrap_root(unlocked, &password_key, &export_key)?;
        let key_version = unlocked.key_version;
        let record_mac =
            sign_in::record_mac(&move_key, epoch, key_version, &upload, &wrapped)?.to_vec();
        let (login, login_request) = opaque2::client_login_start(
            auth_secret.as_slice(),
            &opaque::credential_id(&email),
            epoch,
            &server_kx1,
        )?;
        self.slots.insert(
            handle,
            Slot::Move(Box::new(Move {
                move_key,
                password_key,
                auth_secret,
                identity,
                step: Step::Trying {
                    login: Box::new(login),
                    account_id: *account_id,
                    key_version,
                    wrapped: wrapped.clone(),
                },
            })),
        );
        Ok(MoveRecord {
            upload,
            wrapped_root_key: wrapped,
            key_version,
            record_mac,
            login_request,
        })
    }

    /// Finishes the trial sign-in and opens the wrap that was sent with its export key. The
    /// message the commit needs is returned only when that gives the root key the account holds.
    /// Nothing of the move is left, whatever happens.
    pub(crate) fn account_move_trial(
        &mut self,
        handle: u32,
        login_response: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let moving = self.take_move(handle)?;
        let Move {
            password_key,
            auth_secret,
            step:
                Step::Trying {
                    login,
                    account_id,
                    key_version,
                    wrapped,
                },
            ..
        } = *moving
        else {
            return Err(Error::Invalid);
        };
        let (finalization, session_key, export_key) =
            opaque2::client_login_finish(*login, auth_secret.as_slice(), login_response)?;
        drop(session_key);
        let unlocked = self.unlocked()?;
        if unlocked.account_id != account_id || unlocked.key_version != key_version {
            return Err(Error::Invalid);
        }
        let opened = open_wrap(unlocked, &password_key, &export_key, &wrapped)?;
        if !hash::ct_eq(opened.as_bytes(), unlocked.root.as_bytes()) {
            return Err(Error::Invalid);
        }
        Ok(finalization.to_vec())
    }
}

/// The wrap of the open account's root key, in the format the account has now.
fn wrap_root(
    unlocked: &Unlocked,
    password_key: &[u8; 32],
    export_key: &[u8; 64],
) -> Result<Vec<u8>, Error> {
    let (root, id, version) = (&unlocked.root, &unlocked.account_id, unlocked.key_version);
    let wrapped = match unlocked.secret_key.as_ref().map(|key| key.as_slice()) {
        None => password_wrap::seal(password_key, export_key, root, id, version)?,
        Some(key) if key.len() == SECRET_KEY_V2_LEN => {
            let key = <&[u8; SECRET_KEY_V2_LEN]>::try_from(key).map_err(|_| Error::Invalid)?;
            password_wrap::seal_v3(password_key, key, export_key, root, id, version)?
        }
        Some(key) => {
            let key = <&[u8; SECRET_KEY_LEN]>::try_from(key).map_err(|_| Error::Invalid)?;
            password_wrap::seal_v2(password_key, key, export_key, root, id, version)?
        }
    };
    Ok(wrapped)
}

/// Opens a wrap made by [`wrap_root`].
fn open_wrap(
    unlocked: &Unlocked,
    password_key: &[u8; 32],
    export_key: &[u8; 64],
    wrapped: &[u8],
) -> Result<kemlock_crypto::keys::RootKey, Error> {
    let (id, version) = (&unlocked.account_id, unlocked.key_version);
    let root = match unlocked.secret_key.as_ref().map(|key| key.as_slice()) {
        None => password_wrap::open(password_key, export_key, wrapped, id, version)?,
        Some(key) if key.len() == SECRET_KEY_V2_LEN => {
            let key = <&[u8; SECRET_KEY_V2_LEN]>::try_from(key).map_err(|_| Error::Invalid)?;
            password_wrap::open_v3(password_key, key, export_key, wrapped, id, version)?
        }
        Some(key) => {
            let key = <&[u8; SECRET_KEY_LEN]>::try_from(key).map_err(|_| Error::Invalid)?;
            password_wrap::open_v2(password_key, key, export_key, wrapped, id, version)?
        }
    };
    Ok(root)
}
