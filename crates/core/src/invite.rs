//! Invite codes: a one-time ticket to become someone's contact.
//!
//! Format: `sealtor4:` + base64url(postcard(Invite)).
//!
//! An invite carries the issuer's signed [`DeviceBundle`] (so the recipient can
//! open an encrypted session right away), the account's signed device list, a
//! random one-time token, and routes.
//! The issuer accepts a contact request from an unknown device only if it
//! presents an unexpired, unused token — so a leaked old invite is useless once
//! redeemed, and nobody can contact you with just your public keys.
//!
//! The onion address is left out whenever the issuer has a relay mailbox: it is
//! sent later, encrypted, to accepted contacts only.
//!
//! A *link code* (`sealtor-link1:`) is the same idea for joining one's own
//! account: shown by a new device, entered on the primary device.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sealtor_crypto::{DeviceBundle, DeviceList};
use sealtor_proto::Routes;
use sealtor_storage::{ContactDevice, ContactMailbox};
use serde::{Deserialize, Serialize};

const PREFIX: &str = "sealtor4:";
const LINK_PREFIX: &str = "sealtor-link1:";

/// Invites stop working after this long.
pub const INVITE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub bundle: DeviceBundle,
    pub list: DeviceList,
    pub token: [u8; 16],
    /// Always version 0: any routes update sent later over the encrypted
    /// channel supersedes it.
    pub routes: Routes,
}

#[derive(Debug, thiserror::Error)]
pub enum InviteError {
    #[error("not a sealtor invite (or from an older version)")]
    BadPrefix,
    #[error("malformed invite")]
    Malformed,
    #[error("invite signature invalid")]
    BadSignature,
}

/// Shown by a device that wants to join an account; entered on the primary device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRequest {
    /// The new device's bundle (cert from its own throwaway account).
    pub bundle: DeviceBundle,
    pub token: [u8; 16],
    pub routes: Routes,
}

/// Link codes stop working after this long.
pub const LINK_TTL_MS: u64 = 10 * 60 * 1000;

pub(crate) fn encode_b64<T: Serialize>(prefix: &str, v: &T) -> String {
    let bytes = postcard::to_stdvec(v).expect("serialization cannot fail");
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) fn decode_b64<T: serde::de::DeserializeOwned>(prefix: &str, s: &str) -> Result<T, InviteError> {
    let body = s.trim().strip_prefix(prefix).ok_or(InviteError::BadPrefix)?;
    let bytes = URL_SAFE_NO_PAD.decode(body).map_err(|_| InviteError::Malformed)?;
    postcard::from_bytes(&bytes).map_err(|_| InviteError::Malformed)
}

impl LinkRequest {
    pub fn encode(&self) -> String {
        encode_b64(LINK_PREFIX, self)
    }

    pub fn decode(s: &str) -> Result<Self, InviteError> {
        let req: Self = decode_b64(LINK_PREFIX, s)?;
        req.bundle.verify().map_err(|_| InviteError::BadSignature)?;
        Ok(req)
    }
}

/// `list` is a valid device list of `bundle`'s account that includes it.
pub(crate) fn list_covers(list: &DeviceList, bundle: &DeviceBundle) -> bool {
    list.verify().is_ok() && list.account_pub == bundle.cert.account_pub && list.contains(&bundle.cert.device_pub)
}

pub(crate) fn mailboxes_of(routes: &Routes) -> Vec<ContactMailbox> {
    routes
        .mailboxes
        .iter()
        .map(|(relay_address, mailbox_id)| ContactMailbox {
            relay_address: relay_address.clone(),
            mailbox_id: *mailbox_id,
        })
        .collect()
}

/// Contact-device record for a (verified) bundle reachable via `routes`.
pub(crate) fn contact_device(
    bundle: &DeviceBundle,
    routes: &Routes,
    intro_token: Option<[u8; 16]>,
) -> Result<ContactDevice, crate::CoreError> {
    Ok(ContactDevice {
        device_id: bundle.cert.device_id()?,
        device_cert: bundle.cert.to_bytes()?,
        address: routes.address.clone(),
        mailboxes: mailboxes_of(routes),
        routes_version: routes.version,
        olm_identity: Some(bundle.olm_identity),
        olm_fallback: Some(bundle.olm_fallback),
        intro_token,
        bundle: Some(bundle.to_bytes()?),
        send_intro: false,
    })
}

impl Invite {
    pub fn encode(&self) -> String {
        encode_b64(PREFIX, self)
    }

    pub fn decode(s: &str) -> Result<Self, InviteError> {
        let inv: Invite = decode_b64(PREFIX, s)?;
        inv.bundle.verify().map_err(|_| InviteError::BadSignature)?;
        if !list_covers(&inv.list, &inv.bundle) {
            return Err(InviteError::BadSignature);
        }
        Ok(inv)
    }
}
