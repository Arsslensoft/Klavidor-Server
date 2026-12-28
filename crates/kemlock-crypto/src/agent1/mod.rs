//! Klavidor Agent Access cryptographic wire formats (`agent1`, `docs/agent-access.md` v2).
//!
//! Built strictly on `kx1` (`ML-KEM-1024 + X25519`), `sig2`/`sig1` (`ML-DSA-87`/`65 + Ed25519`),
//! and `AES-256-GCM` with domain-separated labels and constant-size padded envelopes.

pub mod approver;
pub mod exec;
pub mod pairing;
#[cfg(any(test, feature = "vectors"))]
pub mod vectors;

use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::{
    Error, aead,
    backend::Backend,
    kx1, rand, sealed_box,
    sig::{SigPublicKey, SigSigningKey, SigSuite},
    wire::{Reader, array, lp},
};

/// Current protocol version byte for all `agent1` binary structures.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed padded plaintext size for `AgentRequest` (16 KiB).
pub const REQUEST_BUCKET_SIZE: usize = 16_384;
/// Exact AES-256-GCM ciphertext length of a sealed `AgentRequest` body (`16,384 + 28`).
pub const REQUEST_BODY_CT_LEN: usize = REQUEST_BUCKET_SIZE + aead::OVERHEAD;
/// Exact `kx1` sealed-box length wrapping a 32-byte symmetric key (`1,629 + 32`).
pub const KEY_BOX_LEN: usize = sealed_box::OVERHEAD + 32;

/// Fixed padded plaintext size for `AgentRelease` (32 KiB).
pub const RELEASE_BUCKET_SIZE: usize = 32_768;
/// Exact `kx1` sealed-box length of `AgentRelease` (`32,768 + 1,629`), identical across
/// Approve (Classes A/B/C), Deny, and Deny+Pause.
pub const RELEASE_BOX_LEN: usize = RELEASE_BUCKET_SIZE + sealed_box::OVERHEAD;

/// Fixed padded plaintext size for `AgentNotice` (`Cancel` / `Result` / `HumanRequired`, 16 KiB).
pub const NOTICE_BUCKET_SIZE: usize = 16_384;
/// Exact AES-256-GCM ciphertext length of a sealed `AgentNotice` body (`16,384 + 28`).
pub const NOTICE_BODY_CT_LEN: usize = NOTICE_BUCKET_SIZE + aead::OVERHEAD;

/// Fixed padded plaintext size for `RunnerControl` (`AgentStop` / `LeaseRefresh` / `AgentUnpause`, 8 KiB).
pub const CONTROL_BUCKET_SIZE: usize = 8_192;
/// Exact `kx1` sealed-box length of `RunnerControl` (`8,192 + 1,629`).
pub const CONTROL_BOX_LEN: usize = CONTROL_BUCKET_SIZE + sealed_box::OVERHEAD;

/// Maximum wire size of a `kx1`-sealed `ApproverSetBox` (64 KiB).
pub const MAX_APPROVER_SET_BOX_LEN: usize = 65_536;
/// Maximum wire size of a `kx1`-sealed `CapabilityManifestBox` (128 KiB).
pub const MAX_MANIFEST_BOX_LEN: usize = 131_072;

/// Maximum active enrolled phones per account.
pub const MAX_APPROVERS: usize = 8;
/// Maximum permanent revoked approver tombstones stored in `ApproverSet`.
pub const MAX_TOMBSTONES: usize = 256;
/// Maximum runner-verified `SummaryField` pairs per request.
pub const MAX_SUMMARY_FIELDS: usize = 8;
/// Maximum total serialized bytes of `vec(SummaryField)` per request.
pub const MAX_SUMMARY_BYTES: usize = 960;
/// Maximum UTF-8 byte length of untrusted `agent_reason`.
pub const MAX_REASON_BYTES: usize = 120;
/// Maximum byte length of `action_payload_bytes` inside `AgentRequestBody`.
pub const MAX_ACTION_PAYLOAD_BYTES: usize = 8_000;
/// Maximum byte length of `narrowed_policy_json_utf8` inside `AgentReleaseBody`.
pub const MAX_NARROWED_POLICY_BYTES: usize = 8_192;
/// Maximum byte length of `payload_bytes` inside `AgentReleaseBody`.
pub const MAX_RELEASE_PAYLOAD_BYTES: usize = 19_000;
/// Maximum byte length of `extra_payload_bytes` inside `AgentNoticeBody`.
pub const MAX_NOTICE_EXTRA_BYTES: usize = 4_096;

/// `AES-256-GCM` AAD prefix for `AgentRequest` bodies.
pub const AAD_REQUEST_BODY: &[u8] = b"klavidor/v1/agent-request-body";
/// `AES-256-GCM` AAD prefix for `AgentNotice` bodies.
pub const AAD_NOTICE_BODY: &[u8] = b"klavidor/v1/agent-notice-body";

/// Canonical key-exchange suite wire discriminant (`docs/agent-access.md` §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KxSuite {
    /// `kx1` (`ML-KEM-1024 + X25519`).
    Kx1,
}

impl KxSuite {
    pub const fn to_wire_byte(self) -> u8 {
        match self {
            KxSuite::Kx1 => 0x01,
        }
    }

    pub const fn from_wire_byte(byte: u8) -> Result<KxSuite, Error> {
        match byte {
            0x01 => Ok(KxSuite::Kx1),
            _ => Err(Error::invalid()),
        }
    }
}

/// Pads `payload` into an exact `bucket_size` buffer:
/// `u32be(len(payload)) ‖ payload ‖ zero_bytes(bucket_size - 4 - len(payload))`.
///
/// Fails if `payload` is empty or exceeds `bucket_size - 4`.
pub fn pad(payload: &[u8], bucket_size: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    if bucket_size < 5 || payload.is_empty() || payload.len() > bucket_size - 4 {
        return Err(Error::invalid());
    }
    let len = u32::try_from(payload.len()).map_err(|_| Error::invalid())?;
    let mut out = Zeroizing::new(vec![0u8; bucket_size]);
    out[..4].copy_from_slice(&len.to_be_bytes());
    out[4..4 + payload.len()].copy_from_slice(payload);
    Ok(out)
}

/// Unpads a fixed-size `bucket_size` buffer, verifying in constant time that every trailing
/// padding byte is `0x00`.
pub fn unpad(buf: &[u8], bucket_size: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    if bucket_size < 5 || buf.len() != bucket_size {
        return Err(Error::invalid());
    }
    let n = u32::from_be_bytes(array::<4>(&buf[..4])?) as usize;
    if n == 0 || n > bucket_size - 4 {
        return Err(Error::invalid());
    }
    // Constant-time zero-byte check across all trailing padding bytes.
    let mut non_zero = 0u8;
    for &b in &buf[4 + n..] {
        non_zero |= b;
    }
    if !bool::from(non_zero.ct_eq(&0u8)) {
        return Err(Error::invalid());
    }
    Ok(Zeroizing::new(buf[4..4 + n].to_vec()))
}

/// Appends `u16be(len(x)) ‖ x`.
pub(crate) fn lp16(out: &mut Vec<u8>, x: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(x.len()).map_err(|_| Error::invalid())?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(x);
    Ok(())
}

/// Reads `u16be` from a `Reader`.
pub(crate) fn read_u16(r: &mut Reader<'_>) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(r.array::<2>()?))
}

/// Reads `i64be` from a `Reader`.
pub(crate) fn read_i64(r: &mut Reader<'_>) -> Result<i64, Error> {
    Ok(i64::from_be_bytes(r.array::<8>()?))
}

/// Reads `lp(x)` (`u32be` length prefix) capped at `max_len`.
pub(crate) fn read_lp<'a>(r: &mut Reader<'a>, max_len: usize) -> Result<&'a [u8], Error> {
    let n = usize::try_from(r.u32()?).map_err(|_| Error::invalid())?;
    if n > max_len {
        return Err(Error::invalid());
    }
    r.take(n)
}

/// Reads `lp16(x)` (`u16be` length prefix) capped at `max_len`.
pub(crate) fn read_lp16<'a>(r: &mut Reader<'a>, max_len: usize) -> Result<&'a [u8], Error> {
    let n = usize::from(read_u16(r)?);
    if n > max_len {
        return Err(Error::invalid());
    }
    r.take(n)
}

/// Validates printable UTF-8 with no ASCII control characters and no Unicode BiDi override/isolate
/// control characters (preventing approval-screen spoofing).
pub fn validate_printable_utf8(bytes: &[u8], max_bytes: usize) -> Result<&str, Error> {
    if bytes.len() > max_bytes {
        return Err(Error::invalid());
    }
    let s = core::str::from_utf8(bytes).map_err(|_| Error::invalid())?;
    for ch in s.chars() {
        if ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{200E}'
                    | '\u{200F}'
                    | '\u{061C}'
            )
        {
            return Err(Error::invalid());
        }
    }
    Ok(s)
}

/// Validates an exact `https://host[:port]` origin (optional trailing `/`) with printable ASCII
/// characters only and no userinfo, path segments, query, or fragment.
pub fn validate_server_origin(origin: &str) -> Result<(), Error> {
    let bytes = origin.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(Error::invalid());
    }
    if bytes.iter().any(|&b| b <= 0x20 || b >= 0x7f) {
        return Err(Error::invalid());
    }
    let rest = origin.strip_prefix("https://").ok_or_else(Error::invalid)?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
        || authority.contains('\\')
    {
        return Err(Error::invalid());
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(Error::invalid)?;
        let h = &after_open[..close];
        let rem = &after_open[close + 1..];
        let p = if rem.is_empty() {
            None
        } else {
            Some(rem.strip_prefix(':').ok_or_else(Error::invalid)?)
        };
        (h, p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(Error::invalid());
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return Err(Error::invalid());
    }
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::invalid());
        }
        let parsed: u16 = p.parse().map_err(|_| Error::invalid())?;
        if parsed == 0 {
            return Err(Error::invalid());
        }
    }
    Ok(())
}

pub(crate) fn encode_signed_envelope_in<B: Backend>(
    signing_key: &SigSigningKey,
    context: &str,
    body: &[u8],
) -> Result<Vec<u8>, Error> {
    let suite = signing_key.suite();
    let sig = signing_key.sign_in::<B>(context, body)?;
    let mut out = Vec::with_capacity(1 + 4 + sig.len() + 4 + body.len());
    out.push(suite.to_wire_byte());
    lp(&mut out, &sig)?;
    lp(&mut out, body)?;
    Ok(out)
}

/// Decodes `SignedEnvelope` without verifying the signature yet, returning `(suite, sig, body)`.
pub(crate) fn decode_signed_envelope(bytes: &[u8]) -> Result<(SigSuite, &[u8], &[u8]), Error> {
    let mut r = Reader::new(bytes);
    let suite = SigSuite::from_wire_byte(r.u8()?)?;
    let sig = read_lp(&mut r, suite.signature_len())?;
    if sig.len() != suite.signature_len() {
        return Err(Error::invalid());
    }
    let body = read_lp(&mut r, bytes.len())?;
    r.finish()?;
    Ok((suite, sig, body))
}

pub(crate) fn verify_signed_envelope_in<'a, B: Backend>(
    public_key: &SigPublicKey,
    context: &str,
    envelope: &'a [u8],
) -> Result<(SigSuite, &'a [u8]), Error> {
    let (suite, sig, body) = decode_signed_envelope(envelope)?;
    if suite != public_key.suite() {
        return Err(Error::invalid());
    }
    public_key.verify_in::<B>(context, body, sig)?;
    Ok((suite, body))
}

/// A per-recipient `kx1` sealed symmetric key wrap inside a hybrid-wrapped envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecipientKeyBox {
    pub approver_id: [u8; 16],
    /// Exact `1,661 B` `kx1` sealed box wrapping the 32-byte symmetric key.
    pub key_box: Vec<u8>,
}

/// A single-ciphertext hybrid-wrapped envelope: one AES-256-GCM body plus one `kx1` key wrap per
/// enrolled phone, guaranteeing every phone receives the exact same ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridEnvelope {
    pub body_ct: Vec<u8>,
    pub key_boxes: Vec<RecipientKeyBox>,
}

/// Builds the 96-byte AAD for per-phone symmetric key wraps:
/// `account_id(16) ‖ runner_id(16) ‖ request_id(16) ‖ approver_id(16) ‖ sha256(body_ct)(32)`.
pub(crate) fn hybrid_key_aad(
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    request_id: &[u8; 16],
    approver_id: &[u8; 16],
    body_hash: &[u8; 32],
) -> [u8; 96] {
    let mut aad = [0u8; 96];
    aad[0..16].copy_from_slice(account_id);
    aad[16..32].copy_from_slice(runner_id);
    aad[32..48].copy_from_slice(request_id);
    aad[48..64].copy_from_slice(approver_id);
    aad[64..96].copy_from_slice(body_hash);
    aad
}

pub(crate) fn body_aad(
    prefix: &[u8],
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    request_id: &[u8; 16],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 48);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(account_id);
    aad.extend_from_slice(runner_id);
    aad.extend_from_slice(request_id);
    aad
}

/// Seals a padded plaintext once with AES-256-GCM and wraps the 32-byte key to each recipient.
pub(crate) fn seal_hybrid_in<B: Backend>(
    body_aad_prefix: &[u8],
    key_box_context: &str,
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    request_id: &[u8; 16],
    padded_plaintext: &[u8],
    recipients: &[([u8; 16], &kx1::PublicKey)],
) -> Result<HybridEnvelope, Error> {
    if recipients.is_empty() || recipients.len() > MAX_APPROVERS {
        return Err(Error::invalid());
    }
    let sym_key = Zeroizing::new(rand::try_bytes::<B, 32>()?);
    let aad_body = body_aad(body_aad_prefix, account_id, runner_id, request_id);
    let body_ct = aead::seal::<B>(&sym_key, &aad_body, padded_plaintext)?;
    let body_hash = B::sha256(&body_ct);

    let mut key_boxes = Vec::with_capacity(recipients.len());
    for &(approver_id, pk) in recipients {
        let aad_key = hybrid_key_aad(account_id, runner_id, request_id, &approver_id, &body_hash);
        let key_box = sealed_box::seal_in::<B>(pk, key_box_context, &aad_key, sym_key.as_slice())?;
        key_boxes.push(RecipientKeyBox {
            approver_id,
            key_box,
        });
    }
    Ok(HybridEnvelope { body_ct, key_boxes })
}

/// Opens a hybrid-wrapped envelope for a specific `approver_id` and its `kx1` private key.
#[allow(clippy::too_many_arguments)]
pub(crate) fn open_hybrid_in<B: Backend>(
    body_aad_prefix: &[u8],
    key_box_context: &str,
    expected_body_ct_len: usize,
    account_id: &[u8; 16],
    runner_id: &[u8; 16],
    request_id: &[u8; 16],
    approver_id: &[u8; 16],
    approver_kx_sk: &kx1::PrivateKey,
    body_ct: &[u8],
    key_box: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if body_ct.len() != expected_body_ct_len || key_box.len() != KEY_BOX_LEN {
        return Err(Error::invalid());
    }
    let body_hash = B::sha256(body_ct);
    let aad_key = hybrid_key_aad(account_id, runner_id, request_id, approver_id, &body_hash);
    let sym_key_vec = sealed_box::open_in::<B>(approver_kx_sk, key_box_context, &aad_key, key_box)?;
    let sym_key = Zeroizing::new(array::<32>(&sym_key_vec)?);
    let aad_body = body_aad(body_aad_prefix, account_id, runner_id, request_id);
    aead::open::<B>(&sym_key, &aad_body, body_ct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_round_trips_and_rejects_nonzero_trailing_bytes() {
        for bucket in [
            CONTROL_BUCKET_SIZE,
            REQUEST_BUCKET_SIZE,
            RELEASE_BUCKET_SIZE,
        ] {
            let payload = b"hello agent1";
            let padded = pad(payload, bucket).expect("pad");
            assert_eq!(padded.len(), bucket);
            let unpadded = unpad(&padded, bucket).expect("unpad");
            assert_eq!(unpadded.as_slice(), payload);

            // Any single non-zero trailing padding byte MUST fail.
            let mut bad = padded.to_vec();
            bad[bucket - 1] = 1;
            assert!(unpad(&bad, bucket).is_err());

            let mut bad_mid = padded.to_vec();
            bad_mid[4 + payload.len()] = 0x80;
            assert!(unpad(&bad_mid, bucket).is_err());
        }

        // Empty payload, overflow, and wrong bucket size are rejected.
        assert!(pad(b"", CONTROL_BUCKET_SIZE).is_err());
        assert!(pad(&vec![1u8; CONTROL_BUCKET_SIZE - 3], CONTROL_BUCKET_SIZE).is_err());
        assert!(unpad(&vec![0u8; CONTROL_BUCKET_SIZE - 1], CONTROL_BUCKET_SIZE).is_err());
        assert!(unpad(&vec![0u8; CONTROL_BUCKET_SIZE], CONTROL_BUCKET_SIZE).is_err());
    }

    #[test]
    fn printable_utf8_rejects_control_and_bidi_override_chars() {
        assert!(validate_printable_utf8(b"Publish v2.1.0", 120).is_ok());
        assert!(validate_printable_utf8("hello\nworld".as_bytes(), 120).is_err());
        assert!(validate_printable_utf8("abc\u{202E}def".as_bytes(), 120).is_err());
        assert!(validate_printable_utf8("abc\u{2066}def".as_bytes(), 120).is_err());
        assert!(validate_printable_utf8(&[b'a'; 121], 120).is_err());
        assert!(validate_server_origin("https://klavidor.example").is_ok());
        assert!(validate_server_origin("https://klavidor.example:8443").is_ok());
        assert!(validate_server_origin("https://[::1]:8443").is_ok());
        assert!(validate_server_origin("http://klavidor.example").is_err());
        assert!(validate_server_origin("https://user@klavidor.example").is_err());
        assert!(validate_server_origin("https://klavidor.example/path").is_err());
        assert!(validate_server_origin("https://klavidor.example\n").is_err());
    }

    #[test]
    fn exact_envelope_constants_match_spec_v2() {
        assert_eq!(REQUEST_BODY_CT_LEN, 16_412);
        assert_eq!(KEY_BOX_LEN, 1_661);
        assert_eq!(RELEASE_BOX_LEN, 34_397);
        assert_eq!(NOTICE_BODY_CT_LEN, 16_412);
        assert_eq!(CONTROL_BOX_LEN, 9_821);
    }
}
