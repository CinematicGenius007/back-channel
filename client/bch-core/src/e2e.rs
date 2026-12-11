use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use rand::RngExt;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("invalid key length")]
    KeyLength,
    #[error("ciphertext too short")]
    TooShort,
    #[error("authentication failed")]
    Authentication,
    #[error("invalid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
    #[error("invalid shared secret")]
    SharedSecret,
}
pub fn gen_device_key() -> StaticSecret {
    StaticSecret::random_from_rng(&mut rand::rng())
}
pub fn encode_key(b: &[u8]) -> String {
    STANDARD_NO_PAD.encode(b)
}
pub fn decode_key(s: &str) -> Result<Vec<u8>, Error> {
    Ok(STANDARD_NO_PAD.decode(s)?)
}
pub fn pub_from_priv(p: &StaticSecret) -> String {
    encode_key(PublicKey::from(p).as_bytes())
}
pub fn parse_pub(s: &str) -> Result<PublicKey, Error> {
    Ok(PublicKey::from(
        <[u8; 32]>::try_from(decode_key(s)?).map_err(|_| Error::KeyLength)?,
    ))
}
pub fn parse_priv(s: &str) -> Result<StaticSecret, Error> {
    Ok(StaticSecret::from(
        <[u8; 32]>::try_from(decode_key(s)?).map_err(|_| Error::KeyLength)?,
    ))
}
pub fn aad(ch: &str, epoch: i64) -> Vec<u8> {
    let mut v = ch.as_bytes().to_vec();
    v.extend_from_slice(&(epoch as u64).to_be_bytes());
    v
}
fn crypt(key: &[u8], input: &[u8], ad: &[u8], seal: bool) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; 12];
    let data = if seal {
        rand::rng().fill(&mut nonce);
        input
    } else {
        if input.len() < 12 {
            return Err(Error::TooShort);
        }
        nonce.copy_from_slice(&input[..12]);
        &input[12..]
    };
    let payload = Payload { msg: data, aad: ad };
    // Channel and wrap keys are always 32 bytes (AES-256); anything else is refused.
    let c = Aes256Gcm::new_from_slice(key).map_err(|_| Error::KeyLength)?;
    let result = if seal {
        c.encrypt(&Nonce::from(nonce), payload)
    } else {
        c.decrypt(&Nonce::from(nonce), payload)
    }
    .map_err(|_| Error::Authentication)?;
    if seal {
        let mut out = nonce.to_vec();
        out.extend(result);
        Ok(out)
    } else {
        Ok(result)
    }
}
pub fn gcm_seal(key: &[u8], plaintext: &[u8], ad: &[u8]) -> Result<String, Error> {
    Ok(STANDARD.encode(crypt(key, plaintext, ad, true)?))
}
pub fn gcm_open(key: &[u8], payload: &str, ad: &[u8]) -> Result<Vec<u8>, Error> {
    crypt(key, &STANDARD.decode(payload)?, ad, false)
}
pub fn encrypt_text(key: &[u8], ch: &str, epoch: i64, text: &str) -> Result<String, Error> {
    gcm_seal(key, text.as_bytes(), &aad(ch, epoch))
}
pub fn decrypt_text(key: &[u8], ch: &str, epoch: i64, payload: &str) -> Result<String, Error> {
    Ok(String::from_utf8(gcm_open(key, payload, &aad(ch, epoch))?)?)
}
pub(crate) fn is_sealed(payload: &str) -> bool {
    STANDARD
        .decode(payload)
        .is_ok_and(|bytes| bytes.len() >= 28)
}
/// Seals a file name like text, then swaps '/' for '_'. The hub keeps only what follows
/// the last '/' of an upload name, and standard base64 never contains '_'.
pub fn encrypt_name(key: &[u8], ch: &str, epoch: i64, name: &str) -> Result<String, Error> {
    Ok(encrypt_text(key, ch, epoch, name)?.replace('/', "_"))
}
pub fn decrypt_name(key: &[u8], ch: &str, epoch: i64, payload: &str) -> Result<String, Error> {
    decrypt_text(key, ch, epoch, &payload.replace('_', "/"))
}
pub fn encrypt_file(key: &[u8], ch: &str, epoch: i64, data: &[u8]) -> Result<Vec<u8>, Error> {
    crypt(key, data, &aad(ch, epoch), true)
}
pub fn decrypt_file(key: &[u8], ch: &str, epoch: i64, data: &[u8]) -> Result<Vec<u8>, Error> {
    crypt(key, data, &aad(ch, epoch), false)
}
pub fn derive_wrap_key(shared: &[u8], ch: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(shared);
    h.update(b"backchannel-e2e-wrap:");
    h.update(ch.as_bytes());
    h.finalize().to_vec()
}
fn shared(privkey: &StaticSecret, peer: &str) -> Result<[u8; 32], Error> {
    let s = privkey.diffie_hellman(&parse_pub(peer)?).to_bytes();
    if s == [0; 32] {
        return Err(Error::SharedSecret);
    }
    Ok(s)
}
pub fn wrap_channel_key(
    privkey: &StaticSecret,
    peer: &str,
    ch: &str,
    epoch: i64,
    key: &[u8],
) -> Result<String, Error> {
    gcm_seal(
        &derive_wrap_key(&shared(privkey, peer)?, ch),
        key,
        &aad(ch, epoch),
    )
}
pub fn unwrap_channel_key(
    privkey: &StaticSecret,
    peer: &str,
    ch: &str,
    epoch: i64,
    wrapped: &str,
) -> Result<Vec<u8>, Error> {
    gcm_open(
        &derive_wrap_key(&shared(privkey, peer)?, ch),
        wrapped,
        &aad(ch, epoch),
    )
}
pub fn new_channel_key() -> Vec<u8> {
    let mut k = vec![0; 32];
    rand::rng().fill(k.as_mut_slice());
    k
}
pub fn key_fingerprint(key: &str) -> String {
    match decode_key(key) {
        Ok(b) => {
            let s = hex::encode(&Sha256::digest(b)[..8]);
            format!("{}-{}-{}-{}", &s[..4], &s[4..8], &s[8..12], &s[12..])
        }
        Err(_) => "invalid".into(),
    }
}
