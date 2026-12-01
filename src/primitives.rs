use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{fs::File, io::Read, path::PathBuf};
use zeroize::Zeroizing;

const MAX_KEY_BYTES: usize = 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    key_file: Option<PathBuf>,
}

pub(crate) struct Primitives {
    key: Option<hmac::Key>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verification<'a> {
    message: &'a str,
    tag: &'a str,
}

impl Primitives {
    pub(crate) fn new(settings: Settings) -> Result<Self, ()> {
        let key = settings
            .key_file
            .map(|path| {
                let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_KEY_BYTES + 1));
                File::open(path)
                    .map_err(|_| ())?
                    .take((MAX_KEY_BYTES + 1) as u64)
                    .read_to_end(&mut bytes)
                    .map_err(|_| ())?;
                if !(16..=MAX_KEY_BYTES).contains(&bytes.len()) {
                    return Err(());
                }
                Ok(hmac::Key::new(hmac::HMAC_SHA256, &bytes))
            })
            .transpose()?;
        Ok(Self { key })
    }

    pub(crate) fn execute(&self, action: &str, input: &Value) -> Option<Value> {
        match action {
            "crypto.sha256" => {
                let message = input.as_str()?;
                Some(json!(hex::encode(digest::digest(
                    &digest::SHA256,
                    message.as_bytes()
                ))))
            }
            "crypto.random_token" => {
                let count = input
                    .as_f64()
                    .filter(|count| (16.0..=256.0).contains(count) && count.fract() == 0.0)?;
                let mut bytes = Zeroizing::new(vec![0; count as usize]);
                SystemRandom::new().fill(&mut bytes).ok()?;
                Some(json!(URL_SAFE_NO_PAD.encode(&bytes[..])))
            }
            "crypto.hmac_sha256" => {
                let key = self.key.as_ref()?;
                let message = input.as_str()?;
                Some(json!(hex::encode(hmac::sign(key, message.as_bytes()))))
            }
            "crypto.verify_hmac_sha256" => {
                let key = self.key.as_ref()?;
                let Verification { message, tag } = Verification::deserialize(input).ok()?;
                let mut bytes = [0; 32];
                let valid = hex::decode_to_slice(tag, &mut bytes).is_ok()
                    && hmac::verify(key, message.as_bytes(), &bytes).is_ok();
                Some(json!(valid))
            }
            _ => None,
        }
    }
}
