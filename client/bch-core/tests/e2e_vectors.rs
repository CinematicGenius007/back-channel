use base64::{Engine, engine::general_purpose::STANDARD};
use bch_core::e2e::*;
use serde_json::Value;

#[test]
fn go_vectors_and_round_trips() {
    let v: Value =
        serde_json::from_str(include_str!("../../../code/testdata/e2e-vectors.json")).unwrap();
    let s = |k: &str| v[k].as_str().unwrap();
    let a = parse_priv(s("a_priv")).unwrap();
    let b = parse_priv(s("b_priv")).unwrap();
    assert_eq!(pub_from_priv(&a), s("a_pub"));
    assert_eq!(pub_from_priv(&b), s("b_pub"));
    assert_eq!(key_fingerprint(s("a_pub")), s("a_fingerprint"));
    let ch = s("channel");
    let epoch = v["epoch"].as_i64().unwrap();
    assert_eq!(hex::encode(aad(ch, epoch)), s("aad_hex"));
    let shared = a.diffie_hellman(&parse_pub(s("b_pub")).unwrap());
    assert_eq!(hex::encode(shared.as_bytes()), s("shared_hex"));
    assert_eq!(
        hex::encode(derive_wrap_key(shared.as_bytes(), ch)),
        s("wrap_key_hex")
    );
    let key = hex::decode(s("channel_key_hex")).unwrap();
    assert_eq!(
        unwrap_channel_key(&b, s("a_pub"), ch, epoch, s("wrapped")).unwrap(),
        key
    );
    assert_eq!(
        decrypt_text(&key, ch, epoch, s("text_sealed")).unwrap(),
        s("text")
    );
    assert!(decrypt_text(&key, ch, epoch + 1, s("text_sealed")).is_err());
    let file = STANDARD.decode(s("file_b64")).unwrap();
    assert_eq!(
        decrypt_file(
            &key,
            ch,
            epoch,
            &STANDARD.decode(s("file_sealed_b64")).unwrap()
        )
        .unwrap(),
        file
    );
    assert_eq!(
        decrypt_text(
            &key,
            ch,
            epoch,
            &encrypt_text(&key, ch, epoch, s("text")).unwrap()
        )
        .unwrap(),
        s("text")
    );
    assert_eq!(
        decrypt_file(
            &key,
            ch,
            epoch,
            &encrypt_file(&key, ch, epoch, &file).unwrap()
        )
        .unwrap(),
        file
    );
    assert_eq!(
        unwrap_channel_key(
            &b,
            s("a_pub"),
            ch,
            epoch,
            &wrap_channel_key(&a, s("b_pub"), ch, epoch, &key).unwrap()
        )
        .unwrap(),
        key
    );
}

#[test]
fn sealed_names_have_no_slash() {
    let key = [7u8; 32];
    let name = "quarterly report (final) — v2.pdf";
    for _ in 0..200 {
        let sealed = bch_core::e2e::encrypt_name(&key, "design", 1, name).unwrap();
        assert!(!sealed.contains('/'), "{sealed}");
        assert_eq!(
            bch_core::e2e::decrypt_name(&key, "design", 1, &sealed).unwrap(),
            name
        );
    }
}
