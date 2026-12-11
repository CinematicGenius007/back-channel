mod common;

use bch_core::{
    conn::{Conn, Error, normalize_fp},
    proto::{Auth, Msg},
};
use common::Hub;

#[tokio::test]
async fn hub_certificate_pin() {
    let hub = Hub::start(&["-tls"]).expect("start TLS hub");
    let pin = hub.fingerprint.as_deref().expect("hub fingerprint");
    for valid_pin in [pin.to_owned(), normalize_fp(pin).to_ascii_lowercase()] {
        let mut conn = Conn::connect(hub.addr(), Some(&valid_pin))
            .await
            .expect("pinned TLS");
        let reply = conn
            .login(&Msg {
                t: "hello".into(),
                v: 3,
                device: "rust-tls".into(),
                auth: Some(Auth {
                    user: "owner".into(),
                    pass: hub.password.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .expect("owner login");
        assert_eq!(reply.t, "ok");
        assert_eq!(reply.role, "owner");
    }
    let mut wrong = normalize_fp(pin);
    wrong.replace_range(..1, if wrong.starts_with('0') { "1" } else { "0" });
    match Conn::connect(hub.addr(), Some(&wrong)).await {
        Err(Error::PinMismatch { want, got }) => {
            assert_eq!(want, wrong);
            assert_eq!(got, pin);
        }
        Err(err) => panic!("expected pin mismatch, got {err}"),
        Ok(_) => panic!("wrong pin was accepted"),
    }
}
