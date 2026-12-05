//! A response never hands back a credential the gate put on its request, in any form the gate
//! placed it (`creds::apply`): not in a websocket handshake's headers, not in a body however its
//! frames split it (a JSON one with the echo taken out, escaped or not; any other refused, at
//! most `HOLD_FROM - 1` bytes of the credential reaching the client first), not in trailers.
//! The cases come from a seeded generator, so every run tries the same ones.

use http::Request;
use luoto_shared::creds::{Injection, Placement};

use super::*;

/// xorshift64*: the same cases every run.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub(crate) fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
}

const SECRETS: [&str; 3] = [
    "ghp_secrettoken123",
    "s3cr+t/tok=en",
    "sk-ant-api03-AbC_dEf-123",
];

/// What the gate puts in `placed` for `secret`, under each placement it has.
fn placed(secret: &str) -> Vec<Vec<String>> {
    let placements = [
        Placement::Header {
            name: "authorization".into(),
            format: "Bearer {secret}".into(),
        },
        Placement::Header {
            name: "x-api-key".into(),
            format: "{secret}".into(),
        },
        Placement::Basic {
            username: "dev".into(),
        },
        Placement::Query {
            param: "key".into(),
        },
    ];
    placements
        .into_iter()
        .map(|place| {
            let mut parts = Request::get("https://h/p?a=1")
                .body(())
                .unwrap()
                .into_parts()
                .0;
            let inj = Injection {
                binding: "b".into(),
                host: "h".into(),
                paths: vec![],
                port: None,
                methods: vec![],
                place,
                ignore_case: false,
            };
            let forms = crate::creds::apply(&mut parts, &inj, secret).unwrap();
            forms.iter().map(|f| f.to_string()).collect()
        })
        .collect()
}

/// Where the first of `forms` starts in `b`.
fn first(forms: &[String], b: &[u8]) -> Option<usize> {
    forms
        .iter()
        .filter_map(|f| b.windows(f.len()).position(|w| w == f.as_bytes()))
        .min()
}

/// Text with near misses: starts of the forms, cut short.
fn filler(rng: &mut Rng, forms: &[String], len: usize) -> String {
    let mut s = String::new();
    while s.len() < len {
        if rng.below(6) == 0 {
            let f = rng.pick(forms);
            s.push_str(&f[..1 + rng.below(f.len() - 1)]);
        } else {
            s.push(char::from(b'a' + rng.below(26) as u8));
        }
    }
    s
}

/// `body` in frames of random sizes, then `trailer` as trailers.
fn frames(rng: &mut Rng, body: &[u8], trailer: Option<&str>) -> Body {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let most = if rng.below(2) == 0 { 8 } else { 96 };
        let n = (1 + rng.below(most)).min(rest.len());
        out.push(Frame::data(Bytes::copy_from_slice(&rest[..n])));
        rest = &rest[n..];
    }
    if let Some(t) = trailer {
        let mut h = HeaderMap::new();
        h.insert("x-echo", HeaderValue::from_str(t).unwrap());
        out.push(Frame::trailers(h));
    }
    queued(out)
}

/// What reaches the client: the data, and whether the response was refused or cut off.
async fn delivered(content_type: &'static str, body: Body, placed: &[String]) -> (Vec<u8>, bool) {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    let Ok(mut body) = screen(&mut headers, body, placed).await else {
        return (Vec::new(), true);
    };
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(f) => {
                if let Ok(d) = f.into_data() {
                    out.extend_from_slice(&d);
                }
            }
            Err(_) => return (out, true),
        }
    }
    (out, false)
}

#[tokio::test]
async fn a_streamed_response_never_hands_back_a_placed_credential() {
    let mut rng = Rng(0x6c75_6f74_6f5f_6761);
    for case in 0..256 {
        let secret = *rng.pick(&SECRETS);
        let forms = rng.pick(&placed(secret)).clone();
        let len = rng.below(400);
        let mut body = filler(&mut rng, &forms, len);
        if rng.below(2) == 0 {
            let at = rng.below(body.len() + 1);
            body.insert_str(at, rng.pick(&forms));
        }
        let trailer = match rng.below(4) {
            0 => Some(format!("x {}", rng.pick(&forms))),
            1 => Some("done".to_string()),
            _ => None,
        };
        let chunks = frames(&mut rng, body.as_bytes(), trailer.as_deref());
        let (out, cut) = delivered("application/octet-stream", chunks, &forms).await;
        assert!(first(&forms, &out).is_none(), "case {case}: {body:?}");
        match first(&forms, body.as_bytes()) {
            Some(at) => {
                assert!(cut, "case {case}: {body:?}");
                assert!(out.len() < at + HOLD_FROM, "case {case}: {body:?}");
            }
            None => {
                // Trailers that carry it cut the stream, a start held back at its end with it.
                let carried = trailer.is_some_and(|t| first(&forms, t.as_bytes()).is_some());
                assert_eq!(cut, carried, "case {case}: {body:?}");
                if carried {
                    assert!(body.as_bytes().starts_with(&out), "case {case}");
                } else {
                    assert_eq!(out, body.as_bytes(), "case {case}");
                }
            }
        }
    }
}

#[tokio::test]
async fn a_json_response_never_hands_back_a_placed_credential() {
    let mut rng = Rng(0x6a73_6f6e_5f65_6368);
    for case in 0..256 {
        let secret = *rng.pick(&SECRETS);
        let forms = rng.pick(&placed(secret)).clone();
        let echo = rng.below(3);
        let value = |rng: &mut Rng| match echo {
            0 => filler(rng, &forms, 12),
            1 => format!("token {}", rng.pick(&forms)),
            // As a JSON encoder that escapes `/` writes it.
            _ => rng.pick(&forms).replace('/', "\\/"),
        };
        let len = rng.below(60);
        let doc = format!(
            r#"{{"a":"{}","header":{{"Authorization":"{}","Accept":"x"}},"list":["{}","ok"]}}"#,
            filler(&mut rng, &forms, len),
            value(&mut rng),
            value(&mut rng),
        );
        let chunks = frames(&mut rng, doc.as_bytes(), None);
        let (out, cut) = delivered("application/json", chunks, &forms).await;
        let decoded: serde_json::Value = serde_json::from_slice(&out).unwrap_or_default();
        let text = decoded.to_string();
        assert!(first(&forms, &out).is_none(), "case {case}: {doc}");
        assert!(
            first(&forms, text.as_bytes()).is_none(),
            "case {case}: {doc}"
        );
        if echo == 0 {
            assert_eq!(out, doc.as_bytes(), "case {case}");
        } else {
            assert!(
                !cut,
                "case {case}: the echo is taken out, the rest kept: {doc}"
            );
            assert_eq!(decoded["header"]["Accept"], "x", "case {case}");
        }
    }
}

#[test]
fn a_websocket_handshake_never_hands_back_a_placed_credential() {
    for secret in SECRETS {
        for forms in placed(secret) {
            for f in &forms {
                for value in [
                    f.clone(),
                    format!("Bearer {f}"),
                    format!("/ws?key={f}&v=1"),
                    format!("{f}; Path=/"),
                ] {
                    let mut h = HeaderMap::new();
                    h.insert("upgrade", HeaderValue::from_static("websocket"));
                    h.insert(
                        "sec-websocket-protocol",
                        HeaderValue::from_str(&value).unwrap(),
                    );
                    assert!(headers_carry(&h, &forms), "{value}");
                }
            }
            let mut h = HeaderMap::new();
            h.insert("upgrade", HeaderValue::from_static("websocket"));
            h.insert(
                "sec-websocket-accept",
                HeaderValue::from_static("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            );
            assert!(!headers_carry(&h, &forms));
        }
    }
}
