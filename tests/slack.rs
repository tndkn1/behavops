//! 127.0.0.1 の偽の Slack に送り、応答ごとの振る舞いを確かめる。外へは接続しない

use behavops::notify::{Outcome, send};
use std::io::{Read, Write};
use std::net::TcpListener;

/// 1 回だけ応答するサーバー。届いた要求を返す
fn serve(response: &'static str) -> (String, std::thread::JoinHandle<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://127.0.0.1:{}/services/SECRETPART", l.local_addr().unwrap().port());
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut got = String::new();
        let mut buf = [0; 4096];
        while !got.contains("{\"text\":\"x\"}") {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "本文が届く前に切れた: {got}");
            got += std::str::from_utf8(&buf[..n]).unwrap();
        }
        s.write_all(response.as_bytes()).unwrap();
        got
    });
    (url, h)
}

fn go(response: &'static str) -> (Outcome, String) {
    let (url, h) = serve(response);
    let o = send(&url, "{\"text\":\"x\"}");
    (o, h.join().unwrap())
}

#[test]
fn outcomes() {
    let (o, req) = go("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    assert_eq!(o, Outcome::Sent);
    assert!(req.starts_with("POST /services/SECRETPART"));

    let (o, _) = go("HTTP/1.1 429 Too Many\r\nRetry-After: 7\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert!(matches!(o, Outcome::Retry(_, Some(7))), "{o:?}");
    let (o, _) = go("HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert!(matches!(o, Outcome::Retry(_, None)), "{o:?}");

    // URL が無効になったときは、送り直しを続けない
    let (o, _) = go("HTTP/1.1 403 Forbidden\r\nContent-Length: 13\r\nConnection: close\r\n\r\ninvalid_token");
    assert!(matches!(&o, Outcome::Rejected(m) if m.contains("invalid_token") && !m.contains("SECRETPART")), "{o:?}");
    // 検出の内容を、知らない宛先に転送しない
    let (o, _) =
        go("HTTP/1.1 307 T\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    assert!(matches!(o, Outcome::Rejected(_)), "{o:?}");
}
