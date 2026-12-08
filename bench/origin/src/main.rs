//! The bench origin: GET of any path answers one shared in-memory body of SIZE bytes, honours a bytes=a-b or a- Range,
//! and waits LATENCY ms before the head. Arguments: port size_bytes latency_ms [cert.pem key.pem]. With TLS it offers
//! h2 and http/1.1.
use bytes::Bytes;
use http_body_util::Full;
use hyper::{body::Incoming, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use std::sync::Arc;

fn answer(req: &Request<Incoming>, body: &Bytes) -> Response<Full<Bytes>> {
    let size = body.len() as u64;
    let range = req.headers().get("range").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("bytes="));
    if let Some((a, b)) = range.and_then(|r| r.split_once('-')) {
        let start: u64 = a.parse().unwrap_or(0);
        let end: u64 = if b.is_empty() { size - 1 } else { b.parse::<u64>().unwrap_or(size - 1).min(size - 1) };
        if start > end {
            return Response::builder().status(416).header("content-range", format!("bytes */{size}")).body(Full::new(Bytes::new())).unwrap();
        }
        return Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header("content-range", format!("bytes {start}-{end}/{size}"))
            .header("accept-ranges", "bytes")
            .body(Full::new(body.slice(start as usize..=end as usize)))
            .unwrap();
    }
    Response::builder().header("accept-ranges", "bytes").body(Full::new(body.clone())).unwrap()
}

#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let port: u16 = a[1].parse().unwrap();
    let size: usize = a[2].parse().unwrap();
    let latency: u64 = a[3].parse().unwrap();
    let body = Bytes::from((0..size).map(|i| (i * 31 % 251) as u8).collect::<Vec<u8>>());
    let tls = a.get(4).map(|cert| {
        let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(cert).unwrap())).collect::<Result<Vec<_>, _>>().unwrap();
        let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(&a[5]).unwrap())).unwrap().unwrap();
        let mut cfg = tokio_rustls::rustls::ServerConfig::builder().with_no_client_auth().with_single_cert(certs, key).unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap_or_else(|e| {
        eprintln!("cannot listen on 127.0.0.1:{port}: {e}");
        std::process::exit(1)
    });
    eprintln!("origin on {port} size {size} latency {latency}ms tls {}", tls.is_some());
    loop {
        let (sock, _) = listener.accept().await.unwrap();
        sock.set_nodelay(true).ok();
        let (body, tls) = (body.clone(), tls.clone());
        tokio::spawn(async move {
            let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                let body = body.clone();
                async move {
                    if latency > 0 { tokio::time::sleep(std::time::Duration::from_millis(latency)).await; }
                    Ok::<_, std::convert::Infallible>(answer(&req, &body))
                }
            });
            let mut b = Builder::new(TokioExecutor::new());
            b.http2().initial_stream_window_size(6 << 20).initial_connection_window_size(15 << 20).max_frame_size(1 << 20);
            match tls {
                Some(acc) => { if let Ok(s) = acc.accept(sock).await { let _ = b.serve_connection(TokioIo::new(s), svc).await; } }
                None => { let _ = b.serve_connection(TokioIo::new(sock), svc).await; }
            }
        });
    }
}
