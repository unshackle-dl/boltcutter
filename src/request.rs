//! One request: its headers and cookies, the redirects of a prepared segment with their netrc logins, the check of the
//! server key and the verdict of the response hooks; and what every request of a job shares.

use crate::job::{emit, lock, Fail, Flag, Grants, Segment, Tuning};
use crate::merge::Merger;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use wreq::header::HeaderMap;

impl Fail {
    /// A send that got no response: a failed proxy, its handshake included, names the proxy as requests' ProxyError
    /// does; any other failed handshake is TLS, as requests raises SSLError for it; an outage is a refused or
    /// unreachable connection or a failed lookup, never a timeout.
    pub fn send(e: wreq::Error) -> Self {
        if e.is_proxy_connect() {
            return Fail::io(format!("connection through the proxy failed: {}", reason(&e)));
        }
        // a failed handshake comes as a connect error with the BoringSSL error below it
        let handshake = || {
            std::iter::successors(std::error::Error::source(&e), |s| s.source())
                .any(|s| s.downcast_ref::<btls::ssl::Error>().is_some_and(|ssl| ssl.io_error().is_none()))
        };
        if e.is_tls() || handshake() {
            let host = e.uri().and_then(|u| u.host()).unwrap_or_default();
            return Fail::tls(format!("TLS handshake with {host} failed: {}", reason(&e)));
        }
        let outage = (e.is_connect() || e.is_connection_reset()) && !e.is_timeout();
        Fail { message: reason(&e), kind: if outage { "outage" } else { "io" }, ..Default::default() }
    }

    pub fn tls(message: impl Into<String>) -> Self {
        Fail { message: message.into(), kind: "tls", ..Default::default() }
    }
}

/// The innermost error text, without the URL (it can carry signed tokens).
pub fn reason(e: &(dyn std::error::Error + 'static)) -> String {
    let mut inner: &(dyn std::error::Error + 'static) = e;
    while let Some(s) = inner.source() {
        inner = s;
    }
    inner.to_string()
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

pub fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    headers.push((name.to_string(), value));
}

/// A leaf certificate as DER and the verdict of weak_key() on its chain.
pub type Checked = Option<(Vec<u8>, Option<String>)>;

/// The client of one TLS setting, and the OpenSSL security level that Python would hold the server certificates to.
#[derive(Clone)]
pub struct Route {
    pub http: wreq::Client,
    pub level: u8,
    /// The last leaf certificate weak_key() checked, and its verdict: a pooled connection repeats it on each response.
    pub checked: Arc<Mutex<Checked>>,
}

/// The clients of one worker: routes[0] for a URL with no SSLCiphers adapter, routes[i + 1] for the job cipher i.
#[derive(Clone)]
pub struct Client {
    pub routes: Vec<Route>,
}

pub struct Ctx {
    pub tuning: Tuning,
    /// Set by the end of stdin, a failed segment of the batch or a lost stdout.
    pub cancel: Flag,
    /// The body bytes written in this job, for the rate events.
    pub bytes: AtomicU64,
    pub segmented: bool,
    pub headers: Vec<(String, String)>,
    pub grants: Option<Grants>,
    /// Only the cookies that the responses of this batch set, as the cookie jar of a requests session keeps them.
    pub set: wreq::cookie::Jar,
    /// The jar of the clients: the cookies of the HTTP session and those the responses set.
    pub jar: std::sync::Arc<wreq::cookie::Jar>,
    /// The cookies of the HTTP session with no domain, which a requests session sends to every host.
    pub anywhere: Option<String>,
    /// The segments are requests a requests session prepared; see Job::prepared.
    pub prepared: bool,
    pub max_redirects: usize,
    /// The mount prefixes of the requests session in the order get_adapter tries them, each with the index of its job
    /// cipher; a prefix with no index is a plain HTTPAdapter.
    pub mounts: Vec<(String, Option<usize>)>,
    /// Failures with no progress since the adaptive worker count last read them.
    pub errors: AtomicU32,
    /// The 429 answers among those failures.
    pub limited: AtomicU32,
    /// A file failed twice in a row with no progress since the fan-out last read this.
    pub repeated: AtomicBool,
    /// The most connections a batch may hold, and its share of the run budget above its workers, which a line on stdin
    /// changes while it runs.
    pub ceiling: usize,
    pub extra: Arc<AtomicUsize>,
    /// A response of this job came over HTTP/1, so each request in flight holds a connection of its own.
    pub h1: AtomicBool,
    /// The host of the first response.
    pub host: OnceLock<String>,
    /// The segments come from more than one host, by their URLs or after a redirect, or go through several proxies.
    pub spread: AtomicBool,
    /// The response heads that wait for the verdict of the response hooks, for a requests session that has any.
    pub heads: Option<Heads>,
    /// See Job::netrc.
    pub netrc: HashMap<String, String>,
    /// The merge of a segmented job, which takes each segment as it finishes.
    pub merge: Option<Arc<Merger>>,
}

impl Ctx {
    /// The route of a URL, as requests' get_adapter picks the adapter: the first prefix the URL starts with.
    pub fn route(&self, url: &str) -> usize {
        let starts = |prefix: &str| url.get(..prefix.len()).is_some_and(|head| head.eq_ignore_ascii_case(prefix));
        self.mounts.iter().find(|(prefix, _)| starts(prefix)).and_then(|m| m.1).map_or(0, |i| i + 1)
    }
}

/// The most bytes of an error body that a head event carries: requests reads the whole body, and error pages are small.
const HOOK_BODY: usize = 1 << 20;

/// The responses of a job whose requests session has response hooks. Python runs the hooks on the head event of each
/// response, each redirect hop included, and a verdict line on stdin answers it.
#[derive(Default)]
pub struct Heads {
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<Answer>>>,
}

/// A verdict on a head, and the Retry-After seconds of the response that a raising hook carries.
type Answer = (String, Option<f64>);

impl Heads {
    /// Hands the verdict on head n, and the Retry-After seconds of the response that a raising hook carries, to it.
    pub fn answer(&self, n: u64, verdict: String, retry_after: Option<f64>) {
        if let Some(tx) = lock(&self.waiting).remove(&n) {
            let _ = tx.send((verdict, retry_after));
        }
    }

    /// Sends the request and the head of resp, with the body of an error status, and waits for the verdict: go, retry
    /// when a hook raised, or stop when the hooks need what boltcutter cannot give. A failed response closes its
    /// connection.
    async fn ask(
        &self,
        index: usize,
        url: &str,
        sent: &[(&str, &str)],
        resp: &mut wreq::Response,
        read_timeout: Duration,
    ) -> Result<(), Fail> {
        let status = resp.status().as_u16();
        let body = if status >= 400 { error_body(resp, read_timeout).await? } else { None };
        // Latin-1, as http.client reads header values: each byte is one char, so Python gets the bytes back
        let latin1 = |b: &[u8]| b.iter().map(|&c| char::from(c)).collect::<String>();
        let headers: Vec<(&str, String)> =
            resp.headers().iter().map(|(k, v)| (k.as_str(), latin1(v.as_bytes()))).collect();
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = tokio::sync::oneshot::channel();
        lock(&self.waiting).insert(n, tx);
        emit(serde_json::json!({
            "ev": "head", "n": n, "index": index, "url": url, "request_headers": sent, "status": status,
            "headers": headers, "body": body.as_deref().map(latin1),
        }));
        let (verdict, retry_after) = rx.await.unwrap_or_default();
        if verdict == "go" {
            return Ok(());
        }
        resp.forbid_recycle();
        let kind = if verdict == "retry" { "hook" } else { "hook_stop" };
        let message = "a response hook failed the response".into();
        Err(Fail { message, kind, retry_after, head: Some(n), ..Default::default() })
    }
}

/// The body of an error response for the hooks, or None when it is longer than HOOK_BODY. Each read has the read
/// timeout, as in requests; a body that stalls or breaks fails the try, as its read in a hook would.
async fn error_body(resp: &mut wreq::Response, limit: Duration) -> Result<Option<Vec<u8>>, Fail> {
    use http_body::Body as _;
    if resp.content_length().is_some_and(|n| n > HOOK_BODY as u64) {
        return Ok(None);
    }
    let mut body = Vec::new();
    loop {
        let next = std::future::poll_fn(|cx| std::pin::Pin::new(&mut *resp).poll_frame(cx));
        let frame = match tokio::time::timeout(limit, next).await {
            Err(_) => return Err(Fail::io("operation timed out")),
            Ok(None) => return Ok(Some(body)),
            Ok(Some(frame)) => frame.map_err(|e| Fail::io(reason(&e)))?,
        };
        if let Ok(data) = frame.into_data() {
            body.extend_from_slice(&data);
            if body.len() > HOOK_BODY {
                return Ok(None);
            }
        }
    }
}

/// The job headers with the segment's own headers over them, and Accept-Encoding identity unless one is given.
pub fn request_headers(ctx: &Ctx, seg: &Segment) -> Vec<(String, String)> {
    let mut headers = ctx.headers.clone();
    for (k, v) in &seg.headers {
        set_header(&mut headers, k, v.clone());
    }
    if header(&headers, "accept-encoding").is_none() {
        headers.push(("Accept-Encoding".into(), "identity".into()));
    }
    headers
}

/// The Cookie header of a request: the job's cookies with the ones that responses of this batch set over them.
fn cookie_header(jar: &wreq::cookie::Jar, url: &str, given: Option<&str>) -> Option<String> {
    let set: Vec<(String, String)> = jar.matches(url).map(|c| (c.name().to_owned(), c.value().to_owned())).collect();
    if set.is_empty() {
        return None;
    }
    let mut pairs: Vec<(String, String)> = given
        .unwrap_or("")
        .split(';')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect();
    for (k, v) in set {
        pairs.retain(|(n, _)| *n != k);
        pairs.push((k, v));
    }
    Some(pairs.into_iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; "))
}

/// OpenSSL's minimum RSA, DSA and DH key size, and its minimum ECC key size, at each security level.
const RSA_BITS: [u32; 6] = [0, 1024, 2048, 3072, 7680, 15360];
const ECC_BITS: [u32; 6] = [0, 160, 224, 256, 384, 512];

/// The certificate a security level refuses: BoringSSL has no levels, so the key sizes and the SHA-1 and MD5
/// signatures are checked here, on the chain from the leaf through each certificate the server sent that issued the
/// one before it. wreq has no verify callback, so the check runs on the response head, before its cookies are kept or
/// its hooks run.
fn weak_key(resp: &wreq::Response, route: &Route) -> Option<String> {
    let info = resp.extensions().get::<wreq::tls::TlsInfo>()?;
    let leaf = info.peer_certificate()?;
    let mut checked = lock(&route.checked);
    if let Some((_, verdict)) = checked.as_ref().filter(|(der, _)| der == leaf) {
        return verdict.clone();
    }
    let verdict = chain_verdict(info, route.level);
    *checked = Some((leaf.to_vec(), verdict.clone()));
    verdict
}

fn chain_verdict(info: &wreq::tls::TlsInfo, level: u8) -> Option<String> {
    use btls::nid::Nid;
    use btls::pkey::Id;
    use btls::x509::X509;
    let level = usize::from(level).min(5);
    if level == 0 {
        return None;
    }
    let sent: Vec<X509> = info
        .peer_certificate()
        .into_iter()
        .chain(info.peer_certificate_chain().into_iter().flatten())
        .filter_map(|der| X509::from_der(der).ok())
        .collect();
    let self_signed = |c: &X509| c.issued(c).is_ok();
    let mut chain = Vec::new();
    let mut next = (!sent.is_empty()).then_some(0);
    while let Some(i) = next {
        chain.push(i);
        let last = &sent[i];
        next = if self_signed(last) {
            None
        } else {
            (0..sent.len()).find(|j| !chain.contains(j) && sent[*j].issued(last).is_ok())
        };
    }
    for (n, cert) in chain.iter().map(|&i| &sent[i]).enumerate() {
        if !self_signed(cert) {
            let digest = cert.signature_algorithm().object().nid().signature_algorithms().map(|s| s.digest);
            if matches!(digest, Some(Nid::SHA1 | Nid::MD5)) {
                return Some("certificate verify failed: CA signature digest algorithm too weak".to_owned());
            }
        }
        let Ok(key) = cert.public_key() else { continue };
        let min = match key.id() {
            Id::RSA | Id::DSA | Id::DH => RSA_BITS[level],
            Id::EC => ECC_BITS[level],
            Id::ED25519 if level >= 4 => u32::MAX,
            _ => 0,
        };
        if key.bits() < min {
            let which = if n == 0 { "EE" } else { "CA" };
            return Some(format!(
                "certificate verify failed: {which} certificate key too weak ({} bits at security level {level})",
                key.bits()
            ));
        }
    }
    None
}

fn cookie_event(url: impl std::fmt::Display, headers: &HeaderMap) {
    let values: Vec<&str> = headers.get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).collect();
    if !values.is_empty() {
        emit(serde_json::json!({"ev": "cookie", "url": url.to_string(), "values": values}));
    }
}

/// Sends a GET, timed like the read timeout of download(): connect plus read. A prepared segment follows its redirects
/// here as requests does: each hop has its own timeout, the route of its own URL, a new Cookie header from the jar,
/// and drops Authorization when requests would, then takes the netrc login of the new host. Each response waits for
/// the verdict of the response hooks, if any.
pub async fn send(
    client: &Client,
    ctx: &Ctx,
    index: usize,
    url: &str,
    headers: &[(String, String)],
) -> Result<wreq::Response, Fail> {
    let t = &ctx.tuning;
    let limit = Duration::from_secs_f64(t.connect_timeout + t.read_timeout);
    let mut url = url.to_owned();
    let mut headers = std::borrow::Cow::Borrowed(headers);
    let mut cookie = if ctx.prepared { cookie_header(&ctx.set, &url, header(&headers, "cookie")) } else { None };
    let mut hops = 0;
    loop {
        let route = &client.routes[ctx.route(&url)];
        let mut rb = route.http.get(if ctx.prepared { without_userinfo(&url) } else { url.as_str().into() }.as_ref());
        let sent = || {
            headers
                .iter()
                .filter(|(k, _)| cookie.is_none() || !k.eq_ignore_ascii_case("cookie"))
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .chain(cookie.as_deref().map(|c| ("Cookie", c)))
        };
        for (k, v) in sent() {
            rb = rb.header(k, v);
        }
        let mut resp = tokio::time::timeout(limit, rb.send())
            .await
            .map_err(|_| Fail::io("operation timed out"))?
            .map_err(|e| {
                if let Some(host) = e.uri().and_then(|u| u.host()).filter(|_| e.is_connect()) {
                    crate::dns::DNS.forget(host);
                }
                Fail::send(e)
            })?;
        if let Some(refused) = weak_key(&resp, route) {
            return Err(Fail::tls(format!("{}: {refused}", resp.uri().host().unwrap_or_default())));
        }
        // the HTTP session keeps the cookies of each redirect hop and of the response, as it keeps those of its own
        let keep = |resp: &wreq::Response| {
            if let Some(history) = resp.extensions().get::<wreq::redirect::History>() {
                for hop in history {
                    cookie_event(&hop.previous, &hop.headers);
                }
            }
            if ctx.prepared {
                for value in resp.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()) {
                    ctx.set.add(value, resp.uri().to_string());
                }
            }
            cookie_event(resp.uri(), resp.headers());
        };
        // requests runs the hooks before it stores the cookies of the response, RnetSession after
        if !ctx.prepared {
            keep(&resp);
        }
        if let Some(heads) = &ctx.heads {
            let sent: Vec<_> = sent().collect();
            // an rnet client follows the redirects itself, so its hooks see only the final response and its URL
            let at = if ctx.prepared { url.clone() } else { resp.uri().to_string() };
            heads.ask(index, &at, &sent, &mut resp, Duration::from_secs_f64(t.read_timeout)).await?;
        }
        if ctx.prepared {
            keep(&resp);
        }
        let Some(next) = ctx.prepared.then(|| redirect_target(&url, &resp)).flatten() else { return Ok(resp) };
        if hops == ctx.max_redirects {
            return Err(Fail::io(format!("Exceeded {} redirects.", ctx.max_redirects)));
        }
        hops += 1;
        if url::Url::parse(&url).is_ok_and(|old| strip_auth(&old, &next)) {
            headers.to_mut().retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
        }
        if let Some(login) = netrc_login(&ctx.netrc, &next) {
            let list = headers.to_mut();
            match list.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("authorization")) {
                Some(slot) => *slot = ("Authorization".to_owned(), login.clone()),
                None => list.push(("Authorization".to_owned(), login.clone())),
            }
        }
        headers.to_mut().retain(|(k, _)| !k.eq_ignore_ascii_case("cookie"));
        url = next.to_string();
        cookie = cookie_header(&ctx.jar, &url, ctx.anywhere.as_deref()).or_else(|| ctx.anywhere.clone());
    }
}

/// The URL a redirect response sends requests to, as requests' get_redirect_target and urljoin read it.
fn redirect_target(url: &str, resp: &wreq::Response) -> Option<url::Url> {
    if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = String::from_utf8_lossy(resp.headers().get("location")?.as_bytes()).into_owned();
    url::Url::parse(url).ok()?.join(&location).ok()
}

/// The netrc login of the host of url, else the default one; an empty login is an entry with no login. get_netrc_auth
/// looks up urlparse(url).hostname, which is in lower case and has no brackets around an IPv6 address.
fn netrc_login<'a>(logins: &'a HashMap<String, String>, url: &url::Url) -> Option<&'a String> {
    // the url crate puts the host of an http or https URL in lower case
    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    logins.get(host).or_else(|| logins.get("default")).filter(|login| !login.is_empty())
}

/// The URL with no userinfo, cut out of the text so that the rest goes out as written. wreq makes a login of the
/// userinfo, and requests takes the login of a URL only into the auth of the first request, which the prepared headers
/// already hold.
fn without_userinfo(url: &str) -> std::borrow::Cow<'_, str> {
    let start = url.find("://").map_or(0, |i| i + 3);
    let end = url[start..].find(['/', '?', '#']).map_or(url.len(), |i| start + i);
    match url[start..end].rfind('@') {
        Some(at) => format!("{}{}", &url[..start], &url[start + at + 1..]).into(),
        None => url.into(),
    }
}

/// requests' should_strip_auth: a new host, or a new scheme or port other than an http to https upgrade on the
/// default ports.
fn strip_auth(old: &url::Url, new: &url::Url) -> bool {
    if old.host_str() != new.host_str() {
        return true;
    }
    if old.scheme() == "http" && new.scheme() == "https" && old.port().is_none() && new.port().is_none() {
        return false;
    }
    old.scheme() != new.scheme() || old.port() != new.port()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::job::tests::tuning;
    use std::io::Write;
    use std::time::Instant;

    #[test]
    fn auth_goes_only_to_the_same_host_or_its_https_upgrade() {
        let u = |s: &str| url::Url::parse(s).unwrap();
        assert!(!strip_auth(&u("http://a.example/x"), &u("https://a.example/y")));
        assert!(!strip_auth(&u("http://a.example:80/x"), &u("http://a.example/y")));
        assert!(strip_auth(&u("http://a.example/x"), &u("https://b.example/y")));
        assert!(strip_auth(&u("https://a.example/x"), &u("http://a.example/y")));
        assert!(strip_auth(&u("http://a.example:8080/x"), &u("https://a.example/y")));
    }

    /// A loopback port that answers a ClientHello with plain HTTP, so a TLS handshake with it fails. It reads the
    /// ClientHello first and holds the socket until the client closes it: Windows resets a socket closed with unread
    /// data, and the client would see a reset instead of the failed handshake.
    fn not_tls() -> u16 {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        });
        port
    }

    #[tokio::test]
    async fn a_failed_handshake_is_a_tls_failure_that_names_the_host() {
        let url = format!("https://127.0.0.1:{}/seg", not_tls());
        let fail = Fail::send(wreq::Client::new().get(&url).send().await.unwrap_err());
        assert_eq!(fail.kind, "tls");
        assert!(fail.message.contains("127.0.0.1"), "{}", fail.message);
    }

    #[tokio::test]
    async fn a_failed_handshake_with_the_proxy_is_a_proxy_failure() {
        let proxy = wreq::Proxy::all(format!("https://127.0.0.1:{}", not_tls())).unwrap();
        let client = wreq::Client::builder().proxy(proxy).build().unwrap();
        let fail = Fail::send(client.get("https://media.example.invalid/seg").send().await.unwrap_err());
        assert_eq!(fail.kind, "io");
        assert!(fail.message.contains("proxy") && !fail.message.contains("media"), "{}", fail.message);
    }

    pub(crate) fn client() -> Client {
        Client { routes: vec![Route { http: wreq::Client::new(), level: 0, checked: Arc::default() }] }
    }

    #[test]
    fn a_url_takes_the_route_of_the_first_mount_it_starts_with_in_any_case() {
        let mut ctx = ctx();
        ctx.mounts = vec![
            ("https://auth.example/v2/".into(), Some(1)),
            ("https://auth.example/".into(), Some(0)),
            ("https://cdn.example/".into(), None),
            ("https://".into(), Some(2)),
            ("http://".into(), None),
        ];
        assert_eq!(ctx.route("https://AUTH.example/v2/key"), 2);
        assert_eq!(ctx.route("https://auth.example/login"), 1);
        assert_eq!(ctx.route("https://cdn.example/seg"), 0);
        assert_eq!(ctx.route("https://media.example/seg"), 3);
        assert_eq!(ctx.route("http://auth.example/"), 0);
        assert_eq!(ctx.route("ftp://auth.example/"), 0);
    }

    type Seen = Arc<Mutex<Vec<(String, String)>>>;

    pub(crate) fn routing() -> (u16, Seen, Seen) {
        routing_by("x-route")
    }

    /// A loopback HTTP/1.1 origin that answers a path of its redirects with a 302 to the target and any other path
    /// with "data". Gives the port, the (path, value of the header named) of each request and the redirects to fill.
    fn routing_by(name: &'static str) -> (u16, Seen, Seen) {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen, redirects): (Seen, Seen) = (Arc::default(), Arc::default());
        let (log, targets) = (seen.clone(), redirects.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).lines().map_while(Result::ok);
                let path = lines.next().unwrap_or_default().split(' ').nth(1).unwrap_or_default().to_owned();
                let route = lines
                    .take_while(|l| !l.is_empty())
                    .find_map(|l| {
                        l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_owned())
                    })
                    .unwrap_or_default();
                log.lock().unwrap().push((path.clone(), route));
                let target = targets.lock().unwrap().iter().find(|(from, _)| *from == path).map(|(_, to)| to.clone());
                let (head, body) = match target {
                    Some(to) => (format!("302 Found\r\nLocation: {to}\r\nContent-Length: 0"), ""),
                    None => ("200 OK\r\nContent-Length: 4".to_owned(), "data"),
                };
                let _ = stream.write_all(format!("HTTP/1.1 {head}\r\nConnection: close\r\n\r\n{body}").as_bytes());
            }
        });
        (port, seen, redirects)
    }

    #[tokio::test]
    async fn each_redirect_hop_takes_the_route_of_its_own_url() {
        let (other, other_seen, other_redirects) = routing();
        let (mounted, mounted_seen, mounted_redirects) = routing();
        other_redirects.lock().unwrap().push(("/a".into(), format!("http://127.0.0.1:{mounted}/b")));
        mounted_redirects.lock().unwrap().push(("/b".into(), format!("http://127.0.0.1:{other}/seg")));
        let mut ctx = ctx();
        ctx.prepared = true;
        ctx.mounts = vec![(format!("http://127.0.0.1:{mounted}/"), Some(0)), ("http://".into(), None)];
        let marked = |name: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert("x-route", name.parse().unwrap());
            let http = wreq::Client::builder().default_headers(headers).no_proxy().build().unwrap();
            Route { http, level: 0, checked: Arc::default() }
        };
        let client = Client { routes: vec![marked("default"), marked("adapter")] };
        let resp =
            send(&client, &ctx, 0, &format!("http://127.0.0.1:{other}/a"), &[]).await.map_err(|f| f.message).unwrap();
        assert_eq!(resp.bytes().await.unwrap().as_ref(), b"data");
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter().map(|(p, r)| ((*p).to_owned(), (*r).to_owned())).collect()
        };
        assert_eq!(*mounted_seen.lock().unwrap(), pairs(&[("/b", "adapter")]));
        assert_eq!(*other_seen.lock().unwrap(), pairs(&[("/a", "default"), ("/seg", "default")]));
    }

    #[tokio::test]
    async fn a_redirect_hop_takes_the_netrc_login_of_its_new_host_and_never_one_of_its_userinfo() {
        let (port, seen, redirects) = routing_by("authorization");
        let (a, b) = (format!("http://localhost:{port}"), format!("http://127.0.0.1:{port}"));
        redirects.lock().unwrap().extend([
            ("/a".into(), format!("{b}/b")),
            ("/b".into(), format!("{a}/c")),
            ("/c".into(), format!("{a}/d")),
            ("/d".into(), format!("http://x:y@127.0.0.1:{port}/e")),
        ]);
        let mut ctx = ctx();
        ctx.prepared = true;
        ctx.netrc = [("127.0.0.1", "Basic dTpw"), ("localhost", "Basic YTpx")]
            .map(|(h, v)| (h.to_owned(), v.to_owned()))
            .into();
        let headers = [("Authorization".to_owned(), "Bearer t".to_owned())];
        let resp = send(&client(), &ctx, 0, &format!("http://x:y@localhost:{port}/a"), &headers).await;
        assert_eq!(resp.map_err(|f| f.message).unwrap().bytes().await.unwrap().as_ref(), b"data");
        ctx.netrc = [("default".to_owned(), "Basic ZDpw".to_owned())].into();
        send(&client(), &ctx, 0, &format!("{a}/d"), &[]).await.map_err(|f| f.message).unwrap();
        ctx.netrc.clear();
        send(&client(), &ctx, 0, &format!("{a}/d"), &headers).await.map_err(|f| f.message).unwrap();
        let got: Vec<_> = seen.lock().unwrap().iter().map(|(p, auth)| format!("{p} {auth}")).collect();
        let want = [
            "/a Bearer t",
            "/b Basic dTpw",
            "/c Basic YTpx",
            "/d Basic YTpx",
            "/e Basic dTpw",
            "/d ",
            "/e Basic ZDpw",
            "/d Bearer t",
            "/e ",
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn a_netrc_host_is_the_hostname_python_reads() {
        let logins: HashMap<String, String> =
            [("localhost", "L"), ("::1", "6"), ("default", "D")].map(|(h, v)| (h.to_owned(), v.to_owned())).into();
        let login = |u: &str| netrc_login(&logins, &url::Url::parse(u).unwrap()).map(String::as_str);
        assert_eq!(login("http://LocalHost:8/x"), Some("L"));
        assert_eq!(login("http://[::1]:8/x"), Some("6"));
        assert_eq!(login("http://other/x"), Some("D"));
        let logins: HashMap<String, String> =
            [("bad.example", ""), ("default", "D")].map(|(h, v)| (h.to_owned(), v.to_owned())).into();
        assert_eq!(netrc_login(&logins, &url::Url::parse("http://bad.example/").unwrap()), None);
        let logins: HashMap<String, String> = [("default".to_owned(), String::new())].into();
        assert_eq!(netrc_login(&logins, &url::Url::parse("http://other/").unwrap()), None);
        assert_eq!(without_userinfo("http://x:y@h.example/a/../p%7e?q=@"), "http://h.example/a/../p%7e?q=@");
        assert_eq!(without_userinfo("http://h.example/p"), "http://h.example/p");
    }

    pub(crate) fn hooked() -> Arc<Ctx> {
        Arc::new(Ctx { heads: Some(Heads::default()), ..ctx() })
    }

    /// The head event of ctx that waits for a verdict, within a deadline.
    pub(crate) async fn waiting(ctx: &Ctx) -> u64 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(&n) = ctx.heads.as_ref().unwrap().waiting.lock().unwrap().keys().next() {
                return n;
            }
            assert!(Instant::now() < deadline, "no head waits for a verdict");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    pub(crate) async fn answer(ctx: &Ctx, verdict: &str) {
        let n = waiting(ctx).await;
        ctx.heads.as_ref().unwrap().answer(n, verdict.to_owned(), None);
    }

    #[tokio::test]
    async fn a_hooked_response_waits_for_the_verdict_and_a_failed_one_is_a_hook_failure() {
        let (port, seen, _) = routing();
        let ctx = hooked();
        let client = client();
        let url = format!("http://127.0.0.1:{port}/seg");
        for (verdict, kind) in [("go", None), ("retry", Some("hook")), ("stop", Some("hook_stop"))] {
            let (c, u, task_ctx) = (client.clone(), url.clone(), ctx.clone());
            let sent =
                tokio::spawn(async move { send(&c, &task_ctx, 0, &u, &[]).await.map(|_| ()).map_err(|f| f.kind) });
            answer(&ctx, verdict).await;
            assert_eq!(sent.await.unwrap().err(), kind, "{verdict}");
        }
        assert_eq!(seen.lock().unwrap().len(), 3);
        assert!(Fail { kind: "hook_stop", ..Default::default() }.fatal());
        assert!(!Fail { kind: "hook", ..Default::default() }.fatal());
    }

    #[tokio::test]
    async fn an_unprepared_segment_asks_once_for_the_response_after_its_redirects() {
        let (port, seen, redirects) = routing();
        redirects.lock().unwrap().push(("/a".into(), "/b".into()));
        let ctx = hooked();
        let task_ctx = ctx.clone();
        let sent = tokio::spawn(async move {
            let url = format!("http://127.0.0.1:{port}/a");
            let http = wreq::Client::builder().redirect(wreq::redirect::Policy::limited(9)).build().unwrap();
            let client = Client { routes: vec![Route { http, level: 0, checked: Arc::default() }] };
            send(&client, &task_ctx, 0, &url, &[]).await.map(|r| r.uri().path().to_owned()).map_err(|f| f.message)
        });
        answer(&ctx, "go").await;
        assert_eq!(sent.await.unwrap().unwrap(), "/b");
        assert_eq!(ctx.heads.as_ref().unwrap().next.load(Ordering::Relaxed), 1);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    /// A loopback HTTP/1.1 origin that keeps each connection open and answers each request with a 403 and a short body.
    /// Gives the port and the connection number of each request.
    fn keep_alive() -> (u16, Arc<Mutex<Vec<u32>>>) {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let served: Arc<Mutex<Vec<u32>>> = Arc::default();
        let log = served.clone();
        std::thread::spawn(move || {
            for (conn, stream) in (0..).zip(listener.incoming()) {
                let mut stream = stream.unwrap();
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => return,
                            Ok(_) if line == "\r\n" => {
                                log.lock().unwrap().push(conn);
                                let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope");
                            }
                            Ok(_) => {}
                        }
                    }
                });
            }
        });
        (port, served)
    }

    #[tokio::test]
    async fn a_failed_verdict_keeps_its_connection_out_of_the_pool() {
        let (port, served) = keep_alive();
        let ctx = hooked();
        let client = client();
        let url = format!("http://127.0.0.1:{port}/seg");
        for verdict in ["go", "retry", "go"] {
            let (c, u, task_ctx) = (client.clone(), url.clone(), ctx.clone());
            let sent = tokio::spawn(async move { send(&c, &task_ctx, 0, &u, &[]).await.map(drop).map_err(|f| f.kind) });
            answer(&ctx, verdict).await;
            assert_eq!(sent.await.unwrap().is_ok(), verdict == "go");
        }
        let served = served.lock().unwrap().clone();
        assert_eq!(served.len(), 3);
        assert_ne!(served[2], served[1], "the request after a failed verdict reused its connection: {served:?}");
    }

    pub(crate) fn ctx() -> Ctx {
        Ctx {
            tuning: tuning(),
            cancel: Flag::default(),
            bytes: std::sync::atomic::AtomicU64::new(0),
            segmented: true,
            headers: Vec::new(),
            grants: None,
            set: wreq::cookie::Jar::default(),
            jar: Arc::default(),
            anywhere: None,
            prepared: false,
            max_redirects: 10,
            mounts: Vec::new(),
            errors: std::sync::atomic::AtomicU32::new(0),
            limited: std::sync::atomic::AtomicU32::new(0),
            repeated: AtomicBool::new(false),
            ceiling: usize::MAX,
            extra: Arc::new(AtomicUsize::new(usize::MAX)),
            h1: AtomicBool::new(false),
            host: OnceLock::new(),
            spread: AtomicBool::new(false),
            heads: None,
            netrc: HashMap::new(),
            merge: None,
        }
    }

    /// A loopback HTTPS origin whose self-signed certificate has a 2048-bit RSA key, too weak for security level 3. It
    /// answers each request with a cookie and "data".
    fn weak_tls() -> u16 {
        use btls::{asn1::Asn1Time, bn::BigNum, hash::MessageDigest, pkey::PKey, rsa::Rsa, ssl, x509};
        use std::io::Read;
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "localhost").unwrap();
        let name = name.build();
        let mut cert = x509::X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap()).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap()).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let mut acceptor = ssl::SslAcceptor::mozilla_intermediate_v5(ssl::SslMethod::tls()).unwrap();
        acceptor.set_private_key(&key).unwrap();
        acceptor.set_certificate(&cert.build()).unwrap();
        let acceptor = acceptor.build();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut tls) = acceptor.accept(stream.unwrap()) else { continue };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf);
                let reply = "HTTP/1.1 200 OK\r\nSet-Cookie: k=v\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndata";
                let _ = tls.write_all(reply.as_bytes());
            }
        });
        port
    }

    #[tokio::test]
    async fn a_weak_server_key_fails_before_its_cookies_are_kept_or_its_hooks_run() {
        let url = format!("https://127.0.0.1:{}/seg", weak_tls());
        let http = wreq::Client::builder().tls_cert_verification(false).tls_info(true).build().unwrap();
        let client = Client { routes: vec![Route { http, level: 3, checked: Arc::default() }] };
        let hooked = Ctx { heads: Some(Heads::default()), prepared: true, ..ctx() };
        let mut prepared = ctx();
        prepared.prepared = true;
        for ctx in [&hooked, &prepared] {
            let sent = tokio::time::timeout(Duration::from_secs(10), send(&client, ctx, 0, &url, &[])).await;
            let Err(fail) = sent.expect("the response waits for a hook verdict") else { panic!("a weak key passed") };
            assert_eq!(fail.kind, "tls");
            assert!(fail.message.contains("key too weak"), "{}", fail.message);
        }
        assert_eq!(hooked.heads.as_ref().unwrap().next.load(Ordering::Relaxed), 0);
        assert_eq!(cookie_header(&prepared.set, &url, None), None);
    }
}
