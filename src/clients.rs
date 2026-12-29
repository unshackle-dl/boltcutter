//! The job, and the HTTP clients built from it: their TLS settings, trust, client certificates, proxy and emulation.

use crate::job::{Segment, Tuning};
use crate::request::{reason, Client, Route};
use crate::{dns, merge};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// An SSLCiphers adapter, sent as an array: its cipher list, the security level of its context, and the PEM chain and
/// PKCS#8 key of the client certificate loaded into it.
#[derive(Deserialize, Serialize)]
struct Cipher {
    list: String,
    level: u8,
    identity: Option<(String, String)>,
}

/// A job. It serializes only the fields its clients are built from, as the key of the clients kept between jobs: a
/// field of one job only is skip_serializing.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    #[serde(skip_serializing)]
    pub workers: usize,
    /// Run the batch with the adaptive worker count of requests(adaptive=True).
    #[serde(default, skip_serializing)]
    adaptive: bool,
    /// The worker count is the default, not one the user gave, so a batch of small segments may run more requests.
    #[serde(default, skip_serializing)]
    default_workers: bool,
    /// The most connections of the job, which the adaptive count and the fan-out may reach; workers when not given.
    #[serde(default, skip_serializing)]
    pub ceiling: Option<usize>,
    /// The share of the run budget the batch may hold above workers, until an extra line changes it; all of the
    /// ceiling when not given.
    #[serde(default, skip_serializing)]
    pub extra: Option<usize>,
    #[serde(default)]
    emulation: Option<String>,
    /// The fields of an rnet ImpersonateOption: a wreq-util platform name and the two skip flags.
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    skip_http2: bool,
    #[serde(default)]
    skip_headers: bool,
    /// Each segment is the request a requests session prepared: its proxy is final, and a cookie a response sets joins
    /// the Cookie header of a later request. Otherwise a segment with no proxy reads HTTP(S)_PROXY and NO_PROXY, and
    /// the jar goes only with a request that has no Cookie header, as with an rnet client.
    #[serde(default)]
    pub prepared: bool,
    /// The cookies of the HTTP session, as (URL, Set-Cookie value) pairs for the jar; an empty URL marks a name=value
    /// pair with no domain. A redirect drops the Cookie header and takes the cookies of the new URL from the jar.
    #[serde(default, skip_serializing)]
    pub cookies: Vec<(String, String)>,
    #[serde(default = "ten")]
    pub max_redirects: usize,
    /// The SSLCiphers adapters of the requests session, by the index a mount names.
    #[serde(default)]
    ciphers: Vec<Cipher>,
    /// The mount prefixes of the requests session in the order get_adapter tries them, each with the index of its
    /// SSLCiphers adapter, or none for a plain HTTPAdapter. Each request and each redirect hop takes the TLS settings
    /// of the first prefix its URL starts with.
    #[serde(default, skip_serializing)]
    pub mounts: Vec<(String, Option<usize>)>,
    /// The OpenSSL security level of a segment with no SSLCiphers adapter.
    #[serde(default)]
    level: u8,
    /// A PEM CA bundle, or a folder of hashed certificate files, in place of the built-in roots.
    #[serde(default)]
    ca: Option<PathBuf>,
    /// The client certificate chain and its PKCS#8 key, both PEM.
    #[serde(default)]
    identity: Option<(String, String)>,
    /// The time limit of one whole request, body included.
    #[serde(default)]
    timeout: Option<f64>,
    #[serde(default = "yes")]
    verify: bool,
    #[serde(default, skip_serializing)]
    pub segmented: bool,
    #[serde(default)]
    http1_only: bool,
    #[serde(default)]
    http2_only: bool,
    #[serde(default, skip_serializing)]
    pub headers: Vec<(String, String)>,
    /// Split the one URL into ranged parts when the server allows it.
    #[serde(default, skip_serializing)]
    pub ranged: bool,
    /// The requests session has response hooks: each response waits for their verdict before its body.
    #[serde(default, skip_serializing)]
    pub hooks: bool,
    /// The Authorization of each host of the netrc file, "default" for its default entry, for the redirect hops of a
    /// prepared segment. An empty value is an entry that gives no login.
    #[serde(default, skip_serializing)]
    pub netrc: HashMap<String, String>,
    /// Bytes to ask for in each want event of a speed-limited batch; 0 is no limit.
    #[serde(default, skip_serializing)]
    pub grant: u64,
    /// Merge the segments of a batch into one output while they download.
    #[serde(default, skip_serializing)]
    pub merge: Option<merge::Merge>,
    pub tuning: Tuning,
    #[serde(skip_serializing)]
    pub segments: Vec<Segment>,
}

/// The longest time a job may give, in seconds: Duration::from_secs_f64 panics on a negative, NaN or huge value.
const MAX_SECS: f64 = 1e9;

impl Job {
    /// Whether a batch may run more requests than workers: only with the default worker count, and not with
    /// hooks and a request timeout: the wait for the hooks, which run one at a time, counts into it.
    pub fn fans(&self) -> bool {
        self.default_workers && self.segmented && !(self.hooks && self.timeout.is_some())
    }

    /// Whether the segments come from more than one host or go through more than one proxy.
    pub fn spread(&self) -> bool {
        let same =
            |a: &Segment, b: &Segment| a.proxy == b.proxy && a.url.split('/').take(3).eq(b.url.split('/').take(3));
        self.segments.windows(2).any(|pair| !same(&pair[0], &pair[1]))
    }

    /// Whether the batch, or the parts of a single file, follow the adaptive count: a speed limit already decides their
    /// speed.
    pub fn adapts(&self) -> bool {
        self.adaptive && (self.segmented || self.ranged) && self.grant == 0
    }

    /// A one-line error for the first time value outside 0 to MAX_SECS.
    pub fn check(&self) -> Result<(), String> {
        let t = &self.tuning;
        let times = [
            ("connect_timeout", Some(t.connect_timeout)),
            ("read_timeout", Some(t.read_timeout)),
            ("timeout", self.timeout),
            ("retry_wait", Some(t.retry_wait)),
            ("max_backoff", Some(t.max_backoff)),
            ("hedge_factor", Some(t.hedge_factor)),
            ("hedge_min_wait", Some(t.hedge_min_wait)),
            ("hedge_stall_wait", Some(t.hedge_stall_wait)),
        ];
        if let Some((prefix, Some(i))) = self.mounts.iter().find(|m| m.1.is_some_and(|i| i >= self.ciphers.len())) {
            return Err(format!("bad job: the mount {prefix} names cipher list {i} of {}", self.ciphers.len()));
        }
        match times.into_iter().find(|(_, v)| v.is_some_and(|v| !(0.0..=MAX_SECS).contains(&v))) {
            Some((name, Some(v))) => Err(format!("bad job: {name} is {v}, not 0 to {MAX_SECS} seconds")),
            _ => Ok(()),
        }
    }
}

fn yes() -> bool {
    true
}

fn ten() -> usize {
    10
}

/// The CA bundle, the client certificate of the job and that of each SSLCiphers adapter, read once for every client.
#[derive(Default)]
pub struct Trust {
    store: Option<wreq::tls::trust::CertStore>,
    identity: Option<wreq::tls::trust::Identity>,
    suites: Vec<Option<wreq::tls::trust::Identity>>,
}

fn identity((chain, key): &(String, String)) -> Result<wreq::tls::trust::Identity, String> {
    wreq::tls::trust::Identity::from_pkcs8_pem(chain.as_bytes(), key.as_bytes())
        .map_err(|e| format!("bad client certificate: {}", reason(&e)))
}

/// The certificates of a CA folder as OpenSSL's capath reads them: only the files named by subject hash (<8 hex>.<n>),
/// which c_rehash makes; a CRL (<hash>.r<n>) and any other file are not read.
fn ca_folder(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let named = |name: &str| {
        name.split_once('.').is_some_and(|(hash, n)| {
            hash.len() == 8
                && hash.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && !n.is_empty()
                && n.bytes().all(|b| b.is_ascii_digit())
        })
    };
    let failed = |e: std::io::Error| format!("cannot read the CA folder {}: {e}", path.display());
    let mut pem = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(path).map_err(failed)?.collect::<Result<_, _>>().map_err(failed)?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries.iter().filter(|e| e.file_name().to_str().is_some_and(named)) {
        pem.extend(fs::read(entry.path()).map_err(failed)?);
        pem.push(b'\n');
    }
    if pem.is_empty() {
        return Err(format!("no hashed certificate files in the CA folder {}", path.display()));
    }
    Ok(pem)
}

pub fn load_trust(job: &Job) -> Result<Trust, String> {
    let mut trust = Trust::default();
    if let Some(path) = &job.ca {
        let pem = if path.is_dir() {
            ca_folder(path)?
        } else {
            fs::read(path).map_err(|e| format!("cannot read the CA bundle {}: {e}", path.display()))?
        };
        let store = wreq::tls::trust::CertStore::from_pem_stack(pem)
            .map_err(|e| format!("bad CA bundle {}: {}", path.display(), reason(&e)))?;
        trust.store = Some(store);
    }
    trust.identity = job.identity.as_ref().map(identity).transpose()?;
    trust.suites =
        job.ciphers.iter().map(|c| c.identity.as_ref().map(identity).transpose()).collect::<Result<_, _>>()?;
    Ok(trust)
}

/// The routes of one worker: the default TLS settings, then those of each SSLCiphers adapter. The client certificate of
/// the session goes on every route, as urllib3 loads it into each connection; helper.py refuses a session whose adapter
/// loads another one.
pub fn build_client(
    job: &Job,
    trust: &Trust,
    jar: &Arc<wreq::cookie::Jar>,
    proxy: Option<&str>,
    idle: usize,
) -> Result<Client, String> {
    let mut routes = vec![route(job, trust, jar, proxy, None, trust.identity.as_ref(), idle)?];
    for (cipher, own) in job.ciphers.iter().zip(&trust.suites) {
        routes.push(route(job, trust, jar, proxy, Some(cipher), trust.identity.as_ref().or(own.as_ref()), idle)?);
    }
    Client::new(move || routes.iter().map(|build| build()).collect())
}

/// The proxy of a URL, whose scheme is http when it has none, as in requests. wreq knows the schemes only in lower case
/// and goes past a proxy of any other scheme.
fn proxy_of(url: &str) -> Result<wreq::Proxy, String> {
    let url = url.trim();
    // a ':' before the "://" is a login with no scheme, which no message may show
    let (scheme, rest) = url.split_once("://").filter(|(s, _)| !s.contains(':')).unwrap_or(("http", url));
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https" | "socks4" | "socks4a" | "socks5" | "socks5h") {
        return Err(format!("unsupported proxy scheme {scheme}"));
    }
    // wreq also goes past a SOCKS proxy whose port is empty or not a number; Url drops the first and refuses the second
    let url = url::Url::parse(&format!("{scheme}://{rest}")).map_err(|e| format!("bad proxy: {e}"))?;
    wreq::Proxy::all(url.as_str()).map_err(|e| format!("bad proxy: {}", reason(&e)))
}

type BuildRoute = Box<dyn Fn() -> Result<Route, String> + Send + Sync>;

/// Checks the settings of a route and gives what builds it, once for each line of the client.
fn route(
    job: &Job,
    trust: &Trust,
    jar: &Arc<wreq::cookie::Jar>,
    proxy: Option<&str>,
    ciphers: Option<&Cipher>,
    identity: Option<&wreq::tls::trust::Identity>,
    idle: usize,
) -> Result<BuildRoute, String> {
    // OpenSSL checks key sizes while it verifies the chain, so an unverified session has no level
    let level = if job.verify { ciphers.map_or(job.level, |c| c.level) } else { 0 };
    let emulation = match &job.emulation {
        Some(name) => {
            let named = |kind: &str, value: &str| format!("unknown emulation {kind} {value}");
            let profile: wreq_util::Profile =
                serde_json::from_value(serde_json::Value::String(name.clone())).map_err(|_| named("profile", name))?;
            let platform: wreq_util::Platform = match &job.platform {
                Some(p) => {
                    serde_json::from_value(serde_json::Value::String(p.clone())).map_err(|_| named("platform", p))?
                }
                None => wreq_util::Platform::default(),
            };
            let emulation = wreq_util::Emulation::builder()
                .profile(profile)
                .platform(platform)
                .http2(!job.skip_http2)
                .headers(!job.skip_headers)
                .build();
            Some(emulation)
        }
        None => None,
    };
    // the TLS 1.3 suites stay in the given order, as OpenSSL offers them
    let options = ciphers
        .map(|c| wreq::tls::TlsOptions::builder().cipher_list(c.list.clone()).preserve_tls13_cipher_list(true).build());
    let proxy = proxy.map(proxy_of).transpose()?;
    let (jar, store, identity) = (jar.clone(), trust.store.clone(), identity.cloned());
    let connect_timeout = Duration::from_secs_f64(job.tuning.connect_timeout);
    let timeout = job.timeout.map(Duration::from_secs_f64);
    let (verify, prepared, max_redirects) = (job.verify, job.prepared, job.max_redirects);
    let (http1_only, http2_only) = (job.http1_only, job.http2_only);
    Ok(Box::new(move || {
        let mut b = wreq::Client::builder()
            .dns_resolver(dns::DNS.clone())
            .tcp_nodelay(true)
            .pool_max_idle_per_host(idle)
            .connect_timeout(connect_timeout)
            .tls_cert_verification(verify)
            .redirect(if prepared {
                wreq::redirect::Policy::none()
            } else {
                wreq::redirect::Policy::limited(max_redirects)
            })
            .tls_info(level > 0);
        // send() alone gives a prepared request its Cookie, and keeps the cookies of its responses as requests reads them
        if !prepared {
            b = b.cookie_provider(jar.clone());
        }
        if let Some(emulation) = &emulation {
            b = b.emulation(emulation.clone());
        }
        if let Some(options) = &options {
            b = b.tls_options(options.clone());
        }
        if let Some(store) = &store {
            b = b.tls_cert_store(store.clone());
        }
        if let Some(identity) = &identity {
            b = b.tls_identity(identity.clone());
        }
        if let Some(timeout) = timeout {
            b = b.timeout(timeout);
        }
        if http1_only {
            b = b.http1_only();
        }
        if http2_only {
            b = b.http2_only();
        }
        b = match &proxy {
            Some(p) => b.proxy(p.clone()),
            None if !prepared => b,
            None => b.no_proxy(),
        };
        b.build().map(|http| Route { http, level, checked: Arc::default() }).map_err(|e| reason(&e))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::{scratch, TUNING};

    fn job(extra: &str) -> Job {
        serde_json::from_str(&format!(r#"{{"workers":1,"tuning":{TUNING},"segments":[]{extra}}}"#)).unwrap()
    }

    #[test]
    fn a_job_serializes_only_what_its_clients_are_built_from() {
        let client_key = |job: &Job| serde_json::to_string(job).unwrap();
        let key = client_key(&job(""));
        let per_job = r#","headers":[["X-Id","1"]],"cookies":[["","a=1"]],"grant":100,"segmented":true,"ranged":true"#;
        assert_eq!(client_key(&job(per_job)), key);
        for setting in [r#","http1_only":true"#, r#","verify":false"#, r#","timeout":5"#, r#","prepared":true"#] {
            assert_ne!(client_key(&job(setting)), key, "{setting}");
        }
    }

    #[test]
    fn only_a_default_worker_count_fans_out_and_a_speed_limit_stops_only_the_adaptive_count() {
        for (single, adapts) in [
            (r#","adaptive":true,"ranged":true"#, true),
            (r#","adaptive":true,"ranged":true,"grant":1"#, false),
            (r#","adaptive":true"#, false),
            (r#","ranged":true"#, false),
        ] {
            assert_eq!(job(single).adapts(), adapts, "{single}");
        }
        let batch = |extra: &str| job(&format!(r#","segmented":true,"adaptive":true{extra}"#));
        for (extra, adapts) in [("", true), (r#","hooks":true"#, true), (r#","grant":1"#, false)] {
            let (given, default) = (batch(extra), batch(&format!(r#","default_workers":true{extra}"#)));
            assert_eq!((given.fans(), given.adapts()), (false, adapts), "{extra}");
            assert_eq!((default.fans(), default.adapts()), (true, adapts), "{extra}");
        }
        let limited = |extra: &str| batch(&format!(r#","default_workers":true,"timeout":5{extra}"#)).fans();
        assert!(limited("") && !limited(r#","hooks":true"#), "a wait for the hooks counts into the timeout");
        assert!(!job(r#","default_workers":true"#).fans(), "a single URL takes its parts from its clients");
    }

    #[test]
    fn segments_of_two_hosts_or_two_proxies_are_spread() {
        let spread = |segments: [(&str, Option<&str>); 3]| {
            let mut job = job("");
            job.segments = (segments.iter().enumerate())
                .map(|(index, (url, proxy))| Segment {
                    index,
                    url: (*url).to_owned(),
                    path: PathBuf::new(),
                    headers: Vec::new(),
                    proxy: proxy.map(str::to_owned),
                })
                .collect();
            job.spread()
        };
        assert!(!spread([("https://a/v/1", None), ("https://a/v/2?t=https://b/", None), ("https://a/3", None)]));
        for other in ["https://b/v/3", "http://a/v/3", "https://a:444/v/3"] {
            assert!(spread([("https://a/v/1", None), ("https://a/v/2", None), (other, None)]), "{other}");
        }
        assert!(spread([("https://a/1", Some("http://p")), ("https://a/2", Some("http://p")), ("https://a/3", None)]));
    }

    #[test]
    fn a_time_value_that_would_panic_is_refused() {
        assert!(job("").check().is_ok());
        assert!(job(r#","timeout":null"#).check().is_ok());
        for (extra, name) in [(r#","timeout":-1"#, "timeout"), (r#","timeout":1e300"#, "timeout")] {
            let message = job(extra).check().unwrap_err();
            assert!(message.starts_with(&format!("bad job: {name} is ")), "{message}");
        }
        let mut nan = job("");
        nan.tuning.read_timeout = f64::NAN;
        assert_eq!(nan.check().unwrap_err(), "bad job: read_timeout is NaN, not 0 to 1000000000 seconds");
    }

    #[test]
    fn a_ca_folder_reads_only_the_hashed_certificate_files() {
        let dir = scratch("cafolder");
        assert!(ca_folder(&dir).unwrap_err().starts_with("no hashed certificate files"));
        fs::write(dir.join("readme.txt"), b"not a cert").unwrap();
        fs::write(dir.join("0a1b2c3d.r0"), b"a crl").unwrap();
        fs::write(dir.join("0A1B2C3E.0"), b"upper case").unwrap();
        fs::write(dir.join("0a1b2c3d4.0"), b"nine digits").unwrap();
        // written in reverse, so a folder read in its own order shows
        for i in (0..10).rev() {
            fs::write(dir.join(format!("0a1b2c3d.{i}")), format!("{i}")).unwrap();
        }
        assert_eq!(ca_folder(&dir).unwrap(), b"0\n1\n2\n3\n4\n5\n6\n7\n8\n9\n");
    }

    #[test]
    fn a_proxy_scheme_is_read_in_any_case_and_an_unknown_one_is_refused() {
        let known = [
            "http://p:1",
            "HTTP://p:1",
            "https://p:1",
            "socks4://p:1",
            "SOCKS4a://p:1",
            "SOCKS5://u:secret@p:1",
            " Socks5h://p:1 ",
            "socks5h://p",
            "socks5h://p:",
            "p:1",
            "u:secret@p:1",
        ];
        for url in known {
            assert!(proxy_of(url).is_ok(), "{url}");
        }
        let refused = [
            "quux://u:secret@p:1",
            "socks://u:secret@p:1",
            "https5://p:1",
            "u:secret://x@p:1",
            "socks5://p:99999",
            "socks5h://u:secret/x@p:1",
        ];
        for url in refused {
            let message = proxy_of(url).err().unwrap();
            assert!(message.contains("proxy") && !message.contains("secret"), "{message}");
        }
    }

    #[test]
    fn job_reads_the_http_version() {
        let any = job("");
        assert!(!any.http1_only && !any.http2_only);
        let h1 = job(r#","http1_only":true"#);
        assert!(h1.http1_only && !h1.http2_only);
        assert!(build_client(&h1, &Trust::default(), &Arc::default(), None, 1).is_ok());
    }

    #[test]
    fn an_unverified_session_has_no_security_level() {
        let jar = Arc::default();
        let verified = job(r#","level":2,"ciphers":[["DEFAULT",1,null]]"#);
        let levels = |job: &Job| -> Vec<u8> {
            let trust = load_trust(job).unwrap();
            build_client(job, &trust, &jar, None, 1).unwrap().line().routes.iter().map(|r| r.level).collect()
        };
        assert_eq!(levels(&verified), [2, 1]);
        assert_eq!(levels(&job(r#","level":2,"verify":false,"ciphers":[["DEFAULT",1,null]]"#)), [0, 0]);
    }

    /// Two requests at once on a client with an idle limit of 1 open two connections, and only one of them stays for the
    /// next request.
    #[tokio::test]
    async fn a_client_keeps_no_idle_connection_above_its_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let client = build_client(&job(""), &Trust::default(), &Arc::default(), None, 1).unwrap();
        let get = || async { client.line().routes[0].http.get(&url).send().await.unwrap().bytes().await.unwrap() };
        let serve = async {
            let (mut a, mut b) = (listener.accept().await.unwrap().0, listener.accept().await.unwrap().0);
            let mut buf = [0u8; 4096];
            for stream in [&mut a, &mut b] {
                assert!(stream.read(&mut buf).await.unwrap() > 0);
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx").await.unwrap();
            }
            (a, b)
        };
        let (_, _, (mut a, mut b)) = tokio::join!(get(), get(), serve);
        let (mut one, mut other) = ([0u8; 1], [0u8; 1]);
        let closed = async {
            tokio::select! {
                n = a.read(&mut one) => n.unwrap(),
                n = b.read(&mut other) => n.unwrap(),
            }
        };
        let closed = tokio::time::timeout(std::time::Duration::from_secs(5), closed).await;
        assert_eq!(closed.expect("both connections stay open"), 0);
    }
}
