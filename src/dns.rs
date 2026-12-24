//! One DNS lookup per host for the whole process, shared by every client in place of one lookup per connection.

use crate::job::lock;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, watch};
use wreq::dns::{Addrs, Name, Resolve, Resolving};

/// getaddrinfo gives no TTL, so an answer is kept for this long at most.
const KEEP: Duration = Duration::from_secs(60);

/// A lookup with no answer after this asks a second time next to it: the system resolver waits 5 s for a lost packet.
const ASK_AGAIN: Duration = Duration::from_secs(1);

type Look = Arc<dyn Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync>;
type Answer = Option<Result<Arc<[SocketAddr]>, String>>;

/// The resolver of every client of the process.
pub static DNS: LazyLock<Dns> =
    LazyLock::new(|| Dns::new(Arc::new(|host| (host, 0).to_socket_addrs().map(Iterator::collect))));

struct Lookup {
    began: Instant,
    answer: watch::Receiver<Answer>,
    /// The connections that took this answer, so that each starts at another address.
    taken: AtomicUsize,
}

#[derive(Clone)]
pub struct Dns {
    hosts: Arc<Mutex<HashMap<String, Arc<Lookup>>>>,
    look: Look,
}

impl Dns {
    fn new(look: Look) -> Self {
        Dns { hosts: Arc::default(), look }
    }

    /// Drops the answer for host after a failed connection, so that the next connection looks it up again.
    pub fn forget(&self, host: &str) {
        let mut hosts = lock(&self.hosts);
        if hosts.get(host).is_some_and(|l| l.answer.borrow().is_some()) {
            hosts.remove(host);
        }
    }

    /// The lookup of host that runs or whose answer is fresh, else a new one; a failure is never kept.
    fn lookup(&self, host: &str) -> Arc<Lookup> {
        let mut hosts = lock(&self.hosts);
        if let Some(l) = hosts.get(host) {
            let fresh = match &*l.answer.borrow() {
                None => true,
                Some(Ok(_)) => l.began.elapsed() < KEEP,
                Some(Err(_)) => false,
            };
            if fresh {
                return l.clone();
            }
        }
        let (tx, answer) = watch::channel(None);
        let lookup = Arc::new(Lookup { began: Instant::now(), answer, taken: AtomicUsize::new(0) });
        hosts.insert(host.to_owned(), lookup.clone());
        let (look, host) = (self.look.clone(), host.to_owned());
        tokio::spawn(async move {
            let _ = tx.send(Some(ask(look, host).await));
        });
        lookup
    }
}

/// Looks host up on a thread of its own, which nothing waits for when the process ends, and once more beside it when
/// the first gives no answer in ASK_AGAIN. The first list of addresses wins.
async fn ask(look: Look, host: String) -> Result<Arc<[SocketAddr]>, String> {
    let once = || {
        let (tx, rx) = oneshot::channel();
        let (look, name, host) = (look.clone(), host.clone(), host.clone());
        std::thread::spawn(move || {
            let _ = tx.send(look(&name));
        });
        async move {
            match rx.await {
                Ok(Ok(addrs)) if !addrs.is_empty() => Ok(Arc::from(addrs)),
                Ok(Ok(_)) => Err(format!("no address for {host}")),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err(format!("the lookup of {host} ended with no answer")),
            }
        }
    };
    let mut first = Box::pin(once());
    if let Ok(answer) = tokio::time::timeout(ASK_AGAIN, &mut first).await {
        return answer;
    }
    let mut second = Box::pin(once());
    tokio::select! {
        a = &mut first => if a.is_ok() { a } else { second.await },
        a = &mut second => if a.is_ok() { a } else { first.await },
    }
}

/// The addresses, each family turned by n in its own places, so that the order of IPv6 and IPv4 stays.
fn turned(addrs: &[SocketAddr], n: usize) -> Vec<SocketAddr> {
    let (v6, v4): (Vec<SocketAddr>, Vec<SocketAddr>) = addrs.iter().partition(|a| a.is_ipv6());
    let (mut i6, mut i4) = (n, n);
    addrs
        .iter()
        .map(|a| {
            let (family, i) = if a.is_ipv6() { (&v6, &mut i6) } else { (&v4, &mut i4) };
            *i += 1;
            family[(*i - 1) % family.len()]
        })
        .collect()
}

impl Resolve for Dns {
    fn resolve(&self, name: Name) -> Resolving {
        let dns = self.clone();
        Box::pin(async move {
            let lookup = dns.lookup(name.as_str());
            let mut answer = lookup.answer.clone();
            let addrs = match answer.wait_for(Option::is_some).await.map(|a| a.clone()) {
                Ok(Some(found)) => found?,
                _ => return Err(format!("the lookup of {} ended with no answer", name.as_str()).into()),
            };
            let n = lookup.taken.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(turned(&addrs, n).into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    /// A resolver whose lookups answer by answer(nth), from 0, and the count of its lookups.
    pub(crate) fn fake(
        answer: impl Fn(usize) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> (Dns, Arc<AtomicUsize>) {
        let count = Arc::new(AtomicUsize::new(0));
        let looks = count.clone();
        (Dns::new(Arc::new(move |_| answer(looks.fetch_add(1, Ordering::SeqCst)))), count)
    }

    pub(crate) fn loopback() -> io::Result<Vec<SocketAddr>> {
        Ok(vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)])
    }

    async fn first(dns: &Dns) -> Result<SocketAddr, String> {
        let mut addrs = dns.resolve(Name::from("media.example")).await.map_err(|e| e.to_string())?;
        Ok(addrs.next().unwrap())
    }

    async fn first_of(dns: Dns) -> Result<SocketAddr, String> {
        first(&dns).await
    }

    #[tokio::test]
    async fn the_connections_start_at_each_address_in_turn_and_keep_the_order_of_the_families() {
        let v4 = |n: u8| SocketAddr::new(Ipv4Addr::new(192, 0, 2, n).into(), 0);
        let v6 = |n: u16| SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, n).into(), 0);
        let addrs = vec![v6(1), v6(2), v4(1), v4(2), v4(3), v4(4)];
        let all = addrs.clone();
        let (dns, looks) = fake(move |_| Ok(all.clone()));
        let mut starts = Vec::new();
        for _ in 0..8 {
            let got: Vec<SocketAddr> = dns.resolve(Name::from("media.example")).await.unwrap().collect();
            assert_eq!(
                got.iter().map(SocketAddr::is_ipv6).collect::<Vec<_>>(),
                [true, true, false, false, false, false]
            );
            let mut sorted = got.clone();
            sorted.sort();
            assert_eq!(sorted, {
                let mut a = addrs.clone();
                a.sort();
                a
            });
            starts.push(got[2].ip());
        }
        assert_eq!(looks.load(Ordering::SeqCst), 1);
        let v4s: std::collections::HashSet<IpAddr> = starts.into_iter().collect();
        assert_eq!(v4s.len(), 4, "the IPv4 connections did not spread: {v4s:?}");
    }

    #[tokio::test]
    async fn a_failed_lookup_is_not_kept_and_a_forgotten_answer_is_looked_up_again() {
        let (dns, looks) = fake(|n| if n == 0 { Err(io::Error::other("lost")) } else { loopback() });
        assert!(first(&dns).await.is_err());
        assert!(first(&dns).await.is_ok());
        assert!(first(&dns).await.is_ok());
        assert_eq!(looks.load(Ordering::SeqCst), 2);
        dns.forget("media.example");
        assert!(first(&dns).await.is_ok());
        assert_eq!(looks.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_lookup_with_no_answer_asks_again_after_a_second_and_takes_the_first_answer() {
        let (dns, looks) = fake(|n| {
            if n == 0 {
                std::thread::sleep(Duration::from_secs(30));
            }
            loopback()
        });
        let began = Instant::now();
        let waits: Vec<_> = (0..16).map(|_| tokio::spawn(first_of(dns.clone()))).collect();
        for wait in waits {
            assert!(wait.await.unwrap().is_ok());
        }
        let took = began.elapsed();
        assert!(took >= ASK_AGAIN && took < ASK_AGAIN + Duration::from_millis(500), "{took:?}");
        assert_eq!(looks.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn the_runtime_ends_at_once_while_a_lookup_hangs() {
        let (dns, _) = fake(|_| {
            std::thread::sleep(Duration::from_secs(60));
            loopback()
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let lookup = tokio::spawn(first_of(dns));
            tokio::time::sleep(Duration::from_millis(1200)).await;
            assert!(!lookup.is_finished());
        });
        let began = Instant::now();
        drop(runtime);
        assert!(began.elapsed() < Duration::from_millis(500), "{:?}", began.elapsed());
    }
}
