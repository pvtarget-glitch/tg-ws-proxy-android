//! Domain inventory is shared; chat and media observations are independent.
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use rand::seq::SliceRandom;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
struct DomainScore {
    failures: u32,
    successes: u32,
    penalty: u8,
}

#[derive(Default)]
struct RoutePool {
    preferred: HashMap<i32, String>,
    scores: HashMap<(i32, String), DomainScore>,
    cursor: HashMap<i32, usize>,
}

pub struct Balancer {
    domains: Vec<String>,
    chat: RoutePool,
    media: RoutePool,
}

pub static BALANCER: Lazy<RwLock<Balancer>> = Lazy::new(|| RwLock::new(Balancer::new()));

impl Balancer {
    pub fn new() -> Self {
        Self { domains: Vec::new(), chat: RoutePool::default(), media: RoutePool::default() }
    }

    pub fn reset_network_health(&mut self) {
        self.chat = RoutePool::default();
        self.media = RoutePool::default();
    }

    pub fn update_domains_list(&mut self, domains_list: &[String]) {
        let mut seen = HashSet::new();
        let domains: Vec<String> = domains_list.iter()
            .map(|d| crate::cfproxy::cf_domain_key(d))
            .filter(|d| !d.is_empty() && seen.insert(d.clone()))
            .collect();
        if domains.is_empty() { return; }
        let current: HashSet<&str> = self.domains.iter().map(String::as_str).collect();
        let next: HashSet<&str> = domains.iter().map(String::as_str).collect();
        if current == next { return; }

        self.domains = domains;
        let retained: HashSet<&str> = self.domains.iter().map(String::as_str).collect();
        for pool in [&mut self.chat, &mut self.media] {
            pool.preferred.retain(|_, domain| retained.contains(domain.as_str()));
            pool.scores.retain(|(_, domain), _| retained.contains(domain.as_str()));
            pool.cursor.clear();
        }
    }

    pub fn update_domain_for_dc(&mut self, dc_id: i32, domain: &str) -> bool {
        if self.chat.preferred.get(&dc_id).map(String::as_str) == Some(domain) {
            return false;
        }
        self.chat.preferred.insert(dc_id, domain.to_owned());
        true
    }

    pub fn record_outcome(&mut self, dc: i32, media: bool, domain: &str, failed: bool) {
        if !self.domains.iter().any(|d| d == domain) { return; }
        let pool = if media { &mut self.media } else { &mut self.chat };
        let score = pool.scores.entry((dc, domain.to_owned())).or_default();
        if failed {
            score.failures = score.failures.saturating_add(1);
            score.penalty = score.penalty.saturating_add(2).min(8);
        } else {
            score.successes = score.successes.saturating_add(1);
            score.penalty = score.penalty.saturating_sub(1);
        }
        crate::ldebug!("ARCH CF_SCORE dc={} media={} domain={} failures={} successes={} penalty={}",
            dc, media, domain, score.failures, score.successes, score.penalty);
    }

    pub fn get_domains_for_dc(&self, dc_id: i32) -> Vec<String> {
        let mut domains = self.domains.clone();
        let mut rng = rand::thread_rng();
        domains.shuffle(&mut rng);
        let preferred = self.chat.preferred.get(&dc_id);
        // Keep the known chat route sticky within its score tier.
        domains.sort_by_key(|domain| {
            let penalty = self.chat.scores.get(&(dc_id, domain.clone())).map_or(0, |s| s.penalty);
            (penalty, preferred != Some(domain))
        });
        domains
    }

    pub fn next_media_domains(&mut self, dc: i32) -> Vec<String> {
        let mut domains = self.domains.clone();
        if domains.is_empty() { return domains; }
        let cursor = self.media.cursor.entry(dc).or_insert(0);
        let offset = *cursor % domains.len();
        *cursor = (offset + 1) % domains.len();
        domains.rotate_left(offset);
        // Stable sort preserves round-robin ordering among equally rated routes.
        // Penalized routes remain eligible after their individual cooldown.
        domains.sort_by_key(|domain| {
            self.media.scores.get(&(dc, domain.clone())).map_or(0, |s| s.penalty)
        });
        domains
    }
}
