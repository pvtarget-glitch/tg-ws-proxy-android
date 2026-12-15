//! One independent WSS connection per Telegram DC. Other sessions never
//! queue behind this experiment. State belongs to the current network.
use parking_lot::Mutex;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
struct State {
    busy: bool,
    alternate: bool,
    retry: Option<Instant>,
}

#[derive(Default)]
pub struct Routes([Mutex<State>; 5]);

pub struct Trial<'a> {
    state: &'a Mutex<State>,
    pub host: String,
}

impl Routes {
    pub fn try_start(&self, dc: i32) -> Option<Trial<'_>> {
        let dc = crate::config::DC_OVERRIDES.get(&dc).copied().unwrap_or(dc);
        if !(1..=5).contains(&dc) { return None; }
        let state = &self.0[dc as usize - 1];
        let mut s = state.lock();
        if s.busy || s.retry.is_some_and(|at| Instant::now() < at) { return None; }
        s.busy = true;
        let suffix = if s.alternate { "" } else { "-1" };
        Some(Trial { state, host: format!("kws{dc}{suffix}.web.telegram.org") })
    }
}

impl Trial<'_> {
    pub fn failed(&self) {
        let mut s = self.state.lock();
        s.alternate = !s.alternate;
        s.retry = Some(Instant::now() + Duration::from_secs(90));
    }
}

impl Drop for Trial<'_> {
    fn drop(&mut self) { self.state.lock().busy = false; }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn alpha1_direct_trial_is_bounded_and_network_scoped() {
        let routes = Routes::default();
        for dc in [i32::MIN, -1, 0, 6, 204] { assert!(routes.try_start(dc).is_none()); }
        let trial = routes.try_start(203).unwrap();
        assert_eq!(trial.host, "kws2-1.web.telegram.org");
        assert!(routes.try_start(2).is_none());
        assert!(routes.try_start(4).is_some());
        trial.failed();
        drop(trial);
        tokio::time::advance(Duration::from_secs(89)).await;
        assert!(routes.try_start(2).is_none());
        assert!(Routes::default().try_start(2).is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(routes.try_start(2).unwrap().host, "kws2.web.telegram.org");
        assert!(routes.try_start(2).is_some());
    }
}
