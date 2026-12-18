//! Synthetic boundary tests that also run from an extracted package.

use std::time::Duration;

use crate::{DirectoryUrl, Limits, ProviderId, RoutingPolicy, Scope};

mod directory;
mod fields;
mod json;
mod problem;
mod retry;

fn limits() -> Limits {
    Limits::new(Duration::from_secs(2), Duration::from_secs(10)).unwrap()
}

fn routing(limits: &Limits) -> RoutingPolicy {
    let directory = DirectoryUrl::new("https://ca.example/directory", limits).unwrap();
    RoutingPolicy::new(Scope::new(ProviderId::new([1; 16]).unwrap(), 1, directory))
}
