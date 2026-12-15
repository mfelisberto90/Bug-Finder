//! Route inventory and per-route hourly metrics (validation, merging, percentiles).
//!
//! The Imob ON side pushes a route inventory (`PUT .../routes/`) and 60 s latency
//! summaries (`POST .../route-metrics/`). Everything here is pure so it can be
//! unit-tested without a database.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

pub const MAX_INVENTORY_ROUTES: usize = 2000;
pub const MAX_METRIC_ROUTES: usize = 500;
pub const MAX_INVENTORY_BODY_BYTES: usize = 256 * 1024;
pub const MAX_METRICS_BODY_BYTES: usize = 64 * 1024;
pub const MAX_METRIC_INT: i64 = 10_000_000;
pub const MAX_WINDOW_MS: i64 = 3_600_000;
pub const HOUR_MS: i64 = 3_600_000;
/// Oldest accepted `window_start_ms` relative to now.
pub const MAX_WINDOW_AGE_MS: i64 = 2 * HOUR_MS;
/// Furthest accepted `window_end_ms` relative to now (clock skew allowance).
pub const MAX_WINDOW_FUTURE_MS: i64 = 5 * 60_000;
/// Identical bodies for the same window are ignored for this long.
pub const DEDUPE_TTL_MS: i64 = 24 * HOUR_MS;
pub const UNMATCHED_METHOD: &str = "*";
pub const UNMATCHED_PATH: &str = "UNMATCHED";
pub const BUCKET_COUNT: usize = 12;
/// Upper bound (ms) of each latency bucket; the last bucket is open-ended and
/// reported as 30000 with `p95_over = true`.
pub const BUCKET_UPPER_MS: [i64; BUCKET_COUNT] = [
    10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000, 30000,
];
const ALLOWED_METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteInventoryRowIn {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub zone: String,
    #[serde(default)]
    pub no_test: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteInventoryBody {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub generated_at: Option<String>,
    pub routes: Vec<RouteInventoryRowIn>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteMetricRowIn {
    pub method: String,
    pub path: String,
    pub count: i64,
    pub c2xx: i64,
    pub c4xx: i64,
    pub c5xx: i64,
    #[serde(default)]
    pub dropped: i64,
    pub buckets: Vec<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteMetricsBody {
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub routes: Vec<RouteMetricRowIn>,
}

/// Validated metric row, ready to be summed into an hourly row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteMetricRow {
    pub method: String,
    pub path: String,
    pub count: i64,
    pub c2xx: i64,
    pub c4xx: i64,
    pub c5xx: i64,
    pub dropped: i64,
    pub buckets: [i64; BUCKET_COUNT],
}

impl RouteMetricRow {
    fn add(&mut self, other: &RouteMetricRow) {
        self.count += other.count;
        self.c2xx += other.c2xx;
        self.c4xx += other.c4xx;
        self.c5xx += other.c5xx;
        self.dropped += other.dropped;
        for (a, b) in self.buckets.iter_mut().zip(other.buckets.iter()) {
            *a += *b;
        }
    }
}

pub fn is_valid_method(m: &str) -> bool {
    ALLOWED_METHODS.contains(&m)
}

pub fn validate_path(p: &str) -> Result<(), String> {
    if !p.starts_with('/') {
        return Err("path must start with '/'".into());
    }
    if p.len() > 256 {
        return Err("path longer than 256 chars".into());
    }
    if !p.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err("path must be visible ASCII without spaces".into());
    }
    Ok(())
}

fn validate_zone(z: &str) -> Result<(), String> {
    if z.len() > 64 {
        return Err("zone longer than 64 chars".into());
    }
    if !z
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("zone must match [a-z0-9_]".into());
    }
    Ok(())
}

/// Validate the inventory body and return the rows (deduplication is an error).
pub fn validate_inventory(body: RouteInventoryBody) -> Result<Vec<RouteInventoryRowIn>, String> {
    for (label, v) in [
        ("source", &body.source),
        ("generated_at", &body.generated_at),
    ] {
        if v.as_deref().is_some_and(|s| s.len() > 128) {
            return Err(format!("{label} longer than 128 chars"));
        }
    }
    if body.routes.is_empty() {
        return Err("routes must not be empty".into());
    }
    if body.routes.len() > MAX_INVENTORY_ROUTES {
        return Err(format!("at most {MAX_INVENTORY_ROUTES} routes allowed"));
    }
    let mut seen: HashSet<(&str, &str)> = HashSet::with_capacity(body.routes.len());
    for (i, r) in body.routes.iter().enumerate() {
        if !is_valid_method(&r.method) {
            return Err(format!("routes[{i}].method invalid"));
        }
        validate_path(&r.path).map_err(|e| format!("routes[{i}].{e}"))?;
        validate_zone(&r.zone).map_err(|e| format!("routes[{i}].{e}"))?;
        if !seen.insert((r.method.as_str(), r.path.as_str())) {
            return Err(format!("routes[{i}] duplicates an earlier method+path"));
        }
    }
    Ok(body.routes)
}

fn check_int(label: &str, i: usize, v: i64) -> Result<(), String> {
    if !(0..=MAX_METRIC_INT).contains(&v) {
        return Err(format!(
            "routes[{i}].{label} out of range 0..={MAX_METRIC_INT}"
        ));
    }
    Ok(())
}

/// Validate a metrics body. `now_ms` bounds how far in the future a window may be.
pub fn validate_metrics(
    body: RouteMetricsBody,
    now_ms: i64,
) -> Result<(i64, Vec<RouteMetricRow>), String> {
    let span = body.window_end_ms.saturating_sub(body.window_start_ms);
    if body.window_start_ms < 0 || !(1..=MAX_WINDOW_MS).contains(&span) {
        return Err("window_end_ms - window_start_ms must be within 1..=3600000".into());
    }
    if body.window_start_ms < now_ms - MAX_WINDOW_AGE_MS {
        return Err("window_start_ms is older than 2 hours".into());
    }
    if body.window_end_ms > now_ms + MAX_WINDOW_FUTURE_MS {
        return Err("window_end_ms is more than 5 minutes in the future".into());
    }
    if body.routes.len() > MAX_METRIC_ROUTES {
        return Err(format!("at most {MAX_METRIC_ROUTES} routes allowed"));
    }
    let mut out = Vec::with_capacity(body.routes.len());
    for (i, r) in body.routes.into_iter().enumerate() {
        let is_unmatched = r.method == UNMATCHED_METHOD && r.path == UNMATCHED_PATH;
        if !is_unmatched {
            if !is_valid_method(&r.method) {
                return Err(format!("routes[{i}].method invalid"));
            }
            validate_path(&r.path).map_err(|e| format!("routes[{i}].{e}"))?;
        }
        check_int("count", i, r.count)?;
        check_int("c2xx", i, r.c2xx)?;
        check_int("c4xx", i, r.c4xx)?;
        check_int("c5xx", i, r.c5xx)?;
        check_int("dropped", i, r.dropped)?;
        if r.buckets.len() != BUCKET_COUNT {
            return Err(format!("routes[{i}].buckets must have exactly 12 items"));
        }
        let mut buckets = [0i64; BUCKET_COUNT];
        for (j, v) in r.buckets.iter().enumerate() {
            check_int("buckets", i, *v)?;
            buckets[j] = *v;
        }
        if buckets.iter().sum::<i64>() != r.count {
            return Err(format!("routes[{i}].buckets must sum to count"));
        }
        if r.c2xx + r.c4xx + r.c5xx > r.count {
            return Err(format!("routes[{i}] c2xx+c4xx+c5xx exceeds count"));
        }
        out.push(RouteMetricRow {
            method: r.method,
            path: r.path,
            count: r.count,
            c2xx: r.c2xx,
            c4xx: r.c4xx,
            c5xx: r.c5xx,
            dropped: r.dropped,
            buckets,
        });
    }
    let hour_ts = body.window_start_ms - body.window_start_ms.rem_euclid(HOUR_MS);
    Ok((hour_ts, out))
}

/// Map rows whose (method, path) is not in the inventory to the UNMATCHED row and
/// merge duplicate keys. Returns the merged rows and how many input rows were unmatched.
pub fn merge_against_inventory(
    rows: Vec<RouteMetricRow>,
    inventory: &HashSet<(String, String)>,
) -> (Vec<RouteMetricRow>, usize) {
    let mut unmatched = 0usize;
    let mut merged: HashMap<(String, String), RouteMetricRow> = HashMap::new();
    for mut r in rows {
        let known = inventory.contains(&(r.method.clone(), r.path.clone()));
        let is_special = r.method == UNMATCHED_METHOD && r.path == UNMATCHED_PATH;
        if !known || is_special {
            unmatched += 1;
            r.method = UNMATCHED_METHOD.to_string();
            r.path = UNMATCHED_PATH.to_string();
        }
        match merged.get_mut(&(r.method.clone(), r.path.clone())) {
            Some(acc) => acc.add(&r),
            None => {
                merged.insert((r.method.clone(), r.path.clone()), r);
            }
        }
    }
    let mut v: Vec<RouteMetricRow> = merged.into_values().collect();
    v.sort_by(|a, b| (&a.method, &a.path).cmp(&(&b.method, &b.path)));
    (v, unmatched)
}

/// Summed metrics for one route inside the query window.
#[derive(Debug, Clone, Default)]
pub struct RouteAgg {
    pub count: i64,
    pub c2xx: i64,
    pub c4xx: i64,
    pub c5xx: i64,
    pub buckets: [i64; BUCKET_COUNT],
    pub last_seen_ms: i64,
}

/// Open-issue summary for one route, keyed by "<METHOD> <path>".
#[derive(Debug, Clone)]
pub struct RouteIssueAgg {
    pub open_issues: i64,
    pub last_issue_id: i64,
}

#[derive(Debug, Clone)]
pub struct RouteInventoryRow {
    pub method: String,
    pub path: String,
    pub zone: String,
    pub no_test: bool,
}

/// Outcome of a metrics POST.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteIngestOutcome {
    pub accepted: usize,
    pub unmatched: usize,
    pub duplicate: bool,
}

/// Raw data a storage backend returns for the GET endpoint.
#[derive(Debug, Clone, Default)]
pub struct RouteRawData {
    pub inventory: Vec<RouteInventoryRow>,
    pub metrics: HashMap<(String, String), RouteAgg>,
    pub issues: HashMap<String, RouteIssueAgg>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RouteStatDto {
    pub method: String,
    pub path: String,
    pub zone: String,
    pub no_test: bool,
    pub count: i64,
    pub c2xx: i64,
    pub c4xx: i64,
    pub c5xx: i64,
    pub error_rate_5xx: f64,
    pub p50_ms: Option<i64>,
    pub p95_ms: Option<i64>,
    pub p50_over: bool,
    pub p95_over: bool,
    pub open_issues: i64,
    pub last_issue_id: Option<String>,
    pub last_seen_ms: Option<i64>,
}

/// Upper bound of the bucket that holds the `pct` percentile (bucket index and ms).
pub fn percentile_bucket(buckets: &[i64; BUCKET_COUNT], count: i64, pct: u32) -> Option<usize> {
    if count <= 0 {
        return None;
    }
    let rank = (count * i64::from(pct) + 99) / 100;
    let rank = rank.max(1);
    let mut cum = 0i64;
    for (i, b) in buckets.iter().enumerate() {
        cum += *b;
        if cum >= rank {
            return Some(i);
        }
    }
    Some(BUCKET_COUNT - 1)
}

pub fn build_route_stats(raw: RouteRawData) -> Vec<RouteStatDto> {
    let mut out = Vec::with_capacity(raw.inventory.len() + 1);
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mk = |method: &str, path: &str, zone: &str, no_test: bool, raw: &RouteRawData| {
        let agg = raw
            .metrics
            .get(&(method.to_string(), path.to_string()))
            .cloned()
            .unwrap_or_default();
        let issue = raw.issues.get(&format!("{method} {path}"));
        let p50 = percentile_bucket(&agg.buckets, agg.count, 50);
        let p95 = percentile_bucket(&agg.buckets, agg.count, 95);
        let rate = if agg.count > 0 {
            ((agg.c5xx as f64 / agg.count as f64) * 10_000.0).round() / 10_000.0
        } else {
            0.0
        };
        RouteStatDto {
            method: method.to_string(),
            path: path.to_string(),
            zone: zone.to_string(),
            no_test,
            count: agg.count,
            c2xx: agg.c2xx,
            c4xx: agg.c4xx,
            c5xx: agg.c5xx,
            error_rate_5xx: rate,
            p50_ms: p50.map(|i| BUCKET_UPPER_MS[i]),
            p95_ms: p95.map(|i| BUCKET_UPPER_MS[i]),
            p50_over: p50 == Some(BUCKET_COUNT - 1),
            p95_over: p95 == Some(BUCKET_COUNT - 1),
            open_issues: issue.map(|i| i.open_issues).unwrap_or(0),
            last_issue_id: issue.map(|i| i.last_issue_id.to_string()),
            last_seen_ms: (agg.count > 0 && agg.last_seen_ms > 0).then_some(agg.last_seen_ms),
        }
    };
    for r in &raw.inventory {
        if seen.insert((r.method.clone(), r.path.clone())) {
            out.push(mk(&r.method, &r.path, &r.zone, r.no_test, &raw));
        }
    }
    if raw
        .metrics
        .get(&(UNMATCHED_METHOD.to_string(), UNMATCHED_PATH.to_string()))
        .is_some_and(|a| a.count > 0)
        || raw.issues.contains_key("* UNMATCHED")
    {
        out.push(mk(UNMATCHED_METHOD, UNMATCHED_PATH, "", false, &raw));
    }
    out.sort_by(|a, b| {
        b.c5xx
            .cmp(&a.c5xx)
            .then(b.count.cmp(&a.count))
            .then_with(|| (&a.method, &a.path).cmp(&(&b.method, &b.path)))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(method: &str, path: &str, count: i64, buckets: [i64; 12]) -> RouteMetricRow {
        RouteMetricRow {
            method: method.into(),
            path: path.into(),
            count,
            c2xx: count,
            c4xx: 0,
            c5xx: 0,
            dropped: 0,
            buckets,
        }
    }

    #[test]
    fn percentile_uses_bucket_upper_bound() {
        // 100 requests: 50 in <=10ms, 45 in <=100ms, 5 in <=500ms
        let b = [50, 0, 0, 45, 0, 5, 0, 0, 0, 0, 0, 0];
        assert_eq!(percentile_bucket(&b, 100, 50), Some(0));
        assert_eq!(percentile_bucket(&b, 100, 95), Some(3));
        assert_eq!(percentile_bucket(&b, 100, 99), Some(5));
        assert_eq!(percentile_bucket(&b, 0, 95), None);
    }

    #[test]
    fn open_ended_bucket_is_flagged() {
        let b = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10];
        let mut raw = RouteRawData::default();
        raw.inventory.push(RouteInventoryRow {
            method: "GET".into(),
            path: "/a".into(),
            zone: "z".into(),
            no_test: false,
        });
        raw.metrics.insert(
            ("GET".into(), "/a".into()),
            RouteAgg {
                count: 10,
                buckets: b,
                last_seen_ms: 5,
                ..Default::default()
            },
        );
        let out = build_route_stats(raw);
        assert_eq!(out[0].p95_ms, Some(30000));
        assert!(out[0].p95_over);
    }

    #[test]
    fn merge_sends_unknown_routes_to_unmatched_and_sums() {
        let inv: HashSet<(String, String)> = [("GET".to_string(), "/a".to_string())].into();
        let mut b1 = [0; 12];
        b1[1] = 2;
        let rows = vec![
            row("GET", "/a", 2, b1),
            row("GET", "/zzz", 2, b1),
            row("*", "UNMATCHED", 2, b1),
        ];
        let (merged, unmatched) = merge_against_inventory(rows, &inv);
        assert_eq!(unmatched, 2);
        assert_eq!(merged.len(), 2);
        let un = merged.iter().find(|r| r.path == "UNMATCHED").unwrap();
        assert_eq!(un.count, 4);
        assert_eq!(un.buckets[1], 4);
    }

    #[test]
    fn metrics_validation_rules() {
        let ok = |buckets: Vec<i64>, count: i64| RouteMetricsBody {
            window_start_ms: 1_765_836_000_000,
            window_end_ms: 1_765_836_060_000,
            routes: vec![RouteMetricRowIn {
                method: "GET".into(),
                path: "/a".into(),
                count,
                c2xx: count,
                c4xx: 0,
                c5xx: 0,
                dropped: 0,
                buckets,
            }],
        };
        let now = 1_765_836_100_000;
        assert!(validate_metrics(ok(vec![1; 12], 12), now).is_ok());
        assert!(validate_metrics(ok(vec![1; 11], 11), now).is_err());
        assert!(validate_metrics(ok(vec![1; 12], 13), now).is_err());
        let mut neg = vec![1; 12];
        neg[0] = -1;
        assert!(validate_metrics(ok(neg, 10), now).is_err());
        let mut bad_window = ok(vec![1; 12], 12);
        bad_window.window_end_ms = bad_window.window_start_ms;
        assert!(validate_metrics(bad_window, now).is_err());
        let mut too_old = ok(vec![1; 12], 12);
        too_old.window_start_ms = now - MAX_WINDOW_AGE_MS - 1;
        too_old.window_end_ms = too_old.window_start_ms + 60_000;
        assert!(validate_metrics(too_old, now).is_err());
        let mut future = ok(vec![1; 12], 12);
        future.window_start_ms = now + MAX_WINDOW_FUTURE_MS;
        future.window_end_ms = future.window_start_ms + 60_000;
        assert!(validate_metrics(future, now).is_err());
        let (hour, _) = validate_metrics(ok(vec![1; 12], 12), now).unwrap();
        assert_eq!(hour % HOUR_MS, 0);
    }

    #[test]
    fn inventory_validation_rules() {
        let mk = |routes: Vec<(&str, &str, &str)>| RouteInventoryBody {
            source: None,
            generated_at: None,
            routes: routes
                .into_iter()
                .map(|(m, p, z)| RouteInventoryRowIn {
                    method: m.into(),
                    path: p.into(),
                    zone: z.into(),
                    no_test: false,
                })
                .collect(),
        };
        assert!(validate_inventory(mk(vec![("GET", "/a/:id", "crm_x")])).is_ok());
        assert!(validate_inventory(mk(vec![("get", "/a", "")])).is_err());
        assert!(validate_inventory(mk(vec![("GET", "a", "")])).is_err());
        assert!(validate_inventory(mk(vec![("GET", "/a b", "")])).is_err());
        assert!(validate_inventory(mk(vec![("GET", "/a", "Bad Zone")])).is_err());
        assert!(validate_inventory(mk(vec![("GET", "/a", ""), ("GET", "/a", "")])).is_err());
        assert!(validate_inventory(mk(vec![])).is_err());
    }
}
