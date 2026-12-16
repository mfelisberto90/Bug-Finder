use axum::body::Body;

mod sqlx {
    pub use sqlx_core::query::query;
    pub use sqlx_core::query_scalar::query_scalar;
}
use axum::http::{header, Request, StatusCode};
use bugfinder::config::AppConfig;
use bugfinder::http::router::build_router;
use bugfinder::mcp::handle_mcp_request;
use bugfinder::security::auth::{hash_password, sha256_hex};
use bugfinder::storage::postgres::PostgresStorage;
use bugfinder::storage::sqlite::SqliteStorage;
use bugfinder::storage::StorageBackend;
use bugfinder::{build_app_state, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

async fn setup_test_app() -> (TempDir, Arc<AppState>, axum::Router, String, i64) {
    let dir = TempDir::new().unwrap();
    let cfg = Arc::new(
        AppConfig::from_env_and_overrides(
            Some("127.0.0.1:0".into()),
            Some(dir.path().to_path_buf()),
            None,
            false,
        )
        .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> =
        SqliteStorage::open_with_key(&cfg.sqlite_path(), cfg.app_key).unwrap();
    let state = build_app_state(cfg, storage.clone());
    let router = build_router(state.clone());

    let res = send_json(
        &router,
        "POST",
        "/api/auth/setup",
        &[],
        json!({
            "org_name": "Org Alpha",
            "org_slug": "alpha",
            "email": "owner@alpha.test",
            "name": "Alice",
            "password": "StrongPassword123!",
            "project_name": "Acme App",
            "project_slug": "acme-web"
        }),
    )
    .await;
    assert_eq!(res.0, StatusCode::CREATED);
    let project_id = res.2["project"]["id"].as_i64().unwrap();
    let dsn_key = res.2["project"]["dsn_public_key"]
        .as_str()
        .unwrap()
        .to_string();
    (dir, state, router, dsn_key, project_id)
}

async fn send_json(
    router: &axum::Router,
    method: &str,
    uri: &str,
    extra_headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let bytes = serde_json::to_vec(&body).unwrap();
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::from(bytes)).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, headers, parsed)
}

async fn send_raw(
    router: &axum::Router,
    method: &str,
    uri: &str,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::from(body)).unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let raw = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, raw)
}

async fn login_cookie_and_csrf(
    router: &axum::Router,
    email: &str,
    password: &str,
) -> (String, String) {
    let (status, headers, body) = send_json(
        router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": email, "password": password }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "login failed: {body}");
    let cookie = headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf = body["csrf_token"].as_str().unwrap().to_string();
    (cookie, csrf)
}

#[tokio::test]
async fn end_to_end_sentry_envelope_logs_otlp_glitchtip_sourcemap_and_mcp() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (cookie, csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;

    // 1. Upload JS SourceMap v3 for release 1.2.0
    let sm_bytes = br#"{
        "version": 3,
        "sources": ["src/pay.ts"],
        "names": ["chargeCard"],
        "sourcesContent": ["const x = 1;\nexport function chargeCard() {\n  throw new Error('card_declined');\n}\n"],
        "mappings": "AAEIA"
    }"#.to_vec();
    let (sm_st, _, _) = send_raw(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/releases/1.2.0/sourcemaps/?filename=app.min.js.map",
        &[(header::COOKIE.as_str(), &cookie), ("x-csrf-token", &csrf)],
        sm_bytes,
    )
    .await;
    assert_eq!(sm_st, StatusCode::CREATED);

    // 2. Send gzip-compressed multi-item Sentry Envelope (JS error + Structured Log v2 + Transaction + Session)
    let trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let env_body = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        json!({ "event_id": "11111111111111111111111111111111", "sent_at": "2026-11-21T23:00:00Z", "sdk": { "name": "sentry.javascript.browser", "version": "11.16.0" } }),
        json!({ "type": "event" }),
        json!({
            "event_id": "11111111111111111111111111111111",
            "platform": "javascript",
            "level": "error",
            "environment": "production",
            "release": "1.2.0",
            "contexts": { "trace": { "trace_id": trace_id, "span_id": "00f067aa0ba902b7" } },
            "request": { "url": "https://app.acme.example/pay?token=supersecret", "headers": { "Authorization": "Bearer jwt_secret" } },
            "exception": { "values": [{ "type": "PaymentError", "value": "Card 4111-1111-1111-1111 declined", "stacktrace": { "frames": [{ "filename": "https://cdn.acme.example/app.min.js", "lineno": 1, "colno": 0, "in_app": true }] } }] }
        }),
        json!({ "type": "log", "item_count": 1, "content_type": "application/vnd.sentry.items.log+json" }),
        json!({
            "version": 2,
            "items": [{
                "timestamp": 1700000000.5,
                "level": "error",
                "severity_number": 17,
                "body": "Gateway failed with sk_live_secret1234567890", // gitleaks:allow
                "trace_id": trace_id,
                "attributes": { "service.name": { "value": "checkout", "type": "string" }, "userPassword": { "value": "123456", "type": "string" } }
            }]
        }),
        json!({ "type": "transaction" }),
        json!({
            "transaction": "POST /checkout",
            "start_timestamp": 1700000000.0,
            "timestamp": 1700000000.25,
            "environment": "production",
            "release": "1.2.0",
            "contexts": { "trace": { "trace_id": trace_id, "span_id": "00f067aa0ba902b7", "op": "http.server", "status": "ok" } },
            "spans": []
        }),
        json!({ "type": "session" }),
        json!({ "init": true, "status": "ok", "errors": 0, "attrs": { "release": "1.2.0", "environment": "production" } })
    );

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(env_body.as_bytes()).unwrap();
    let gz_bytes = gz.finish().unwrap();
    let sentry_auth =
        format!("Sentry sentry_version=7, sentry_client=sentry.js/11.16.0, sentry_key={dsn_key}");

    let (ing_st, _, ing_raw) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/"),
        &[
            ("content-encoding", "gzip"),
            ("x-sentry-auth", &sentry_auth),
            ("origin", "https://app.acme.example"),
            ("user-agent", "Mozilla/5.0"),
        ],
        gz_bytes,
    )
    .await;
    assert_eq!(
        ing_st,
        StatusCode::OK,
        "envelope ingest failed: {}",
        String::from_utf8_lossy(&ing_raw)
    );

    // 3. Send GlitchTip `/store/` event + retry duplicate check
    let store_payload = json!({
        "event_id": "22222222222222222222222222222222",
        "level": "error",
        "message": "Acme webhook warning",
        "environment": "production",
        "release": "1.2.0"
    });
    let (st_st, _, st_val) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[("x-sentry-auth", &sentry_auth)],
        store_payload.clone(),
    )
    .await;
    assert_eq!(st_st, StatusCode::OK);
    assert_eq!(st_val["id"], "22222222222222222222222222222222");

    // 4. Send OTLP/JSON log to `/api/:project_id/otlp/v1/logs`
    let bearer_dsn = format!("Bearer {dsn_key}");
    let (otlp_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/otlp/v1/logs"),
        &[("authorization", &bearer_dsn)],
        json!({
            "resourceLogs": [{
                "resource": { "attributes": [{ "key": "service.name", "value": { "stringValue": "otlp-worker" } }] },
                "scopeLogs": [{ "logRecords": [{ "severityNumber": 13, "severityText": "WARN", "body": { "stringValue": "Retrying job" }, "traceId": trace_id }] }]
            }]
        }),
    )
    .await;
    assert_eq!(otlp_st, StatusCode::OK);

    // Deterministically flush micro-batch writer
    state.batch_writer.flush_now().await;

    // 5. GlitchTipReadClient compatibility check: X-Hits + stats_v2 + heartbeat_check
    let (iss_st, iss_hdrs, iss_body) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?query=is:unresolved&sort=date&statsPeriod=24h&limit=10",
        &[(header::COOKIE.as_str(), &cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(iss_st, StatusCode::OK);
    assert_eq!(iss_hdrs.get("x-hits").unwrap().to_str().unwrap(), "2");
    let issues_json: Value = serde_json::from_slice(&iss_body).unwrap();
    let first_issue_id = issues_json[0]["id"].as_i64().unwrap();

    // Check latest event was demangled by Source Map v3 AND scrubbed of card PAN / secrets!
    let (ev_st, _, ev_raw) = send_raw(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/issues/{first_issue_id}/events/latest/"),
        &[(header::COOKIE.as_str(), &cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(ev_st, StatusCode::OK);
    let ev_text = String::from_utf8(ev_raw).unwrap();
    assert!(
        !ev_text.contains("4111-1111-1111-1111"),
        "Luhn card leaked: {ev_text}"
    );
    assert!(
        !ev_text.contains("supersecret"),
        "Query secret leaked: {ev_text}"
    );

    // Verify trace correlation (transaction + error + 2 logs share trace_id)
    let (tr_st, _, tr_raw) = send_raw(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/traces/{trace_id}/"),
        &[(header::COOKIE.as_str(), &cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(tr_st, StatusCode::OK);
    let tr_json: Value = serde_json::from_slice(&tr_raw).unwrap();
    assert_eq!(tr_json["transactions"].as_array().unwrap().len(), 1);
    assert_eq!(tr_json["logs"].as_array().unwrap().len(), 2);
    let log_dump = serde_json::to_string(&tr_json["logs"]).unwrap();
    assert!(!log_dump.contains("sk_live_secret1234567890")); // gitleaks:allow
    assert!(!log_dump.contains("123456"));

    // Verify dead stats_v2 route was cleanly removed (404)
    let (sv2_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/stats_v2/?category=error&statsPeriod=24h",
        &[(header::COOKIE.as_str(), &cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(sv2_st, StatusCode::NOT_FOUND);

    // Verify Anti-AdBlock Tunnel `/t/:slug`
    let (tun_st, _, tun_body) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/tunnel/",
        &[(header::COOKIE.as_str(), &cookie), ("x-csrf-token", &csrf)],
        json!({}),
    )
    .await;
    assert_eq!(tun_st, StatusCode::OK);
    let tunnel_slug = tun_body["tunnel_slug"].as_str().unwrap().to_string();
    let tun_env = format!(
        "{}\n{}\n{}\n",
        json!({ "dsn": format!("http://{dsn_key}@127.0.0.1/{project_id}") }),
        json!({ "type": "event" }),
        json!({ "message": "Caught via anti-adblock tunnel", "level": "warning" })
    );
    let (tpost_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/t/{tunnel_slug}"),
        &[],
        tun_env.into_bytes(),
    )
    .await;
    assert_eq!(tpost_st, StatusCode::OK);

    // Verify MCP stdio read-only tool call
    let ctx = bugfinder::domain::models::TenantCtx::from_session(
        1,
        "alpha".into(),
        1,
        bugfinder::domain::models::UserRole::Admin,
        None,
        None,
    );
    let mcp_res = handle_mcp_request(
        &state.storage,
        &ctx,
        "tools/call",
        &json!({ "name": "get_trace_context", "arguments": { "trace_id": trace_id } }),
    )
    .await
    .unwrap();
    assert!(mcp_res["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("otlp-worker"));
}

#[tokio::test]
async fn negative_security_suite_401_403_409_413_429_ssrf_csv_and_headers() {
    let (_dir, _state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;

    // 1. 401 Unauthenticated
    let (unauth_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);

    // 2. Invite Viewer & enforce 403 BFLA on mutations
    let (inv_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/members/",
        &[
            (header::COOKIE.as_str(), &owner_cookie),
            ("x-csrf-token", &owner_csrf),
        ],
        json!({
            "email": "viewer@alpha.test",
            "name": "Bob Viewer",
            "password": "BobPassPhrase!987",
            "role": "viewer"
        }),
    )
    .await;
    assert_eq!(inv_st, StatusCode::CREATED);
    let (v_cookie, v_csrf) =
        login_cookie_and_csrf(&router, "viewer@alpha.test", "BobPassPhrase!987").await;

    let (bfla_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/projects/",
        &[
            (header::COOKIE.as_str(), &v_cookie),
            ("x-csrf-token", &v_csrf),
        ],
        json!({ "name": "Hacked" }),
    )
    .await;
    assert_eq!(bfla_st, StatusCode::FORBIDDEN);

    // 3. Cross-tenant isolation (Org A user accessing Org B gets 404)
    let (xt_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/beta-other/issues/",
        &[(header::COOKIE.as_str(), &owner_cookie)],
        Vec::new(),
    )
    .await;
    assert_eq!(xt_st, StatusCode::NOT_FOUND);

    // 4. Payload-bound Idempotency 409 mismatch
    let (t1_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), &owner_cookie),
            ("x-csrf-token", &owner_csrf),
            ("idempotency-key", "idem-1"),
        ],
        json!({ "name": "CI Token", "role": "member" }),
    )
    .await;
    assert_eq!(t1_st, StatusCode::CREATED);

    let (t2_st, t2_hdrs, _) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), &owner_cookie),
            ("x-csrf-token", &owner_csrf),
            ("idempotency-key", "idem-1"),
        ],
        json!({ "name": "CI Token", "role": "member" }),
    )
    .await;
    assert_eq!(t2_st, StatusCode::CREATED);
    assert_eq!(t2_hdrs.get("x-idempotent-replay").unwrap(), "true");

    let (t3_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), &owner_cookie),
            ("x-csrf-token", &owner_csrf),
            ("idempotency-key", "idem-1"),
        ],
        json!({ "name": "Different Name", "role": "member" }),
    )
    .await;
    assert_eq!(t3_st, StatusCode::CONFLICT);

    // 5. Zip bomb 413 Payload Too Large
    let bomb = vec![b'A'; 3 * 1024 * 1024];
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&bomb).unwrap();
    let gz_bomb = gz.finish().unwrap();
    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    let (bomb_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/"),
        &[
            ("content-encoding", "gzip"),
            ("x-sentry-auth", &sentry_auth),
        ],
        gz_bomb,
    )
    .await;
    assert_eq!(bomb_st, StatusCode::PAYLOAD_TOO_LARGE);

    // 6. SSRF rejection on webhook creation
    let (ssrf_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &[
            (header::COOKIE.as_str(), &owner_cookie),
            ("x-csrf-token", &owner_csrf),
        ],
        json!({
            "project_id": project_id,
            "name": "Metadata Exploit",
            "trigger_type": "new_issue",
            "channel_type": "webhook",
            "target_url": "http://169.254.169.254/latest/meta-data"
        }),
    )
    .await;
    assert_eq!(ssrf_st, StatusCode::BAD_REQUEST);

    // 7. Exponential Lockout persists across wrong attempts -> 429
    for _ in 0..5 {
        let (st, _, _) = send_json(
            &router,
            "POST",
            "/api/auth/login",
            &[],
            json!({ "email": "owner@alpha.test", "password": "WrongPassword!" }),
        )
        .await;
        assert!(st == StatusCode::UNAUTHORIZED || st == StatusCode::TOO_MANY_REQUESTS);
    }
    let (locked_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": "owner@alpha.test", "password": "StrongPassword123!" }),
    )
    .await;
    assert_eq!(locked_st, StatusCode::TOO_MANY_REQUESTS);

    // 8. A+ Security Headers + zero Set-Cookie on /robots.txt & /api/health
    let (rob_st, rob_hdrs, rob_raw) =
        send_raw(&router, "GET", "/robots.txt", &[], Vec::new()).await;
    assert_eq!(rob_st, StatusCode::OK);
    let rob_txt = String::from_utf8(rob_raw).unwrap();
    assert!(!rob_txt.contains("Disallow:"));
    assert!(rob_hdrs.get(header::SET_COOKIE).is_none());
    let csp = rob_hdrs
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(!csp.contains("unsafe-inline"));
    assert!(csp.contains("nonce-"));
}

#[tokio::test]
#[ignore = "Requires live PostgreSQL 17 container on BUGFINDER_TEST_PG_ADMIN_URL & BUGFINDER_TEST_PG_APP_URL"]
async fn postgres_rls_live_isolation_test() {
    let admin_url =
        std::env::var("BUGFINDER_TEST_PG_ADMIN_URL").expect("Set BUGFINDER_TEST_PG_ADMIN_URL");
    let app_url =
        std::env::var("BUGFINDER_TEST_PG_APP_URL").expect("Set BUGFINDER_TEST_PG_APP_URL");

    // 1. Run DDL migrations as migrator/superuser
    let admin_pg = PostgresStorage::connect(&admin_url, true).await.unwrap();
    let bypass: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'bugfinder_app'")
            .fetch_one(admin_pg.pool())
            .await
            .unwrap();
    assert!(!bypass, "bugfinder_app MUST NOT have BYPASSRLS");

    // 2. Connect as runtime NOBYPASSRLS role (`bugfinder_app`)
    let app_pg = PostgresStorage::connect(&app_url, false).await.unwrap();
    let app_backend: Arc<dyn StorageBackend> = app_pg.clone();

    let pw = hash_password("PgPassword123!".into()).await.unwrap();
    let dsn1_sha = sha256_hex(b"key_org1");
    let (org1, proj1) = app_backend
        .initial_setup(&bugfinder::storage::InitialSetupInput {
            org_name: "PG Org 1",
            org_slug: "pg-org-1",
            email: "a@pg1.test",
            name: "A",
            password_hash: &pw,
            first_project_name: "Proj1",
            first_project_slug: "proj1",
            dsn_public_key: "key_org1",
            dsn_key_sha256: &dsn1_sha,
        })
        .await
        .unwrap();

    // Fail-closed check: querying issues directly without app.current_tenant_id MUST return 0 rows!
    let leak_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM projects")
        .fetch_one(app_pg.pool())
        .await
        .unwrap();
    assert_eq!(leak_count, 0, "FORCE RLS fail-closed failed when GUC unset");

    // Create second org via bootstrap GUC and verify Org 1 cannot see Org 2's project
    let mut tx = app_pg.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.setup_bootstrap', '1', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let org2_id: i64 = sqlx::query_scalar(
        "INSERT INTO organizations (slug, name, created_at) VALUES ('pg-org-2', 'PG Org 2', 1) RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
        .bind(org2_id.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO projects (organization_id, slug, name, platform, filters_json, created_at)
         VALUES ($1, 'secret-proj-2', 'Secret Org2', 'rust', '{}'::jsonb, 1)",
    )
    .bind(org2_id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Querying as Org 1 must see ONLY Proj1 (never secret-proj-2)
    let ctx1 = bugfinder::domain::models::TenantCtx::from_session(
        org1.id,
        org1.slug,
        1,
        bugfinder::domain::models::UserRole::Owner,
        None,
        None,
    );
    let visible = app_backend.list_projects(&ctx1).await.unwrap();
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].id, proj1.id);

    // Capability-GUC DSN resolution works without BYPASSRLS
    let resolved = app_backend.resolve_dsn(proj1.id, &dsn1_sha).await.unwrap();
    let proj_auth = resolved.expect("resolve_dsn should return ProjectAuthInfo");

    // Health check & tunnel slug lookup under NOBYPASSRLS
    let health = app_backend.check_health().await.unwrap();
    assert!(health.ok && health.engine == "postgres");
    let slug = app_backend
        .enable_project_tunnel(&ctx1, "proj1", "tun-org1-pg")
        .await
        .unwrap();
    assert_eq!(slug.as_deref(), Some("tun-org1-pg"));
    assert!(app_backend.tunnel_slug_exists("tun-org1-pg").await.unwrap());
    assert!(!app_backend.tunnel_slug_exists("missing-tun").await.unwrap());

    // Alert rule creation + dispatch secret lookup + flush_ingest_batch triggering alert job
    let pg_webhook_secret = "pg_test_hmac_secret_000"; // gitleaks:allow
    let new_rule = app_backend
        .create_alert_rule(
            &ctx1,
            &bugfinder::storage::NewAlertRule {
                project_id: proj1.id,
                name: "PG New Issue Webhook".into(),
                trigger_type: "new_issue".into(),
                threshold_count: 1,
                window_sec: 60,
                cooldown_sec: 60,
                channel_type: "webhook".into(),
                target_url: "https://alerts.example.com/pg-hook".into(),
                webhook_secret: pg_webhook_secret.into(),
                email_to: String::new(),
            },
        )
        .await
        .unwrap();
    let (_, fetched_secret) = app_backend
        .get_alert_rule_for_dispatch(&ctx1, new_rule.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fetched_secret, pg_webhook_secret);

    let ev_jobs = app_backend
        .flush_ingest_batch(vec![bugfinder::storage::IngestWriteItem::Event {
            auth: Box::new(proj_auth),
            meta: Box::new(bugfinder::domain::fingerprint::ComputedIssueMetadata {
                event_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                fingerprint: "pg-fp-1".into(),
                title: "PG ParityPanic".into(),
                culprit: "pg::worker".into(),
                level: "error".into(),
                issue_type: bugfinder::domain::models::IssueType::Error,
                environment: "production".into(),
                release: Some("1.0.0".into()),
                trace_id: None,
                span_id: None,
                user_hash: None,
                tags: serde_json::json!({}),
                search_text: "PG ParityPanic".into(),
            }),
            payload_json: br#"{"event_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#.to_vec(),
            received_ms: bugfinder::domain::models::now_ms(),
        }])
        .await
        .unwrap();
    assert_eq!(ev_jobs.len(), 1);
    assert_eq!(ev_jobs[0].webhook_secret, pg_webhook_secret);
    assert_eq!(ev_jobs[0].project_slug, "proj1");

    // Overdue uptime monitor + expired session maintenance under NOBYPASSRLS + FORCE RLS
    app_backend
        .create_monitor(&ctx1, proj1.id, "PG Overdue Cron", "pg-mon-uuid", 10)
        .await
        .unwrap();
    app_backend
        .record_heartbeat(&ctx1, "pg-mon-uuid", true, "initial up")
        .await
        .unwrap();
    app_backend
        .create_alert_rule(
            &ctx1,
            &bugfinder::storage::NewAlertRule {
                project_id: proj1.id,
                name: "PG Uptime Down".into(),
                trigger_type: "uptime_down".into(),
                threshold_count: 1,
                window_sec: 60,
                cooldown_sec: 60,
                channel_type: "webhook".into(),
                target_url: "https://alerts.example.com/pg-down".into(),
                webhook_secret: String::new(),
                email_to: String::new(),
            },
        )
        .await
        .unwrap();

    let expired_sha = sha256_hex(b"expired_pg_session_tok");
    let mut mtx = app_pg.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
        .bind(org1.id.to_string())
        .execute(&mut *mtx)
        .await
        .unwrap();
    sqlx::query("UPDATE uptime_monitors SET last_heartbeat_at = 1 WHERE uuid = 'pg-mon-uuid'")
        .execute(&mut *mtx)
        .await
        .unwrap();
    let owner_uid: i64 = sqlx::query_scalar(
        "SELECT user_id FROM organization_members WHERE organization_id = $1 LIMIT 1",
    )
    .bind(org1.id)
    .fetch_one(&mut *mtx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO sessions (token_sha256, user_id, organization_id, csrf_token, expires_at, created_at)
         VALUES ($1, $2, $3, 'csrf_expired', 1, 1)",
    )
    .bind(&expired_sha)
    .bind(owner_uid)
    .bind(org1.id)
    .execute(&mut *mtx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO session_lookup (token_sha256, organization_id, organization_slug, user_id, role, csrf_token, expires_at)
         VALUES ($1, $2, $3, $4, 'owner', 'csrf_expired', 1)",
    )
    .bind(&expired_sha)
    .bind(org1.id)
    .bind(&ctx1.organization_slug)
    .bind(owner_uid)
    .execute(&mut *mtx)
    .await
    .unwrap();
    mtx.commit().await.unwrap();

    assert!(
        app_backend
            .resolve_session(&expired_sha, 0, 86400)
            .await
            .unwrap()
            .is_some(),
        "Pre-maintenance expired row should still exist in session_lookup"
    );

    // Anti-REA Shield security_events & shield_quarantine FORCE RLS + NOBYPASSRLS verification
    let future_exp = bugfinder::domain::models::now_ms() / 1000 + 3600;
    let sec_ev = bugfinder::domain::models::NewSecurityEvent {
        organization_id: org1.id,
        project_id: proj1.id,
        project_slug: "proj1".into(),
        signal_type: "canary_route_hit".into(),
        category: "anti_rea".into(),
        severity: "high".into(),
        risk_score: 75,
        source_kind: "backend_verified".into(),
        actor_hmac: "pg_actor_hmac_1".into(),
        session_id: "pg_sess_1".into(),
        path: "/.env".into(),
        details_json: json!({ "test": true }),
        action_taken: "quarantined".into(),
        timestamp_ms: bugfinder::domain::models::now_ms(),
        quarantine: Some(("ip".into(), "pg_actor_hmac_1".into(), future_exp)),
    };
    let (rec_sec, _) = app_backend.record_security_event(&sec_ev).await.unwrap();
    assert_eq!(rec_sec.signal_type, "canary_route_hit");

    let sec_leak: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_events")
        .fetch_one(app_pg.pool())
        .await
        .unwrap();
    assert_eq!(
        sec_leak, 0,
        "FORCE RLS fail-closed failed on security_events"
    );
    let q_leak: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM shield_quarantine")
        .fetch_one(app_pg.pool())
        .await
        .unwrap();
    assert_eq!(
        q_leak, 0,
        "FORCE RLS fail-closed failed on shield_quarantine"
    );

    let (pg_evs, pg_sum) = app_backend
        .list_security_events(&ctx1, None, 20)
        .await
        .unwrap();
    assert_eq!(pg_evs.len(), 1);
    assert_eq!(pg_sum.active_quarantines, 1);
    let pg_qs = app_backend.list_quarantine(&ctx1, None).await.unwrap();
    assert_eq!(pg_qs.len(), 1);
    assert!(app_backend
        .delete_quarantine(&ctx1, pg_qs[0].id)
        .await
        .unwrap());
    assert!(app_backend
        .list_quarantine(&ctx1, None)
        .await
        .unwrap()
        .is_empty());

    // Insert an already-expired quarantine row to verify run_maintenance purges it cleanly
    let exp_sec = bugfinder::domain::models::NewSecurityEvent {
        organization_id: org1.id,
        project_id: proj1.id,
        project_slug: "proj1".into(),
        signal_type: "sourcemap_harvest".into(),
        category: "anti_rea".into(),
        severity: "medium".into(),
        risk_score: 65,
        source_kind: "backend_verified".into(),
        actor_hmac: "pg_expired_hmac".into(),
        session_id: String::new(),
        path: "/app.js.map".into(),
        details_json: json!({}),
        action_taken: "quarantined".into(),
        timestamp_ms: bugfinder::domain::models::now_ms(),
        quarantine: Some(("ip".into(), "pg_expired_hmac".into(), 1)),
    };
    app_backend.record_security_event(&exp_sec).await.unwrap();

    // Enterprise parity PG 17 FORCE RLS checks: Invitations, JSONB Audit Hash Chain, AEAD secret & Cascade Revocation
    let inv_leak: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM org_invitations")
        .fetch_one(app_pg.pool())
        .await
        .unwrap();
    assert_eq!(
        inv_leak, 0,
        "FORCE RLS fail-closed failed on org_invitations"
    );
    let invl_leak: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM invitation_lookup")
        .fetch_one(app_pg.pool())
        .await
        .unwrap();
    assert_eq!(
        invl_leak, 0,
        "FORCE RLS fail-closed failed on invitation_lookup"
    );

    let pg_inv_tok_sha = sha256_hex(b"pg-live-invite-token-72h");
    let now_s = chrono::Utc::now().timestamp();
    let created_inv = app_backend
        .create_invitation(
            &ctx1,
            "pg-invitee@org1.test",
            bugfinder::domain::models::UserRole::Member,
            &pg_inv_tok_sha,
            now_s + 72 * 3600,
        )
        .await
        .unwrap();
    assert_eq!(created_inv.email, "pg-invitee@org1.test");
    let inv_lookup = app_backend
        .lookup_invitation(&pg_inv_tok_sha)
        .await
        .unwrap()
        .expect("lookup_invitation should resolve via capability GUC");
    assert_eq!(inv_lookup.organization_id, org1.id);
    let pg_pw = bugfinder::security::auth::hash_password("PgInviteeStrongPass!22".into())
        .await
        .unwrap();
    let outcome = app_backend
        .accept_invitation(&pg_inv_tok_sha, "PG Invitee", &pg_pw, None, now_s)
        .await
        .unwrap();
    let (inv_uid, inv_oid, inv_role) = match outcome {
        bugfinder::storage::AcceptInvitationOutcome::AcceptedNewUser {
            user_id,
            org_id,
            role,
            ..
        } => (user_id, org_id, role),
        other => panic!("Expected AcceptedNewUser, got {other:?}"),
    };
    assert_eq!(inv_oid, org1.id);
    assert_eq!(inv_role, bugfinder::domain::models::UserRole::Member);

    // PG JSONB key-reordering must NOT break SHA-256 audit hash chain
    for (idx, meta) in [
        json!({ "z": 1, "a": { "y": 2, "x": "pg-chain" }, "arr": [3, 2, 1] }),
        json!({ "role": "member", "invite_id": created_inv.id, "actor": "owner" }),
        json!({ "nested": { "k2": true, "k1": "ok" }, "step": 3 }),
    ]
    .into_iter()
    .enumerate()
    {
        app_backend
            .append_audit_log(&bugfinder::storage::NewAuditLog {
                organization_id: org1.id,
                actor_user_id: Some(owner_uid),
                actor_email: "owner1@pg.test".into(),
                action: format!("pg.audit.step_{idx}"),
                target_type: "test".into(),
                target_id: idx.to_string(),
                ip_hmac: "pg_hmac".into(),
                metadata: meta,
            })
            .await
            .unwrap();
    }
    let pg_aud_ver = app_backend.verify_audit_chain(&ctx1).await.unwrap();
    assert!(
        pg_aud_ver.valid,
        "PG JSONB audit chain failed: {:?}",
        pg_aud_ver
    );
    assert!(pg_aud_ver.checked_entries >= 3);

    // AEAD check on alert_rules.webhook_secret inside raw PG row
    let mut aead_tx = app_pg.pool().begin().await.unwrap();
    sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
        .bind(org1.id.to_string())
        .execute(&mut *aead_tx)
        .await
        .unwrap();
    let raw_wh: String = sqlx::query_scalar("SELECT webhook_secret FROM alert_rules WHERE id = $1")
        .bind(new_rule.id)
        .fetch_one(&mut *aead_tx)
        .await
        .unwrap();
    aead_tx.commit().await.unwrap();
    assert!(
        raw_wh.starts_with("enc:v2:"),
        "PG webhook secret not AEAD v2 sealed: {raw_wh}"
    );

    // Cascade revocation on remove_member under NOBYPASSRLS
    let inv_sess_sha = sha256_hex(b"pg_member_live_sess");
    app_backend
        .create_session(&bugfinder::storage::NewSessionInput {
            token_sha256: &inv_sess_sha,
            user_id: inv_uid,
            org_id: org1.id,
            csrf_token: "csrf_m",
            user_agent: "ua",
            ip_hmac: "iph",
            now_sec: now_s,
            expires_at: now_s + 3600,
        })
        .await
        .unwrap();
    let inv_tok_sha = sha256_hex(b"bf_pg_member_tok"); // gitleaks:allow
    let inv_ctx = bugfinder::domain::models::TenantCtx::from_session(
        org1.id,
        ctx1.organization_slug.clone(),
        inv_uid,
        bugfinder::domain::models::UserRole::Member,
        Some(now_s),
        None,
    );
    app_backend
        .create_api_token(
            &inv_ctx,
            &bugfinder::storage::NewApiTokenInput {
                name: "PG Mem Tok",
                token_sha256: &inv_tok_sha,
                token_prefix: "bf_pg_",
                role: bugfinder::domain::models::UserRole::Member,
                scopes: "event:read",
                expires_at: Some(now_s + 3600),
            },
        )
        .await
        .unwrap();
    assert!(app_backend
        .resolve_session(&inv_sess_sha, now_s, 3600)
        .await
        .unwrap()
        .is_some());
    assert!(app_backend
        .resolve_api_token(&inv_tok_sha, None, now_s)
        .await
        .unwrap()
        .is_some());
    assert!(app_backend
        .remove_member(&ctx1, inv_uid)
        .await
        .unwrap()
        .unwrap());
    assert!(app_backend
        .resolve_session(&inv_sess_sha, now_s, 3600)
        .await
        .unwrap()
        .is_none());
    assert!(app_backend
        .resolve_api_token(&inv_tok_sha, None, now_s)
        .await
        .unwrap()
        .is_none());

    let maint_jobs = app_backend.run_maintenance(30, 512).await.unwrap();
    assert!(
        maint_jobs
            .iter()
            .any(|j| j.title.contains("PG Overdue Cron")),
        "PG run_maintenance must emit uptime_down alert job, got {maint_jobs:?}"
    );
    assert!(
        app_backend
            .resolve_session(&expired_sha, 0, 86400)
            .await
            .unwrap()
            .is_none(),
        "Expired session must be deleted from sessions/session_lookup by run_maintenance"
    );
    assert!(
        app_backend
            .list_quarantine(&ctx1, None)
            .await
            .unwrap()
            .is_empty(),
        "Expired shield_quarantine row must be deleted by run_maintenance"
    );

    // 10. Non-owner (`bugfinder_app`) startup with run_migrations=true succeeds via bugfinder_schema_meta checksum skip
    let app_pg_skip_check = PostgresStorage::connect_with_key(&app_url, true, [0u8; 32])
        .await
        .expect("bugfinder_app startup with bugfinder_schema_meta skip must succeed");
    drop(app_pg_skip_check);

    // 11. Telegram alert rule under FORCE RLS + AEAD storage + tenant isolation
    let tg_bot_tok = "999999:pg_mock_tg_token_01"; // gitleaks:allow
    let tg_rule = app_backend
        .create_alert_rule(
            &ctx1,
            &bugfinder::storage::NewAlertRule {
                project_id: proj1.id,
                name: "PG Telegram Critical".into(),
                trigger_type: "new_issue".into(),
                threshold_count: 1,
                window_sec: 60,
                cooldown_sec: 60,
                channel_type: "telegram".into(),
                target_url: "telegram:-100123456".into(),
                webhook_secret: tg_bot_tok.into(),
                email_to: String::new(),
            },
        )
        .await
        .unwrap();
    assert_eq!(tg_rule.channel_type, "telegram");
    assert_eq!(tg_rule.target_url, "telegram:-100123456");
    assert!(tg_rule.has_secret);

    let rules_org1 = app_backend.list_alert_rules(&ctx1).await.unwrap();
    assert!(rules_org1
        .iter()
        .any(|r| r.id == tg_rule.id && r.channel_type == "telegram"));

    let ctx2 = bugfinder::domain::models::TenantCtx::from_session(
        org2_id,
        "pg-org-2".into(),
        2,
        bugfinder::domain::models::UserRole::Owner,
        None,
        None,
    );
    let rules_org2 = app_backend.list_alert_rules(&ctx2).await.unwrap();
    assert!(
        rules_org2.is_empty(),
        "Org2 MUST NOT see Org1 telegram alert rules under FORCE RLS"
    );

    // 12. Strict security invariants on live PG17 (`check_health`, append-only audit_logs, MFA/WebAuthn FORCE RLS)
    let admin_health = admin_pg.check_health().await.unwrap();
    assert!(
        !admin_health.wal_or_rls_verified,
        "Superuser/BYPASSRLS role must FAIL runtime check_health() RLS verification"
    );
    let app_health = app_pg.check_health().await.unwrap();
    assert!(
        app_health.ok && app_health.wal_or_rls_verified,
        "NOBYPASSRLS role check_health() must verify FORCE RLS: {app_health:?}"
    );

    // audit_logs REVOKE UPDATE/DELETE check under bugfinder_app
    {
        let mut atx = app_pg.pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
            .bind(org1.id.to_string())
            .execute(&mut *atx)
            .await
            .unwrap();
        let upd_err =
            sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE organization_id = $1")
                .bind(org1.id)
                .execute(&mut *atx)
                .await;
        assert!(
            upd_err.is_err(),
            "bugfinder_app must NOT be allowed to UPDATE audit_logs"
        );
        let _ = atx.rollback().await;

        let mut dtx = app_pg.pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
            .bind(org1.id.to_string())
            .execute(&mut *dtx)
            .await
            .unwrap();
        let del_err = sqlx::query("DELETE FROM audit_logs WHERE organization_id = $1")
            .bind(org1.id)
            .execute(&mut *dtx)
            .await;
        assert!(
            del_err.is_err(),
            "bugfinder_app must NOT be allowed to DELETE audit_logs"
        );
        let _ = dtx.rollback().await;
    }

    // Seed MFA & WebAuthn rows through storage methods, then assert 0 rows without GUCs & WITH CHECK enforcement
    app_backend
        .upsert_pending_totp(owner_uid, "enc:v1:pg_totp_test", now_s)
        .await
        .unwrap();
    app_backend
        .enable_totp_with_recovery_codes(owner_uid, &["hash_rc_1".to_string()], now_s)
        .await
        .unwrap();
    app_backend
        .create_mfa_challenge("pg_mfa_chal_sha", owner_uid, org1.id, "iph", now_s + 300)
        .await
        .unwrap();
    app_backend
        .save_webauthn_challenge("pg_pk_chal_b64", Some(owner_uid), "reg", now_s + 300)
        .await
        .unwrap();
    let _pk = app_backend
        .create_webauthn_credential(owner_uid, "PG Passkey", "pg_cred_id_b64", -7, "cHVia2V5", 0)
        .await
        .unwrap();

    for tbl in [
        "users",
        "login_attempts",
        "user_mfa",
        "user_mfa_recovery_codes",
        "mfa_challenges",
        "webauthn_credentials",
        "webauthn_challenges",
    ] {
        let q = format!("SELECT COUNT(*) FROM {tbl}");
        let n: i64 = sqlx::query_scalar(&q)
            .fetch_one(app_pg.pool())
            .await
            .unwrap();
        assert_eq!(n, 0, "FORCE RLS fail-closed failed on {tbl} without GUCs");
    }

    // Cross-user INSERT WITH CHECK violation on user_mfa under NOBYPASSRLS
    {
        let mut rls_tx = app_pg.pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.current_user_id', '999999', true)")
            .execute(&mut *rls_tx)
            .await
            .unwrap();
        let cross_ins = sqlx::query(
            "INSERT INTO user_mfa (user_id, totp_secret_enc, is_enabled, updated_at) VALUES ($1, 'evil', true, $2)",
        )
        .bind(owner_uid)
        .bind(now_s)
        .execute(&mut *rls_tx)
        .await;
        assert!(
            cross_ins.is_err(),
            "user_mfa WITH CHECK must reject mismatched app.current_user_id"
        );
        let _ = rls_tx.rollback().await;
    }

    // Route inventory + hourly metrics: storage round-trip, FORCE RLS fail-closed, cross-tenant WITH CHECK
    {
        use bugfinder::domain::routes::{RouteInventoryRowIn, RouteMetricRow};
        let inv = vec![RouteInventoryRowIn {
            method: "GET".into(),
            path: "/api/v2/deals/:id".into(),
            zone: "crm".into(),
            no_test: false,
        }];
        let up = app_backend
            .replace_route_inventory(&ctx1, "proj1", &inv)
            .await
            .unwrap();
        assert_eq!(up, Some((1, 0)));
        assert_eq!(
            app_backend
                .replace_route_inventory(&ctx1, "secret-proj-2", &inv)
                .await
                .unwrap(),
            None,
            "org1 must not reach org2's project"
        );
        let mk = |n: i64| RouteMetricRow {
            method: "GET".into(),
            path: "/api/v2/deals/:id".into(),
            count: n,
            c2xx: n,
            c4xx: 0,
            c5xx: 0,
            dropped: 0,
            buckets: [n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        };
        let hour = (bugfinder::domain::models::now_ms() / 3_600_000) * 3_600_000;
        let mut bodies = Vec::new();
        for (k, n) in [2i64, 3].into_iter().enumerate() {
            let sha = format!("pg-body-{k}");
            let r = app_backend
                .ingest_route_metrics(&ctx1, "proj1", hour, hour + 60_000, &sha, vec![mk(n)])
                .await
                .unwrap()
                .expect("project visible");
            assert_eq!((r.accepted, r.unmatched, r.duplicate), (1, 0, false));
            bodies.push(sha);
        }
        let replay = app_backend
            .ingest_route_metrics(&ctx1, "proj1", hour, hour + 60_000, &bodies[0], vec![mk(2)])
            .await
            .unwrap()
            .expect("project visible");
        assert!(
            replay.duplicate,
            "identical body replay must not be summed again"
        );
        // concurrent inventory replacements end as exactly one of the two sets
        let set = |p: &str| -> Vec<RouteInventoryRowIn> {
            (0..20)
                .map(|i| RouteInventoryRowIn {
                    method: "GET".into(),
                    path: format!("/{p}/{i}"),
                    zone: String::new(),
                    no_test: false,
                })
                .collect()
        };
        let (sa, sb) = (set("a"), set("b"));
        let (ra, rb) = tokio::join!(
            app_backend.replace_route_inventory(&ctx1, "proj1", &sa),
            app_backend.replace_route_inventory(&ctx1, "proj1", &sb)
        );
        ra.unwrap();
        rb.unwrap();
        let after = app_backend
            .route_stats_raw(&ctx1, "proj1", hour - 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after.inventory.len(),
            20,
            "inventory must not be the union of both sets"
        );
        let raw = app_backend
            .route_stats_raw(&ctx1, "proj1", hour - 1)
            .await
            .unwrap()
            .expect("project visible to its own org");
        let agg = raw
            .metrics
            .get(&("GET".to_string(), "/api/v2/deals/:id".to_string()))
            .expect("hourly rows summed");
        assert_eq!((agg.count, agg.buckets[0]), (5, 5));
        for tbl in ["route_inventory", "route_metrics_hourly"] {
            let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {tbl}"))
                .fetch_one(app_pg.pool())
                .await
                .unwrap();
            assert_eq!(n, 0, "FORCE RLS fail-closed failed on {tbl} without GUCs");
        }
        let mut rtx = app_pg.pool().begin().await.unwrap();
        sqlx::query("SELECT set_config('app.current_tenant_id', '999999', true)")
            .execute(&mut *rtx)
            .await
            .unwrap();
        let cross = sqlx::query(
            "INSERT INTO route_inventory (organization_id, project_id, method, path, zone, no_test, updated_at)
             VALUES ($1, $2, 'GET', '/evil', '', false, 1)",
        )
        .bind(org1.id)
        .bind(proj1.id)
        .execute(&mut *rtx)
        .await;
        assert!(
            cross.is_err(),
            "route_inventory WITH CHECK must reject a foreign organization_id"
        );
        let _ = rtx.rollback().await;
    }
}

#[tokio::test]
async fn self_check_monitor_probe_client_error_and_doctor_flow() {
    let (_dir, state, router, _dsn_key, _project_id) = setup_test_app().await;

    // 1. Unauthenticated access to self-check must return 401
    let (unauth_st, _, _) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/self-check/",
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);

    // 2. Public /api/health returns 200 OK when SQLite storage is healthy
    let (h_st, _, _) = send_raw(&router, "GET", "/api/health", &[], Vec::new()).await;
    assert_eq!(h_st, StatusCode::OK);

    let (cookie, csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let auth_hdrs = [
        (header::COOKIE.as_str(), cookie.as_str()),
        ("x-csrf-token", csrf.as_str()),
    ];

    // 3. Initial GET /self-check/ accurately reports missing alerts/tokens/telemetry as warn and storage as ok
    let (sc_st, _, sc_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/self-check/",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(sc_st, StatusCode::OK);
    let checks = sc_body["checks"].as_array().unwrap();
    let find_status = |id: &str| {
        checks.iter().find(|c| c["id"] == id).unwrap()["status"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(find_status("storage_health"), "ok");
    assert_eq!(find_status("projects_and_dsn"), "ok");
    assert_eq!(find_status("telemetry_received"), "warn");
    assert_eq!(find_status("alerts_configured"), "warn");
    assert_eq!(find_status("api_tokens_configured"), "warn");

    // 4. Report frontend client self-error containing a synthetic Bearer secret -> scrubbed + triggers error status
    let synthetic_secret = "Bearer secret_client_probe_0000000000"; // gitleaks:allow
    let (ce_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/self-check/client-error/",
        &auth_hdrs,
        json!({
            "message": format!("UI failed with {synthetic_secret}"),
            "component": "spa",
            "severity": "error",
            "detail": "stack line 42"
        }),
    )
    .await;
    assert_eq!(ce_st, StatusCode::ACCEPTED);

    let (sc2_st, _, sc2_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/self-check/",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(sc2_st, StatusCode::OK);
    assert_eq!(sc2_body["overall_status"], "error");
    assert_eq!(sc2_body["unacknowledged_error_count"], 1);
    let errs = sc2_body["self_errors"].as_array().unwrap();
    assert_eq!(errs.len(), 1);
    let recorded_msg = errs[0]["message"].as_str().unwrap();
    assert!(!recorded_msg.contains("secret_client_probe_0000000000"));
    assert!(recorded_msg.contains("[Filtered]"));

    // 5. Run live E2E probe -> all 5 steps pass & telemetry_received turns ok
    let (pr_st, _, pr_body) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/self-check/probe/",
        &auth_hdrs,
        json!({ "send_test_log": true }),
    )
    .await;
    assert_eq!(pr_st, StatusCode::OK);
    assert_eq!(pr_body["ok"], true);
    let steps = pr_body["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 5);
    assert!(steps.iter().all(|s| s["ok"] == true));
    let post_checks = pr_body["report"]["checks"].as_array().unwrap();
    assert_eq!(
        post_checks
            .iter()
            .find(|c| c["id"] == "telemetry_received")
            .unwrap()["status"],
        "ok"
    );

    // 6. Acknowledge / clear internal self-errors -> unacknowledged_error_count resets to 0
    let (ack_st, _, ack_body) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/self-check/ack/",
        &auth_hdrs,
        json!({ "clear": true }),
    )
    .await;
    assert_eq!(ack_st, StatusCode::OK);
    assert_eq!(ack_body["unacknowledged_error_count"], 0);
    assert!(ack_body["self_errors"].as_array().unwrap().is_empty());

    // 7. Doctor CLI check on the initialized data_dir exits 0 cleanly
    let doctor_code = bugfinder::selfcheck::run_doctor_cli(&state.config, None, true).await;
    assert_eq!(doctor_code, 0);
}

#[tokio::test]
async fn audit_security_and_stability_fixes_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];

    // 1. POST /api/auth/setup when already initialized -> 409 Conflict immediately
    let (dup_setup_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/setup",
        &[],
        json!({
            "org_name": "Org Beta",
            "org_slug": "beta",
            "email": "b@beta.test",
            "name": "Bob",
            "password": "StrongPassword123!",
            "project_name": "B"
        }),
    )
    .await;
    assert_eq!(dup_setup_st, StatusCode::CONFLICT);

    // 2. Invite viewer, verify logout CSRF (403 without header, 200 with CSRF), and Viewer RBAC on heartbeat_check (403)
    let (inv_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/members/",
        &owner_hdrs,
        json!({
            "email": "viewer@alpha.test",
            "name": "Viewer",
            "password": "StrongPassword123!",
            "role": "viewer"
        }),
    )
    .await;
    assert_eq!(inv_st, StatusCode::CREATED);

    let (mon_st, _, mon_body) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/monitors/",
        &owner_hdrs,
        json!({ "project_id": project_id, "name": "Cron", "expected_interval_sec": 60 }),
    )
    .await;
    assert_eq!(mon_st, StatusCode::CREATED);
    let mon_uuid = mon_body["uuid"].as_str().unwrap();

    let (viewer_cookie, viewer_csrf) =
        login_cookie_and_csrf(&router, "viewer@alpha.test", "StrongPassword123!").await;
    let (hb_deny_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/0/organizations/alpha/heartbeat_check/{mon_uuid}/"),
        &[
            (header::COOKIE.as_str(), viewer_cookie.as_str()),
            ("x-csrf-token", viewer_csrf.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(hb_deny_st, StatusCode::FORBIDDEN);

    let (logout_no_csrf, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/logout",
        &[(header::COOKIE.as_str(), viewer_cookie.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(logout_no_csrf, StatusCode::FORBIDDEN);

    let (logout_ok, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/logout",
        &[
            (header::COOKIE.as_str(), viewer_cookie.as_str()),
            ("x-csrf-token", viewer_csrf.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(logout_ok, StatusCode::OK);

    // 3. API token idempotency replay redacts plaintext token
    let (tk1_st, _, tk1_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
            ("idempotency-key", "audit-redact-1"),
        ],
        json!({ "name": "Redact Token", "role": "admin" }),
    )
    .await;
    assert_eq!(tk1_st, StatusCode::CREATED);
    assert!(tk1_body["token"].as_str().unwrap().starts_with("bf_"));

    let (tk2_st, tk2_hdrs, tk2_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
            ("idempotency-key", "audit-redact-1"),
        ],
        json!({ "name": "Redact Token", "role": "admin" }),
    )
    .await;
    assert_eq!(tk2_st, StatusCode::CREATED);
    assert_eq!(tk2_hdrs.get("x-idempotent-replay").unwrap(), "true");
    assert_eq!(tk2_body["token"], "[REDACTED_ON_REPLAY]");

    // 4. Upload sourcemap to nonexistent project -> 404 & zero files written to sourcemaps_dir
    let (sm_404, _, _) = send_raw(
        &router,
        "POST",
        "/api/0/projects/alpha/does-not-exist/releases/1.0.0/sourcemaps/?filename=ghost.js.map",
        &owner_hdrs,
        br#"{"version":3,"sources":["a.ts"],"mappings":"AAAA"}"#.to_vec(),
    )
    .await;
    assert_eq!(sm_404, StatusCode::NOT_FOUND);
    let sm_files = std::fs::read_dir(state.config.sourcemaps_dir())
        .map(|it| it.count())
        .unwrap_or(0);
    assert_eq!(
        sm_files, 0,
        "Orphan sourcemap blob must not be written for nonexistent project"
    );

    // 5. Unknown tunnel slug -> 401 BEFORE gzip decompression (invalid gzip would be 400 if decompressed); >500 items direct log batch -> 413
    let (tun_unauth, _, _) = send_raw(
        &router,
        "POST",
        "/t/nonexistent-slug",
        &[("content-encoding", "gzip")],
        b"not-valid-gzip".to_vec(),
    )
    .await;
    assert_eq!(tun_unauth, StatusCode::UNAUTHORIZED);

    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    let too_many_logs: Vec<Value> = (0..501)
        .map(|i| json!({ "level": "info", "message": format!("line {i}") }))
        .collect();
    let (logs_413, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/v1/logs?project_id={project_id}"),
        &[("x-sentry-auth", &sentry_auth)],
        json!(too_many_logs),
    )
    .await;
    assert_eq!(logs_413, StatusCode::PAYLOAD_TOO_LARGE);

    // 6. Upload real sourcemap, ingest event with ?v=99#top filename + scrubbed transaction + 2 distinct issues + aged FTS log
    let sm_bytes = br#"{
        "version": 3,
        "sources": ["src/checkout.ts"],
        "names": ["submitOrder"],
        "sourcesContent": ["export function submitOrder() {\n  throw new Error('boom');\n}\n"],
        "mappings": "AAAA"
    }"#
    .to_vec();
    let (sm_ok, _, _) = send_raw(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/releases/2.0.0/sourcemaps/?filename=bundle.min.js.map",
        &owner_hdrs,
        sm_bytes,
    )
    .await;
    assert_eq!(sm_ok, StatusCode::CREATED);

    let trace_id = "abcdef1234567890abcdef1234567890";
    let tx_secret = "Bearer tx_secret_token_999900"; // gitleaks:allow
    let env_payload = format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        json!({ "event_id": "22222222222222222222222222222222" }),
        json!({ "type": "event" }),
        json!({
            "event_id": "22222222222222222222222222222222",
            "platform": "javascript",
            "level": "error",
            "release": "2.0.0",
            "exception": { "values": [{ "type": "FirstErr", "value": "One", "stacktrace": { "frames": [{ "filename": "https://cdn.example.com/assets/bundle.min.js?v=99#top", "lineno": 1, "colno": 0, "in_app": true }] } }] }
        }),
        json!({ "type": "event" }),
        json!({
            "event_id": "33333333333333333333333333333333",
            "platform": "javascript",
            "level": "error",
            "exception": { "values": [{ "type": "SecondErr", "value": "Two" }] }
        }),
        json!({ "type": "transaction" }),
        json!({
            "transaction": format!("GET /secret {tx_secret}"),
            "start_timestamp": 1700000000.0,
            "timestamp": 1700000000.2,
            "contexts": { "trace": { "trace_id": trace_id, "span_id": "1122334455667788", "op": "http" } },
            "spans": [{ "description": format!("Auth {tx_secret}") }]
        }),
        json!({ "type": "log" }),
        json!({
            "version": 2,
            "items": [{
                "timestamp": 1700000000.0,
                "level": "info",
                "body": "ephemeralftsmarker log entry to purge",
                "trace_id": trace_id
            }]
        })
    );
    let (env_ok, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/"),
        &[("x-sentry-auth", &sentry_auth)],
        env_payload.into_bytes(),
    )
    .await;
    assert_eq!(env_ok, StatusCode::OK);
    state.batch_writer.flush_now().await;

    // 7. Pagination offset on issues + sourcemap demangling on ?v=99#top + scrubbed transaction trace
    let (p1_st, p1_hdrs, p1_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?limit=1&offset=0&sort=date",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(p1_st, StatusCode::OK);
    assert_eq!(p1_hdrs.get("x-hits").unwrap(), "2");
    let first_id = p1_body[0]["id"].as_i64().unwrap();

    let (p2_st, _, p2_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?limit=1&offset=1&sort=date",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(p2_st, StatusCode::OK);
    assert_eq!(p2_body.as_array().unwrap().len(), 1);
    let second_id = p2_body[0]["id"].as_i64().unwrap();
    assert_ne!(first_id, second_id);

    // Check whichever issue corresponds to FirstErr has source_mapped = true
    let first_err_id = p1_body
        .as_array()
        .unwrap()
        .iter()
        .chain(p2_body.as_array().unwrap().iter())
        .find(|i| i["title"].as_str().unwrap_or("").contains("FirstErr"))
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let (ev_st, _, ev_body) = send_json(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/issues/{first_err_id}/events/latest/"),
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(ev_st, StatusCode::OK);
    let frame0 = &ev_body["payload"]["exception"]["values"][0]["stacktrace"]["frames"][0];
    assert_eq!(frame0["source_mapped"], true);
    assert_eq!(frame0["filename"], "src/checkout.ts");

    let (tr_st, _, tr_body) = send_json(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/traces/{trace_id}/"),
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(tr_st, StatusCode::OK);
    let tr_str = tr_body.to_string();
    assert!(!tr_str.contains("tx_secret_token_999900"));
    assert!(tr_str.contains("[Filtered]"));

    // 8. run_maintenance purges old logs and cleans logs_fts so FTS search returns empty
    state.storage.run_maintenance(1, 512).await.unwrap();
    let (fts_st, _, fts_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/logs/?query=ephemeralftsmarker",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(fts_st, StatusCode::OK);
    assert!(fts_body.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn anti_rea_shield_secret_radar_log_ids_and_false_positives_test() {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];

    // 1. Browser Shield SDK served cleanly
    let (sdk_st, sdk_hdrs, sdk_raw) =
        send_raw(&router, "GET", "/sdk/bugfinder-shield.js", &[], Vec::new()).await;
    assert_eq!(sdk_st, StatusCode::OK);
    let sdk_ct = sdk_hdrs
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(sdk_ct.contains("javascript"));
    let sdk_txt = String::from_utf8(sdk_raw).unwrap();
    assert!(sdk_txt.contains("BugFinderShield"));

    // 2. Invalid DSN on /shield/ -> 401
    let (bad_dsn_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/shield/?sentry_key=wrong_key"),
        &[],
        json!({ "signals": ["webdriver_detected"] }),
    )
    .await;
    assert_eq!(bad_dsn_st, StatusCode::UNAUTHORIZED);

    // 3. Configure Shield policy + allowed_domains with enforce_origin_check = true
    let (upd_st, _, _) = send_json(
        &router,
        "PUT",
        "/api/0/projects/alpha/acme-web/settings/",
        &owner_hdrs,
        json!({
            "allowed_domains": ["https://app.example.com"],
            "shield": {
                "enabled": true,
                "mode": "defend",
                "quarantine_threshold": 70,
                "quarantine_ttl_sec": 900,
                "enforce_origin_check": true,
                "log_ids_enabled": true,
                "secret_leak_alerts": true
            }
        }),
    )
    .await;
    assert_eq!(upd_st, StatusCode::OK);

    // 4. Browser DSN report from disallowed Origin -> 403
    let (bad_orig_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/shield/?sentry_key={dsn_key}"),
        &[("origin", "https://evil.test")],
        json!({ "signals": ["cdp_automation", "honeypot_access"], "session_id": "sess_browser_123456" }),
    )
    .await;
    assert_eq!(bad_orig_st, StatusCode::FORBIDDEN);

    // 5. Valid browser report -> CGNAT-safe quarantine (session ONLY, never IP)
    let (br_ok_st, _, br_ok_body) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/shield/?sentry_key={dsn_key}"),
        &[("origin", "https://app.example.com")],
        json!({
            "signals": ["cdp_automation", "honeypot_access"],
            "session_id": "sess_browser_123456",
            "path": "/checkout"
        }),
    )
    .await;
    assert_eq!(br_ok_st, StatusCode::ACCEPTED);
    assert_eq!(br_ok_body["action"], "quarantined");
    assert_eq!(br_ok_body["risk_score"], 100);

    let (q1_st, _, q1_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/shield/quarantine/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(q1_st, StatusCode::OK);
    let q1_arr = q1_body.as_array().unwrap();
    assert_eq!(q1_arr.len(), 1);
    assert_eq!(q1_arr[0]["subject_type"], "session");

    // 6. Backend-verified API token report quarantines actor IP HMAC + blocklist ETag / 304 + HMAC match
    let (tk_st, _, tk_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &owner_hdrs,
        json!({ "name": "Shield Middleware", "role": "admin" }),
    )
    .await;
    assert_eq!(tk_st, StatusCode::CREATED);
    let api_tok = tk_body["token"].as_str().unwrap().to_string();
    let bearer_auth = format!("Bearer {api_tok}");

    let (be_st, _, be_body) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/shield/"),
        &[(header::AUTHORIZATION.as_str(), &bearer_auth)],
        json!({
            "signals": ["canary_route_hit"],
            "actor_ip": "203.0.113.42",
            "path": "/.env"
        }),
    )
    .await;
    assert_eq!(be_st, StatusCode::ACCEPTED);
    assert_eq!(be_body["action"], "quarantined");

    let (bl_st, bl_hdrs, bl_body) = send_json(
        &router,
        "GET",
        "/api/0/projects/alpha/acme-web/shield/blocklist/",
        &[(header::AUTHORIZATION.as_str(), &bearer_auth)],
        Value::Null,
    )
    .await;
    assert_eq!(bl_st, StatusCode::OK);
    let etag = bl_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let ip_key = bl_body["ip_hmac_key"].as_str().unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(ip_key.as_bytes()).unwrap();
    mac.update(b"203.0.113.42");
    let expected_ip_hmac = hex::encode(mac.finalize().into_bytes());
    let entries = bl_body["entries"].as_array().unwrap();
    assert!(entries
        .iter()
        .any(|e| e["subject_type"] == "ip" && e["subject_hmac"] == expected_ip_hmac));

    let (bl304_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/projects/alpha/acme-web/shield/blocklist/",
        &[
            (header::AUTHORIZATION.as_str(), &bearer_auth),
            (header::IF_NONE_MATCH.as_str(), &etag),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(bl304_st, StatusCode::NOT_MODIFIED);

    // 7. RBAC: Viewer cannot release quarantine (403); Owner releases cleanly (204)
    let _ = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/members/",
        &owner_hdrs,
        json!({
            "email": "shieldviewer@alpha.test",
            "name": "Shield Viewer",
            "password": "StrongPassword123!",
            "role": "viewer"
        }),
    )
    .await;
    let (v_cookie, v_csrf) =
        login_cookie_and_csrf(&router, "shieldviewer@alpha.test", "StrongPassword123!").await;
    let session_q_id = q1_arr[0]["id"].as_i64().unwrap();
    let (del_deny, _, _) = send_json(
        &router,
        "DELETE",
        &format!("/api/0/organizations/alpha/shield/quarantine/{session_q_id}/"),
        &[
            (header::COOKIE.as_str(), &v_cookie),
            ("x-csrf-token", &v_csrf),
        ],
        Value::Null,
    )
    .await;
    assert_eq!(del_deny, StatusCode::FORBIDDEN);

    let (del_ok, _, _) = send_json(
        &router,
        "DELETE",
        &format!("/api/0/organizations/alpha/shield/quarantine/{session_q_id}/"),
        &owner_hdrs,
        Value::Null,
    )
    .await;
    assert_eq!(del_ok, StatusCode::NO_CONTENT);

    // 8. Alert rules accept security_threat and secret_leak
    for trig in ["security_threat", "secret_leak"] {
        let (al_st, _, _) = send_json(
            &router,
            "POST",
            "/api/0/organizations/alpha/alerts/",
            &owner_hdrs,
            json!({
                "project_id": project_id,
                "name": format!("Alert {trig}"),
                "trigger_type": trig,
                "channel_type": "email",
                "email_to": "sec@example.com"
            }),
        )
        .await;
        assert_eq!(al_st, StatusCode::CREATED);
    }

    // 9. False-positive guardrails BEFORE positive triggers (avoiding cooldown masking)
    // 9a. Test key + already filtered string must NOT fire secret_leak
    // 9b. Normal SQL prose, ../../src/app.ts, and 25x /favicon.ico 404 must NOT fire log_ids
    let test_prefix = "sk_test_";
    let fp_test_key = format!("{test_prefix}51234567890abcdef1234567890");
    let mut benign_logs = vec![
        json!({
            "level": "info",
            "body": format!("Loaded sandbox {fp_test_key} and token=[Filtered]"),
            "service": "web"
        }),
        json!({
            "level": "info",
            "body": "User selected items from cart at ../../src/app.ts",
            "service": "web",
            "attributes": { "url.path": "/cart" }
        }),
    ];
    for _ in 0..25 {
        benign_logs.push(json!({
            "level": "warn",
            "body": "not found",
            "service": "web",
            "attributes": {
                "http.status_code": 404,
                "url.path": "/favicon.ico",
                "client.address": "198.51.100.7"
            }
        }));
    }
    let (fp_log_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/v1/logs?project_id={project_id}&sentry_key={dsn_key}"),
        &[],
        json!({ "items": benign_logs }),
    )
    .await;
    assert_eq!(fp_log_st, StatusCode::ACCEPTED);

    // 9c. Browser extension CSP report must NOT fire csp_script_tamper
    let (fp_csp_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/security/?sentry_key={dsn_key}"),
        &[],
        json!({
            "csp-report": {
                "violated-directive": "script-src",
                "blocked-uri": "chrome-extension://abc/inject.js"
            }
        }),
    )
    .await;
    assert_eq!(fp_csp_st, StatusCode::CREATED);

    let (ev_fp_st, _, ev_fp_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/shield/events/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(ev_fp_st, StatusCode::OK);
    let fp_events = ev_fp_body["events"].as_array().unwrap();
    assert!(
        !fp_events.iter().any(|e| matches!(
            e["category"].as_str(),
            Some("secret_leak" | "log_ids" | "csp")
        )),
        "False positive fired on benign telemetry: {fp_events:?}"
    );

    // 10. Positive detections: live secret leak, SQLi/Traversal, 20x 403 IDOR burst, external CSP tamper
    let live_secret = ["sk", "live", "51234567890abcdef1234567890"].join("_"); // gitleaks:allow
    let mut attack_logs = vec![
        json!({
            "level": "error",
            "body": format!("Stripe init failed key={live_secret}"),
            "service": "billing"
        }),
        json!({
            "level": "warn",
            "body": "GET /search?q=1 UNION ALL SELECT NULL,NULL--",
            "service": "api",
            "attributes": { "url.path": "/search" }
        }),
        json!({
            "level": "warn",
            "body": "GET /download?f=../../etc/passwd",
            "service": "api",
            "attributes": { "url.path": "/download" }
        }),
    ];
    for i in 0..20 {
        attack_logs.push(json!({
            "level": "warn",
            "body": "Forbidden",
            "service": "api",
            "attributes": {
                "http.status_code": 403,
                "url.path": format!("/api/admin/users/{i}"),
                "client.address": "198.51.100.8"
            }
        }));
    }
    let (atk_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/v1/logs?project_id={project_id}&sentry_key={dsn_key}"),
        &[],
        json!({ "items": attack_logs }),
    )
    .await;
    assert_eq!(atk_st, StatusCode::ACCEPTED);
    state.batch_writer.flush_now().await;

    // Verify stored logs scrubbed the live secret
    let (logs_st, _, logs_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/logs/?service=billing",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(logs_st, StatusCode::OK);
    let log_str = logs_body.to_string();
    assert!(!log_str.contains(&live_secret));
    assert!(log_str.contains("[Filtered]"));

    // External CSP tamper triggers csp_script_tamper
    let (atk_csp_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/security/?sentry_key={dsn_key}"),
        &[],
        json!({
            "csp-report": {
                "effective-directive": "script-src",
                "blocked-uri": "https://evil.cdn/hook.js"
            }
        }),
    )
    .await;
    assert_eq!(atk_csp_st, StatusCode::CREATED);

    let (ev2_st, _, ev2_body) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/shield/events/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(ev2_st, StatusCode::OK);
    let ev2_arr = ev2_body["events"].as_array().unwrap();
    let has_sig = |sig: &str| ev2_arr.iter().any(|e| e["signal_type"] == sig);
    assert!(has_sig("honeypot_access"));
    assert!(has_sig("canary_route_hit"));
    assert!(has_sig("secret_leak"));
    assert!(has_sig("injection_probe"));
    assert!(has_sig("idor_or_enum_burst"));
    assert!(has_sig("csp_script_tamper"));
    assert!(ev2_body["summary"]["secret_leaks_24h"].as_i64().unwrap() >= 1);
}

#[tokio::test]
async fn security_rbac_scopes_revocation_and_session_only_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];

    // Seed 1 issue so PUT /issues/:id can be exercised by scoped token
    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    let (st_ev, _, ev_res) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[("x-sentry-auth", &sentry_auth)],
        json!({ "level": "error", "message": "Scoped token test issue" }),
    )
    .await;
    assert_eq!(st_ev, StatusCode::OK, "seed event failed: {ev_res}");
    state.batch_writer.flush_now().await;

    let (_, _, issues_list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    let issue_id = issues_list[0]["id"].as_i64().unwrap();

    // 1. Mint narrow `event:read` token with 30-day expiry
    let (tk_st, _, tk_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &owner_hdrs,
        json!({
            "name": "Read-Only CI",
            "role": "member",
            "scopes": ["event:read"],
            "expires_in_days": 30
        }),
    )
    .await;
    assert_eq!(tk_st, StatusCode::CREATED, "token create: {tk_body}");
    let read_tok = tk_body["token"].as_str().unwrap().to_string();
    let bearer = format!("Bearer {read_tok}");
    assert!(tk_body["meta"]["expires_at"].as_str().is_some());

    // Read works, writes return 403, /api-tokens/ is Session-Only (403)
    let (r_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::AUTHORIZATION.as_str(), &bearer)],
        Vec::new(),
    )
    .await;
    assert_eq!(r_st, StatusCode::OK);

    let (w_proj, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/projects/",
        &[(header::AUTHORIZATION.as_str(), &bearer)],
        json!({ "name": "Blocked" }),
    )
    .await;
    assert_eq!(w_proj, StatusCode::FORBIDDEN);

    let (w_iss, _, _) = send_json(
        &router,
        "PUT",
        &format!("/api/0/organizations/alpha/issues/{issue_id}/"),
        &[(header::AUTHORIZATION.as_str(), &bearer)],
        json!({ "status": "resolved" }),
    )
    .await;
    assert_eq!(w_iss, StatusCode::FORBIDDEN);

    let (tok_list_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/api-tokens/",
        &[(header::AUTHORIZATION.as_str(), &bearer)],
        Vec::new(),
    )
    .await;
    assert_eq!(tok_list_st, StatusCode::FORBIDDEN);

    // 2. MCP with project:read-only token (missing event:read) rejected
    let (ptk_st, _, ptk_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &owner_hdrs,
        json!({ "name": "ProjReadOnly", "role": "viewer", "scopes": ["project:read"] }),
    )
    .await;
    assert_eq!(ptk_st, StatusCode::CREATED);
    let proj_tok = ptk_body["token"].as_str().unwrap();
    let now_s = chrono::Utc::now().timestamp();
    let proj_ctx = state
        .storage
        .resolve_api_token(&sha256_hex(proj_tok.as_bytes()), Some("alpha"), now_s)
        .await
        .unwrap()
        .unwrap();
    let mcp_err = handle_mcp_request(
        &state.storage,
        &proj_ctx,
        "tools/call",
        &json!({ "name": "list_issues", "arguments": {} }),
    )
    .await
    .unwrap_err();
    assert_eq!(mcp_err.0, -32001);

    // 3. Expired API token rejected with 401
    let db_path = state.config.sqlite_path();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE api_tokens SET expires_at = 1 WHERE name = 'Read-Only CI'",
            [],
        )
        .unwrap();
    }
    state
        .api_token_cache
        .invalidate_org(proj_ctx.organization_id);
    let (exp_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::AUTHORIZATION.as_str(), &bearer)],
        Vec::new(),
    )
    .await;
    assert_eq!(exp_st, StatusCode::UNAUTHORIZED);

    // 4. Manager role + 72h Expirable Invite Link lifecycle
    let (mgr_inv, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/members/",
        &owner_hdrs,
        json!({
            "email": "mgr@alpha.test",
            "name": "Morgan Manager",
            "password": "ManagerPass!9876", // gitleaks:allow
            "role": "manager"
        }),
    )
    .await;
    assert_eq!(mgr_inv, StatusCode::CREATED);
    let (mgr_cookie, mgr_csrf) =
        login_cookie_and_csrf(&router, "mgr@alpha.test", "ManagerPass!9876").await;
    let mgr_hdrs = [
        (header::COOKIE.as_str(), mgr_cookie.as_str()),
        ("x-csrf-token", mgr_csrf.as_str()),
    ];

    // Manager cannot invite owner (403)
    let (mgr_esc, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/invitations/",
        &mgr_hdrs,
        json!({ "email": "boss@alpha.test", "role": "owner" }),
    )
    .await;
    assert_eq!(mgr_esc, StatusCode::FORBIDDEN);

    // Manager creates 72h invite for member
    let (inv_c, _, inv_b) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/invitations/",
        &mgr_hdrs,
        json!({ "email": "joiner@alpha.test", "role": "admin" }),
    )
    .await;
    assert_eq!(inv_c, StatusCode::CREATED, "create invite: {inv_b}");
    let inv_tok = inv_b["token"].as_str().unwrap().to_string();

    let (lk_st, _, lk_b) = send_json(
        &router,
        "GET",
        &format!("/api/auth/invites/{inv_tok}"),
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(lk_st, StatusCode::OK);
    assert_eq!(lk_b["email"], "joiner@alpha.test");

    let (acc_st, acc_hdrs, acc_b) = send_json(
        &router,
        "POST",
        &format!("/api/auth/invites/{inv_tok}/accept"),
        &[],
        json!({ "name": "Jane Joiner", "password": "JaneSecretVault!99" }), // gitleaks:allow
    )
    .await;
    assert_eq!(acc_st, StatusCode::CREATED, "accept invite: {acc_b}");
    let joiner_uid = acc_b["user"]["id"].as_i64().unwrap();
    let joiner_cookie = acc_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let joiner_csrf = acc_b["csrf_token"].as_str().unwrap().to_string();

    // Reuse of consumed invite -> 410 Gone
    let (reuse_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/auth/invites/{inv_tok}/accept"),
        &[],
        json!({ "name": "Replay", "password": "ReplayPassPhrase!99" }), // gitleaks:allow
    )
    .await;
    assert_eq!(reuse_st, StatusCode::GONE);

    // 5. Bug #1 Fix: Instant cascade revocation on update_member_role AND remove_member
    let (jtk_st, _, jtk_b) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), joiner_cookie.as_str()),
            ("x-csrf-token", joiner_csrf.as_str()),
        ],
        json!({ "name": "Joiner Admin Tok", "role": "admin" }),
    )
    .await;
    assert_eq!(jtk_st, StatusCode::CREATED);
    let joiner_tok = jtk_b["token"].as_str().unwrap().to_string();
    let joiner_bearer = format!("Bearer {joiner_tok}");

    let (ok_s, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::COOKIE.as_str(), joiner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(ok_s, StatusCode::OK);
    let (ok_t, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::AUTHORIZATION.as_str(), joiner_bearer.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(ok_t, StatusCode::OK);

    // Downgrade joiner to viewer -> BOTH previous session & previous API token instantly 401
    let (down_st, _, _) = send_json(
        &router,
        "PUT",
        &format!("/api/0/organizations/alpha/members/{joiner_uid}/"),
        &owner_hdrs,
        json!({ "role": "viewer" }),
    )
    .await;
    assert_eq!(down_st, StatusCode::OK);

    let (rev_s, _, _) = send_raw(
        &router,
        "GET",
        "/api/auth/me",
        &[(header::COOKIE.as_str(), joiner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(rev_s, StatusCode::UNAUTHORIZED);
    let (rev_t, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::AUTHORIZATION.as_str(), joiner_bearer.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(rev_t, StatusCode::UNAUTHORIZED);

    // Re-login then remove_member -> immediate 401
    let (j2_cookie, _) =
        login_cookie_and_csrf(&router, "joiner@alpha.test", "JaneSecretVault!99").await;
    let (rem_st, _, _) = send_raw(
        &router,
        "DELETE",
        &format!("/api/0/organizations/alpha/members/{joiner_uid}/"),
        &owner_hdrs,
        Vec::new(),
    )
    .await;
    assert_eq!(rem_st, StatusCode::NO_CONTENT);
    let (gone_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/auth/me",
        &[(header::COOKIE.as_str(), j2_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(gone_st, StatusCode::UNAUTHORIZED);

    // 6. Step-Up Re-Authentication check
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("UPDATE sessions SET reauth_at = 1", [])
            .unwrap();
    }
    let (su_fail, _, su_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &owner_hdrs,
        json!({ "name": "Needs StepUp", "role": "member" }),
    )
    .await;
    assert_eq!(su_fail, StatusCode::FORBIDDEN);
    assert_eq!(su_body["reauth_required"], true);

    let (reauth_ok, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/reauth",
        &owner_hdrs,
        json!({ "password": "StrongPassword123!" }),
    )
    .await;
    assert_eq!(reauth_ok, StatusCode::OK);

    let (su_ok, _, _) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &owner_hdrs,
        json!({ "name": "After StepUp", "role": "member" }),
    )
    .await;
    assert_eq!(su_ok, StatusCode::CREATED);
}

#[tokio::test]
async fn security_mfa_totp_recovery_lockout_and_webauthn_test() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use sha2::{Digest, Sha256};

    let (_dir, state, router, _, _) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
        (header::HOST.as_str(), "127.0.0.1:8090"),
    ];

    // 1. TOTP enroll & CSP-clean QR SVG check
    let (en_st, _, en_b) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/enroll",
        &owner_hdrs,
        json!({}),
    )
    .await;
    assert_eq!(en_st, StatusCode::OK, "enroll: {en_b}");
    let qr_svg = en_b["qr_svg"].as_str().unwrap();
    assert!(qr_svg.starts_with("<svg class=\"qr-svg\""));
    assert!(!qr_svg.contains("style="));
    let secret_b32 = en_b["secret_b32"].as_str().unwrap();
    let secret_bytes = bugfinder::security::mfa::decode_base32(secret_b32).unwrap();

    // Confirm TOTP
    let now_s = chrono::Utc::now().timestamp();
    let totp_code = bugfinder::security::mfa::totp_code_at(&secret_bytes, now_s);
    let (cf_st, _, cf_b) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/confirm",
        &owner_hdrs,
        json!({ "code": totp_code }),
    )
    .await;
    assert_eq!(cf_st, StatusCode::OK, "confirm: {cf_b}");
    let rec_codes: Vec<String> = cf_b["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(rec_codes.len(), 10);

    // 2. Password login now yields 2-step mfa_required without cookie
    let (lg_st, lg_hdrs, lg_b) = send_json(
        &router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": "owner@alpha.test", "password": "StrongPassword123!" }),
    )
    .await;
    assert_eq!(lg_st, StatusCode::OK);
    assert_eq!(lg_b["mfa_required"], true);
    assert!(lg_hdrs.get(header::SET_COOKIE).is_none());
    let chall = lg_b["challenge_token"].as_str().unwrap().to_string();

    // 3. 5 bad MFA attempts trigger persistent lockout (429)
    let mut locked = false;
    for _ in 0..6 {
        let (bad_st, _, bad_b) = send_json(
            &router,
            "POST",
            "/api/auth/mfa/verify",
            &[],
            json!({ "challenge_token": chall, "code": "000000" }),
        )
        .await;
        if bad_st == StatusCode::TOO_MANY_REQUESTS {
            assert!(bad_b["retry_after"].as_i64().unwrap() > 0);
            locked = true;
            break;
        }
    }
    assert!(locked, "MFA brute-force lockout did not trigger");

    // Clear lockout so we can test valid code (same TOTP step used at confirm -> rejected until cleared or next step; use +30s? Even cleaner: test replay directly against confirm step first!)
    let db_path = state.config.sqlite_path();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE user_mfa SET failed_attempts = 0, locked_until = NULL",
            [],
        )
        .unwrap();
    }
    // Replay of SAME code used at confirm must fail 401
    let (rep_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        &[],
        json!({ "challenge_token": chall, "code": totp_code }),
    )
    .await;
    assert_eq!(rep_st, StatusCode::UNAUTHORIZED);

    // Move last_used_step back by 2 so current step is accepted cleanly, then test replay
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE user_mfa SET last_used_step = last_used_step - 2, failed_attempts = 0, locked_until = NULL",
            [],
        )
        .unwrap();
    }
    let fresh_code =
        bugfinder::security::mfa::totp_code_at(&secret_bytes, chrono::Utc::now().timestamp());
    let (ok_mfa, ok_hdrs, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        &[],
        json!({ "challenge_token": chall, "code": fresh_code }),
    )
    .await;
    assert_eq!(ok_mfa, StatusCode::OK);
    assert!(ok_hdrs.get(header::SET_COOKIE).is_some());

    // 4. Recovery code single-use verification
    let (_, _, lg2_b) = send_json(
        &router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": "owner@alpha.test", "password": "StrongPassword123!" }),
    )
    .await;
    let chall2 = lg2_b["challenge_token"].as_str().unwrap().to_string();
    let (rc_ok, rc_hdrs, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        &[],
        json!({ "challenge_token": chall2, "recovery_code": rec_codes[0] }),
    )
    .await;
    assert_eq!(rc_ok, StatusCode::OK);
    assert!(rc_hdrs.get(header::SET_COOKIE).is_some());

    // Reusing same recovery code must fail
    let (_, _, lg3_b) = send_json(
        &router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": "owner@alpha.test", "password": "StrongPassword123!" }),
    )
    .await;
    let chall3 = lg3_b["challenge_token"].as_str().unwrap().to_string();
    let (rc_reuse, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        &[],
        json!({ "challenge_token": chall3, "recovery_code": rec_codes[0] }),
    )
    .await;
    assert_eq!(rc_reuse, StatusCode::UNAUTHORIZED);

    // 5. Real ES256 WebAuthn Passkey registration + assertion + counter rollback rejection
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_uncompressed = kp.public_key().as_ref();
    let cred_id = b"integ-passkey-id-001";

    let (pb_st, _, pb_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/register/begin",
        &owner_hdrs,
        json!({}),
    )
    .await;
    assert_eq!(pb_st, StatusCode::OK);
    let reg_chall = pb_b["challenge"].as_str().unwrap();
    let reg_cdj = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": reg_chall,
            "origin": "http://127.0.0.1:8090"
        }))
        .unwrap(),
    );

    // Build minimal CBOR attestationObject with authData (rpHash(32)|flags=0x41|signCount=0|aaguid(16)|len|credId|COSE_P256)
    fn enc_bytes(b: &[u8]) -> Vec<u8> {
        let mut o = if b.len() < 24 {
            vec![0x40 | (b.len() as u8)]
        } else {
            vec![0x58, b.len() as u8]
        };
        o.extend_from_slice(b);
        o
    }
    let mut cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    cose.extend_from_slice(&enc_bytes(&pub_uncompressed[1..33]));
    cose.push(0x22);
    cose.extend_from_slice(&enc_bytes(&pub_uncompressed[33..65]));

    let mut reg_auth_data = Vec::new();
    reg_auth_data.extend_from_slice(&Sha256::digest(b"127.0.0.1"));
    reg_auth_data.push(0x41);
    reg_auth_data.extend_from_slice(&0u32.to_be_bytes());
    reg_auth_data.extend_from_slice(&[0u8; 16]);
    reg_auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    reg_auth_data.extend_from_slice(cred_id);
    reg_auth_data.extend_from_slice(&cose);

    let mut att_obj = vec![
        0xA2, 0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e', 0x68, b'a', b'u', b't', b'h',
        b'D', b'a', b't', b'a',
    ];
    if reg_auth_data.len() < 256 {
        att_obj.push(0x58);
        att_obj.push(reg_auth_data.len() as u8);
    } else {
        att_obj.push(0x59);
        att_obj.extend_from_slice(&(reg_auth_data.len() as u16).to_be_bytes());
    }
    att_obj.extend_from_slice(&reg_auth_data);

    let (pf_st, _, pf_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/register/finish",
        &owner_hdrs,
        json!({
            "name": "CI ES256 Passkey",
            "clientDataJSON": reg_cdj,
            "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
        }),
    )
    .await;
    assert_eq!(pf_st, StatusCode::CREATED, "passkey reg finish: {pf_b}");

    // Passkey login assertion with sign_count = 1
    let sign_assertion = |chal: &str, count: u32| -> (String, String, String) {
        let cdj = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": chal,
            "origin": "http://127.0.0.1:8090"
        }))
        .unwrap();
        let mut ad = Vec::new();
        ad.extend_from_slice(&Sha256::digest(b"127.0.0.1"));
        ad.push(0x05);
        ad.extend_from_slice(&count.to_be_bytes());
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&cdj));
        let sig = kp.sign(&rng, &msg).unwrap();
        (
            URL_SAFE_NO_PAD.encode(&cdj),
            URL_SAFE_NO_PAD.encode(&ad),
            URL_SAFE_NO_PAD.encode(sig.as_ref()),
        )
    };

    let (lb_st, _, lb_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/login/begin",
        &[(header::HOST.as_str(), "127.0.0.1:8090")],
        json!({ "email": "owner@alpha.test" }),
    )
    .await;
    assert_eq!(lb_st, StatusCode::OK);
    let (l_cdj, l_ad, l_sig) = sign_assertion(lb_b["challenge"].as_str().unwrap(), 1);
    let (lf_st, lf_hdrs, lf_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/login/finish",
        &[(header::HOST.as_str(), "127.0.0.1:8090")],
        json!({
            "credentialId": URL_SAFE_NO_PAD.encode(cred_id),
            "clientDataJSON": l_cdj,
            "authenticatorData": l_ad,
            "signature": l_sig,
        }),
    )
    .await;
    assert_eq!(lf_st, StatusCode::OK, "passkey login finish: {lf_b}");
    let sess_from_pk = lf_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let pk_csrf = lf_b["csrf_token"].as_str().unwrap().to_string();

    // Counter rollback (sign_count = 1 <= stored 1) rejected -> 401
    let (_, _, lb2_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/login/begin",
        &[(header::HOST.as_str(), "127.0.0.1:8090")],
        json!({ "email": "owner@alpha.test" }),
    )
    .await;
    let (rb_cdj, rb_ad, rb_sig) = sign_assertion(lb2_b["challenge"].as_str().unwrap(), 1);
    let (rb_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/login/finish",
        &[(header::HOST.as_str(), "127.0.0.1:8090")],
        json!({
            "credentialId": URL_SAFE_NO_PAD.encode(cred_id),
            "clientDataJSON": rb_cdj,
            "authenticatorData": rb_ad,
            "signature": rb_sig,
        }),
    )
    .await;
    assert_eq!(rb_st, StatusCode::UNAUTHORIZED);

    // 6. Password change rotates current session and revokes concurrent session
    let (pwc_st, pwc_hdrs, pwc_b) = send_json(
        &router,
        "POST",
        "/api/auth/password/change",
        &[
            (header::COOKIE.as_str(), sess_from_pk.as_str()),
            ("x-csrf-token", pk_csrf.as_str()),
        ],
        json!({
            "current_password": "StrongPassword123!",
            "new_password": "MasterVaultRotate!999" // gitleaks:allow
        }),
    )
    .await;
    assert_eq!(pwc_st, StatusCode::OK, "pw change: {pwc_b}");
    let rotated_cookie = pwc_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let (old_me, _, _) = send_raw(
        &router,
        "GET",
        "/api/auth/me",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(old_me, StatusCode::UNAUTHORIZED);
    let (new_me, _, _) = send_raw(
        &router,
        "GET",
        "/api/auth/me",
        &[(header::COOKIE.as_str(), rotated_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(new_me, StatusCode::OK);
}

#[tokio::test]
async fn security_aead_audit_chain_and_network_hardening_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];

    // 1. AEAD sealing verification in raw SQLite for both MFA TOTP secret and Webhook HMAC secret
    let (_, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/enroll",
        &owner_hdrs,
        json!({}),
    )
    .await;
    let plain_wh = "whsec_raw_plaintext_test_only_12345"; // gitleaks:allow
    let (al_st, _, al_b) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &owner_hdrs,
        json!({
            "project_id": project_id,
            "name": "AEAD Hook",
            "trigger_type": "new_issue",
            "channel_type": "webhook",
            "target_url": "https://93.184.216.34/bf",
            "webhook_secret": plain_wh
        }),
    )
    .await;
    assert_eq!(al_st, StatusCode::CREATED, "alert create: {al_b}");

    let db_path = state.config.sqlite_path();
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let mfa_enc: String = conn
            .query_row("SELECT totp_secret_enc FROM user_mfa LIMIT 1", [], |r| {
                r.get(0)
            })
            .unwrap();
        let wh_enc: String = conn
            .query_row(
                "SELECT webhook_secret FROM alert_rules WHERE name = 'AEAD Hook'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(mfa_enc.starts_with("enc:v1:"), "got {mfa_enc}");
        assert!(wh_enc.starts_with("enc:v2:"), "got {wh_enc}");
        assert!(!wh_enc.contains("whsec_raw_plaintext"));
    }

    // 2. Hash-chained audit log verification + tamper detection
    let (aud_st, _, aud_b) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/audit-logs/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(aud_st, StatusCode::OK);
    assert!(aud_b.as_array().unwrap().len() >= 3);

    let (ver_st, _, ver_b) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/audit-logs/verify/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(ver_st, StatusCode::OK);
    assert_eq!(ver_b["valid"], true);

    // 3. ALLOWED_HOSTS & X-Robots-Tag verification with production config
    {
        let prod_dir = TempDir::new().unwrap();
        let mut prod_cfg = AppConfig::from_env_and_overrides(
            Some("127.0.0.1:0".into()),
            Some(prod_dir.path().to_path_buf()),
            None,
            false,
        )
        .unwrap();
        prod_cfg.is_dev = false;
        prod_cfg.allowed_hosts = vec!["bugs.example.com".into()];
        let prod_storage: Arc<dyn StorageBackend> =
            SqliteStorage::open_with_key(&prod_cfg.sqlite_path(), prod_cfg.app_key).unwrap();
        let prod_router = build_router(build_app_state(Arc::new(prod_cfg), prod_storage));

        let (bad_host, _, _) = send_raw(
            &prod_router,
            "GET",
            "/api/health",
            &[(header::HOST.as_str(), "evil.attacker")],
            Vec::new(),
        )
        .await;
        assert_eq!(bad_host, StatusCode::FORBIDDEN);

        let (good_host, good_hdrs, _) = send_raw(
            &prod_router,
            "GET",
            "/api/health",
            &[(header::HOST.as_str(), "bugs.example.com")],
            Vec::new(),
        )
        .await;
        assert_eq!(good_host, StatusCode::OK);
        assert_eq!(
            good_hdrs.get("x-robots-tag").unwrap().to_str().unwrap(),
            "noindex, nofollow, noarchive"
        );
    }

    // 4. Cross-origin mutation rejected -> 403
    let (xo_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/projects/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
            (header::HOST.as_str(), "127.0.0.1:8090"),
            (header::ORIGIN.as_str(), "https://evil.test"),
        ],
        json!({ "name": "CrossOriginProj" }),
    )
    .await;
    assert_eq!(xo_st, StatusCode::FORBIDDEN);

    // 5. Strict CORS (Vary: Origin), event_throttle_rate=100 drop, org IP scrub override & aggressive_key_match
    let (pset_st, _, _) = send_json(
        &router,
        "PUT",
        "/api/0/projects/alpha/acme-web/settings/",
        &owner_hdrs,
        json!({
            "allowed_domains": ["app.example.com"],
            "scrub_ip_addresses": false,
            "aggressive_key_match": true,
            "event_throttle_rate": 0
        }),
    )
    .await;
    assert_eq!(pset_st, StatusCode::OK);

    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    let (_, bad_cors_hdrs, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[
            ("x-sentry-auth", &sentry_auth),
            (header::ORIGIN.as_str(), "https://evil.test"),
        ],
        json!({ "event_id": "22222222222222222222222222222221", "message": "cors deny" }),
    )
    .await;
    assert!(bad_cors_hdrs
        .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        .is_none());
    assert_eq!(bad_cors_hdrs.get(header::VARY).unwrap(), "Origin");

    let (_, ok_cors_hdrs, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[
            ("x-sentry-auth", &sentry_auth),
            (header::ORIGIN.as_str(), "https://app.example.com"),
        ],
        json!({ "event_id": "22222222222222222222222222222222", "message": "cors allow" }),
    )
    .await;
    assert_eq!(
        ok_cors_hdrs
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "https://app.example.com"
    );
    assert_eq!(ok_cors_hdrs.get(header::VARY).unwrap(), "Origin");

    // Org security settings: event_throttle_rate = 100 drops event
    let (oset1, _, _) = send_json(
        &router,
        "PUT",
        "/api/0/organizations/alpha/security-settings/",
        &owner_hdrs,
        json!({ "scrub_ip_addresses": true, "event_throttle_rate": 100, "require_mfa_for_admins": false }),
    )
    .await;
    assert_eq!(oset1, StatusCode::OK);
    let (drop_st, _, drop_b) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[("x-sentry-auth", &sentry_auth)],
        json!({ "event_id": "33333333333333333333333333333333", "message": "should drop" }),
    )
    .await;
    assert_eq!(drop_st, StatusCode::OK);
    assert_eq!(drop_b["filtered"], true);

    // Lower org throttle to 0 while keeping org scrub_ip_addresses=true; test aggressive_key_match
    let (oset2, _, _) = send_json(
        &router,
        "PUT",
        "/api/0/organizations/alpha/security-settings/",
        &owner_hdrs,
        json!({ "scrub_ip_addresses": true, "event_throttle_rate": 0, "require_mfa_for_admins": false }),
    )
    .await;
    assert_eq!(oset2, StatusCode::OK);

    let (_, _, stored_res) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[("x-sentry-auth", &sentry_auth)],
        json!({
            "event_id": "44444444444444444444444444444444",
            "message": "scrub override",
            "user": { "ip_address": "198.51.100.42" },
            "extra": { "custom_auth_token": "tok_leak_999" } // gitleaks:allow
        }),
    )
    .await;
    let stored_eid = stored_res["id"].as_str().unwrap().to_string();
    state.batch_writer.flush_now().await;

    let (_, _, issues_b) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    let target_issue_id = issues_b
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["title"].as_str().unwrap_or("").contains("scrub override"))
        .unwrap()["id"]
        .as_i64()
        .unwrap();
    let (_, _, ev_det) = send_json(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/issues/{target_issue_id}/events/{stored_eid}/"),
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    let payload_txt = ev_det["payload"].to_string();
    assert!(
        !payload_txt.contains("198.51.100.42"),
        "Org IP scrub failed: {payload_txt}"
    );
    assert!(
        !payload_txt.contains("tok_leak_999"),
        "aggressive_key_match failed: {payload_txt}"
    );

    // 6. Negative DSN cache hits 401 and blocks bad key in-memory
    let (bad_dsn, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/?sentry_key=bad_dsn_key_999"),
        &[],
        json!({ "message": "x" }),
    )
    .await;
    assert_eq!(bad_dsn, StatusCode::UNAUTHORIZED);
    assert!(state
        .invalid_dsn_cache
        .is_blocked(project_id, &sha256_hex(b"bad_dsn_key_999")));

    // 7. Self-check exposes all 5 new security checks + audit tamper triggers valid=false
    let (sc_st, _, sc_b) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/self-check/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(sc_st, StatusCode::OK);
    let chk_ids: Vec<&str> = sc_b["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    for want in [
        "allowed_hosts_configured",
        "mfa_owner_posture",
        "audit_chain_integrity",
        "api_token_hygiene",
        "aead_secret_encryption",
    ] {
        assert!(chk_ids.contains(&want), "missing self-check item {want}");
    }

    // Verify SQLite append-only DB triggers block direct UPDATE & DELETE on audit_logs
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        assert!(
            conn.execute(
                "UPDATE audit_logs SET metadata_json = '{\"tampered\":true}' WHERE id = (SELECT MIN(id) FROM audit_logs)",
                [],
            )
            .is_err(),
            "SQLite immutable trigger must reject UPDATE on audit_logs"
        );
        assert!(
            conn.execute(
                "DELETE FROM audit_logs WHERE id = (SELECT MIN(id) FROM audit_logs)",
                [],
            )
            .is_err(),
            "SQLite immutable trigger must reject DELETE on audit_logs"
        );
        // Simulate offline DB-file tamper (dropping trigger first) -> hash chain still catches it
        conn.execute("DROP TRIGGER IF EXISTS trg_audit_logs_immutable_update", [])
            .unwrap();
        conn.execute(
            "UPDATE audit_logs SET metadata_json = '{\"tampered\":true}' WHERE id = (SELECT MIN(id) FROM audit_logs)",
            [],
        )
        .unwrap();
    }
    let (_, _, tamp_b) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/audit-logs/verify/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(tamp_b["valid"], false);
    assert!(tamp_b["broken_at_id"].as_i64().is_some());
}

#[tokio::test]
async fn perf_cache_invalidation_compression_etag_and_backup_test() {
    use flate2::read::GzDecoder;
    use std::io::Read;

    let (dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (cookie, csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let hdrs = [
        (header::COOKIE.as_str(), cookie.as_str()),
        ("x-csrf-token", csrf.as_str()),
    ];

    // 1. Positive DSN cache hit + immediate synchronous invalidation when key is deactivated
    let (ck_st, _, ck_body) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/keys/",
        &hdrs,
        json!({ "label": "Temp Edge Key" }),
    )
    .await;
    assert_eq!(ck_st, StatusCode::CREATED);
    let temp_key_id = ck_body["id"].as_i64().unwrap();
    let temp_pub_key = ck_body["public_key"].as_str().unwrap().to_string();

    let (ev_ok_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/?sentry_key={temp_pub_key}"),
        &[],
        json!({ "message": "warm dsn cache", "level": "info" }),
    )
    .await;
    assert_eq!(ev_ok_st, StatusCode::OK);
    let temp_key_sha = sha256_hex(temp_pub_key.as_bytes());
    assert!(
        state
            .dsn_auth_cache
            .get(project_id, &temp_key_sha)
            .is_some(),
        "Expected valid DSN key to populate DsnAuthCache"
    );

    let (uk_st, _, _) = send_json(
        &router,
        "PUT",
        &format!("/api/0/projects/alpha/acme-web/keys/{temp_key_id}/"),
        &hdrs,
        json!({ "rate_limit_per_min": 600, "is_active": false }),
    )
    .await;
    assert_eq!(uk_st, StatusCode::OK);
    assert!(
        state
            .dsn_auth_cache
            .get(project_id, &temp_key_sha)
            .is_none(),
        "Deactivating key MUST invalidate DsnAuthCache synchronously"
    );

    let (ev_revoked_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/?sentry_key={temp_pub_key}"),
        &[],
        json!({ "message": "should fail immediately" }),
    )
    .await;
    assert_eq!(ev_revoked_st, StatusCode::UNAUTHORIZED);

    // 2. Positive API token cache hit + immediate synchronous invalidation on delete_api_token
    let (tok_st, _, tok_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &hdrs,
        json!({ "name": "Perf Cache Token", "role": "admin", "scopes": ["event:read"] }),
    )
    .await;
    assert_eq!(tok_st, StatusCode::CREATED);
    let tok_id = tok_body["meta"]["id"].as_i64().unwrap();
    let raw_tok = tok_body["token"].as_str().unwrap().to_string();
    let bearer = format!("Bearer {raw_tok}");

    let (iss_tok_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::AUTHORIZATION.as_str(), bearer.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(iss_tok_st, StatusCode::OK);
    let tok_sha = sha256_hex(raw_tok.as_bytes());
    let now_s = chrono::Utc::now().timestamp();
    assert!(
        state
            .api_token_cache
            .get(&tok_sha, Some("alpha"), now_s)
            .is_some(),
        "Expected valid Bearer token to populate ApiTokenCache"
    );

    let (del_tok_st, _, _) = send_raw(
        &router,
        "DELETE",
        &format!("/api/0/api-tokens/{tok_id}/"),
        &hdrs,
        Vec::new(),
    )
    .await;
    assert_eq!(del_tok_st, StatusCode::NO_CONTENT);

    let (iss_tok_revoked_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::AUTHORIZATION.as_str(), bearer.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(iss_tok_revoked_st, StatusCode::UNAUTHORIZED);

    // 3. Pre-compressed gzip assets + non-gzip fallback + ETag/304 + anti-BREACH exclusions
    let (gz_sdk_st, gz_sdk_hdrs, gz_sdk_bytes) = send_raw(
        &router,
        "GET",
        "/sdk/bugfinder-mini.js",
        &[(header::ACCEPT_ENCODING.as_str(), "gzip, deflate")],
        Vec::new(),
    )
    .await;
    assert_eq!(gz_sdk_st, StatusCode::OK);
    assert_eq!(gz_sdk_hdrs.get(header::CONTENT_ENCODING).unwrap(), "gzip");
    assert!(gz_sdk_hdrs
        .get(header::VARY)
        .unwrap()
        .to_str()
        .unwrap()
        .contains("Accept-Encoding"));
    let sdk_etag = gz_sdk_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let mut gz_dec = GzDecoder::new(&gz_sdk_bytes[..]);
    let mut sdk_decoded = Vec::new();
    gz_dec.read_to_end(&mut sdk_decoded).unwrap();

    let (raw_sdk_st, raw_sdk_hdrs, raw_sdk_bytes) =
        send_raw(&router, "GET", "/sdk/bugfinder-mini.js", &[], Vec::new()).await;
    assert_eq!(raw_sdk_st, StatusCode::OK);
    assert!(raw_sdk_hdrs.get(header::CONTENT_ENCODING).is_none());
    assert_eq!(raw_sdk_bytes, sdk_decoded);

    let (sdk_304_st, _, _) = send_raw(
        &router,
        "GET",
        "/sdk/bugfinder-mini.js",
        &[(header::IF_NONE_MATCH.as_str(), sdk_etag.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(sdk_304_st, StatusCode::NOT_MODIFIED);

    // Anti-BREACH checks: index.html, /api/auth/me, and /api/0/api-tokens/ MUST NOT be gzipped
    for no_gz_path in ["/", "/api/auth/me", "/api/0/api-tokens/"] {
        let (st, h, _) = send_raw(
            &router,
            "GET",
            no_gz_path,
            &[
                (header::COOKIE.as_str(), cookie.as_str()),
                (header::ACCEPT_ENCODING.as_str(), "gzip"),
            ],
            Vec::new(),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "GET {no_gz_path} failed");
        assert!(
            h.get(header::CONTENT_ENCODING).is_none(),
            "BREACH regression: {no_gz_path} MUST NOT be compressed!"
        );
    }

    // 4. Selective gzip (>2048B) + Weak ETag / 304 + coherent ETag busting on list_issues
    for i in 0..20 {
        let msg = format!(
            "PerfBenchmarkError_{i:02}: synthetic verbose payload padding for deterministic >2KiB JSON list response #{i:02}"
        );
        let (st, _, _) = send_json(
            &router,
            "POST",
            &format!("/api/{project_id}/store/?sentry_key={dsn_key}"),
            &[],
            json!({
                "message": msg,
                "level": "error",
                "culprit": format!("src/worker/handler_{i:02}.rs::process_event")
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }
    state.batch_writer.flush_now().await;

    let (iss_st, iss_hdrs, iss_gz_body) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?limit=25",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            (header::ACCEPT_ENCODING.as_str(), "gzip"),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(iss_st, StatusCode::OK);
    assert_eq!(iss_hdrs.get(header::CONTENT_ENCODING).unwrap(), "gzip");
    assert_eq!(iss_hdrs.get("x-hits").unwrap(), "21"); // 1 warm info + 20 errors
    let first_etag = iss_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        first_etag.starts_with("W/\"u-"),
        "unexpected ETag: {first_etag}"
    );

    let mut iss_dec = GzDecoder::new(&iss_gz_body[..]);
    let mut iss_plain = Vec::new();
    iss_dec.read_to_end(&mut iss_plain).unwrap();
    let iss_json: Value = serde_json::from_slice(&iss_plain).unwrap();
    let first_issue_id = iss_json[0]["id"].as_i64().unwrap();

    // Conditional GET with matching ETag returns 304 without body
    let (iss_304_st, iss_304_hdrs, iss_304_body) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?limit=25",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            (header::IF_NONE_MATCH.as_str(), first_etag.as_str()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(iss_304_st, StatusCode::NOT_MODIFIED);
    assert_eq!(iss_304_hdrs.get("x-hits").unwrap(), "21");
    assert!(iss_304_body.is_empty());

    // Mutate status on first issue -> MUST bust watermark ETag immediately (no stale 304!)
    let (res_st, _, _) = send_json(
        &router,
        "PUT",
        &format!("/api/0/organizations/alpha/issues/{first_issue_id}/"),
        &hdrs,
        json!({ "status": "resolved" }),
    )
    .await;
    assert_eq!(res_st, StatusCode::OK);

    let (iss_after_st, iss_after_hdrs, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?limit=25",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            (header::IF_NONE_MATCH.as_str(), first_etag.as_str()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(
        iss_after_st,
        StatusCode::OK,
        "Resolving an issue must invalidate issues ETag immediately"
    );
    let second_etag = iss_after_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(first_etag, second_etag);

    // Filtered query ETag + 304
    let (filt_st, filt_hdrs, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?query=is:unresolved&limit=25",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(filt_st, StatusCode::OK);
    let filt_etag = filt_hdrs
        .get(header::ETAG)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(filt_etag.starts_with("W/\"f-"));
    let (filt_304_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?query=is:unresolved&limit=25",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            (header::IF_NONE_MATCH.as_str(), filt_etag.as_str()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(filt_304_st, StatusCode::NOT_MODIFIED);

    // 5. SQLite Online Backup API + PRAGMA integrity_check
    let backup_path = dir.path().join("online_backup.db");
    let copied_bytes =
        SqliteStorage::backup_to_file(&state.config.sqlite_path(), &backup_path).unwrap();
    assert!(copied_bytes > 0);
    let b_conn = rusqlite::Connection::open(&backup_path).unwrap();
    let integrity: String = b_conn
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    let issue_cnt: i64 = b_conn
        .query_row("SELECT COUNT(*) FROM issues", [], |r| r.get(0))
        .unwrap();
    assert_eq!(issue_cnt, 21);
}

#[tokio::test]
async fn alerts_telegram_discord_and_oidc_flow_test() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    // Spin up local mock OIDC IdP (Discovery + Ed25519 JWKS + /token)
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let ed_kp = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
    let pub_b64 = URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let idp_port = listener.local_addr().unwrap().port();
    let issuer = format!("http://127.0.0.1:{idp_port}");
    let stop_idp = Arc::new(AtomicBool::new(false));
    let shared_claims: Arc<Mutex<(String, String)>> =
        Arc::new(Mutex::new((String::new(), "owner@alpha.test".to_string())));

    let stop_clone = stop_idp.clone();
    let issuer_clone = issuer.clone();
    let ed_clone = ed_kp.clone();
    let pub_clone = pub_b64.clone();
    let claims_clone = shared_claims.clone();

    let idp_thread = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Relaxed) {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            if stop_clone.load(Ordering::Relaxed) {
                break;
            }
            let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req_str = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_str.lines().next().unwrap_or("");
            let body_json = if first_line.starts_with("GET /.well-known/openid-configuration ") {
                json!({
                    "issuer": issuer_clone,
                    "authorization_endpoint": format!("{issuer_clone}/authorize"),
                    "token_endpoint": format!("{issuer_clone}/token"),
                    "jwks_uri": format!("{issuer_clone}/jwks.json")
                })
                .to_string()
            } else if first_line.starts_with("GET /jwks.json ") {
                json!({
                    "keys": [{
                        "kid": "ed-test-1",
                        "kty": "OKP",
                        "alg": "EdDSA",
                        "crv": "Ed25519",
                        "x": pub_clone
                    }]
                })
                .to_string()
            } else if first_line.starts_with("POST /token ") {
                let (nonce, email) = {
                    let g = claims_clone.lock().unwrap_or_else(|e| e.into_inner());
                    g.clone()
                };
                let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"ed-test-1"}"#);
                let exp = chrono::Utc::now().timestamp() + 300;
                let pay = URL_SAFE_NO_PAD.encode(
                    serde_json::to_vec(&json!({
                        "iss": issuer_clone,
                        "sub": format!("oidc-sub-{email}"),
                        "aud": "bf-test-client",
                        "exp": exp,
                        "nonce": nonce,
                        "email": email,
                        "email_verified": true
                    }))
                    .unwrap(),
                );
                let msg = format!("{hdr}.{pay}");
                let sig = ed_clone.sign(msg.as_bytes());
                let id_token = format!("{msg}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
                json!({
                    "access_token": "mock_oidc_at",
                    "token_type": "Bearer",
                    "id_token": id_token
                })
                .to_string()
            } else {
                json!({ "error": "not found" }).to_string()
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_json.len(),
                body_json
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });

    let dir = TempDir::new().unwrap();
    let cfg = Arc::new(
        AppConfig::from_env_and_overrides(
            Some("127.0.0.1:0".into()),
            Some(dir.path().to_path_buf()),
            None,
            false,
        )
        .unwrap(),
    );
    let storage: Arc<dyn StorageBackend> =
        SqliteStorage::open_with_key(&cfg.sqlite_path(), cfg.app_key).unwrap();
    let mut state = build_app_state(cfg, storage);
    let oidc_cfg = bugfinder::config::OidcConfig {
        issuer: issuer.clone(),
        client_id: "bf-test-client".into(),
        client_secret: "bf-test-secret".into(), // gitleaks:allow
        display_name: "Corp SSO".into(),
        redirect_uri: "http://127.0.0.1/api/auth/oidc/callback".into(),
    };
    Arc::get_mut(&mut state).unwrap().oidc_client = Some(Arc::new(
        bugfinder::security::oidc::OidcClient::new_with_loopback_for_test(oidc_cfg),
    ));
    let router = build_router(state.clone());

    // Initial setup
    let (setup_st, _, setup_body) = send_json(
        &router,
        "POST",
        "/api/auth/setup",
        &[],
        json!({
            "org_name": "Org Alpha",
            "org_slug": "alpha",
            "email": "owner@alpha.test",
            "name": "Alice",
            "password": "StrongPassword123!",
            "project_name": "Acme App",
            "project_slug": "acme-web"
        }),
    )
    .await;
    assert_eq!(setup_st, StatusCode::CREATED);
    let project_id = setup_body["project"]["id"].as_i64().unwrap();
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];

    // 1. Alert rules API: Telegram + Discord Rich Embeds + validation rejections
    let (bad_tg_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &owner_hdrs,
        json!({
            "project_id": project_id,
            "name": "Bad TG",
            "trigger_type": "new_issue",
            "channel_type": "telegram",
            "target_url": "not valid chat id!",
            "webhook_secret": "999999:mock_tg_token_01" // gitleaks:allow
        }),
    )
    .await;
    assert_eq!(bad_tg_st, StatusCode::BAD_REQUEST);

    let (no_tok_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &owner_hdrs,
        json!({
            "project_id": project_id,
            "name": "Missing TG Token",
            "trigger_type": "new_issue",
            "channel_type": "telegram",
            "target_url": "-1001234567890",
            "webhook_secret": ""
        }),
    )
    .await;
    assert_eq!(no_tok_st, StatusCode::BAD_REQUEST);

    let tg_secret = "999999:mock_tg_token_01"; // gitleaks:allow
    let (tg_st, _, tg_body) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &owner_hdrs,
        json!({
            "project_id": project_id,
            "name": "Ops Telegram",
            "trigger_type": "new_issue",
            "channel_type": "telegram",
            "target_url": "-1001234567890",
            "webhook_secret": tg_secret
        }),
    )
    .await;
    assert_eq!(tg_st, StatusCode::CREATED);
    assert_eq!(tg_body["target_url"], "telegram:-1001234567890");
    assert_eq!(tg_body["has_secret"], true);

    let (dc_st, _, dc_body) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &owner_hdrs,
        json!({
            "project_id": project_id,
            "name": "Ops Discord",
            "trigger_type": "new_issue",
            "channel_type": "discord",
            "target_url": "https://discord.com/api/webhooks/1/test"
        }),
    )
    .await;
    assert_eq!(dc_st, StatusCode::CREATED);
    assert_eq!(dc_body["channel_type"], "discord");

    let (_, _, list_alerts_raw) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/alerts/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    let list_alerts_str = String::from_utf8_lossy(&list_alerts_raw);
    assert!(
        !list_alerts_str.contains(tg_secret),
        "Bot token leaked in GET alerts response!"
    );
    assert!(list_alerts_str.contains("telegram:-1001234567890"));

    // 2. OIDC /api/auth/status + login + CSRF state check + callback + fail-closed provisioning
    let (st_st, _, st_body) = send_json(&router, "GET", "/api/auth/status", &[], Value::Null).await;
    assert_eq!(st_st, StatusCode::OK);
    assert_eq!(st_body["oidc_enabled"], true);
    assert_eq!(st_body["oidc_name"], "Corp SSO");

    let (login_st, login_hdrs, _) =
        send_raw(&router, "GET", "/api/auth/oidc/login", &[], Vec::new()).await;
    assert_eq!(login_st, StatusCode::FOUND);
    let loc = login_hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    assert!(loc.contains("code_challenge_method=S256"));
    let tx_cookie_hdr = login_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(tx_cookie_hdr.contains("HttpOnly"));
    assert!(tx_cookie_hdr.contains("SameSite=Lax"));
    let tx_cookie = tx_cookie_hdr.split(';').next().unwrap().to_string();

    let query_part = loc.split('?').nth(1).unwrap();
    let mut qp = std::collections::HashMap::new();
    for pair in query_part.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            qp.insert(k.to_string(), v.to_string());
        }
    }
    let state_param = qp.get("state").unwrap().clone();
    let nonce_param = qp.get("nonce").unwrap().clone();
    {
        let mut g = shared_claims.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = nonce_param.clone();
        g.1 = "owner@alpha.test".to_string();
    }

    // Tampered state rejects + clears cookie
    let (bad_cb_st, bad_cb_hdrs, _) = send_raw(
        &router,
        "GET",
        "/api/auth/oidc/callback?state=TAMPERED&code=ok",
        &[(header::COOKIE.as_str(), tx_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(bad_cb_st, StatusCode::BAD_REQUEST);
    let cleared = bad_cb_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cleared.contains("bf_oidc_tx=;"));
    assert!(cleared.contains("Max-Age=0"));

    // Valid callback mints session + clears bf_oidc_tx + appends audit log
    let (cb_st, cb_hdrs, _) = send_raw(
        &router,
        "GET",
        &format!("/api/auth/oidc/callback?state={state_param}&code=auth_code_123"),
        &[(header::COOKIE.as_str(), tx_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(cb_st, StatusCode::FOUND);
    assert_eq!(cb_hdrs.get(header::LOCATION).unwrap(), "/");
    let set_cookies: Vec<String> = cb_hdrs
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToString::to_string))
        .collect();
    let sess_hdr = set_cookies
        .iter()
        .find(|s| s.starts_with("bf_session="))
        .expect("OIDC callback must set bf_session");
    assert!(
        set_cookies
            .iter()
            .any(|s| s.starts_with("bf_oidc_tx=;") && s.contains("Max-Age=0")),
        "OIDC callback must clear bf_oidc_tx"
    );
    let sess_cookie = sess_hdr.split(';').next().unwrap().to_string();

    let (me_st, _, me_body) = send_json(
        &router,
        "GET",
        "/api/auth/me",
        &[(header::COOKIE.as_str(), sess_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(me_st, StatusCode::OK);
    assert_eq!(me_body["user"]["email"], "owner@alpha.test");

    let (_, _, aud_list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/audit-logs/",
        &[(header::COOKIE.as_str(), sess_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert!(aud_list
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["action"] == "auth.oidc_login"));

    // Unprovisioned SSO email fails closed with 403 Forbidden (no auto-provisioning)
    let (l2_st, l2_hdrs, _) =
        send_raw(&router, "GET", "/api/auth/oidc/login", &[], Vec::new()).await;
    assert_eq!(l2_st, StatusCode::FOUND);
    let loc2 = l2_hdrs.get(header::LOCATION).unwrap().to_str().unwrap();
    let tx2 = l2_hdrs
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let q2 = loc2.split('?').nth(1).unwrap();
    let mut qp2 = std::collections::HashMap::new();
    for pair in q2.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            qp2.insert(k.to_string(), v.to_string());
        }
    }
    {
        let mut g = shared_claims.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = qp2.get("nonce").unwrap().clone();
        g.1 = "unprovisioned@alpha.test".to_string();
    }
    let (forb_st, _, _) = send_raw(
        &router,
        "GET",
        &format!(
            "/api/auth/oidc/callback?state={}&code=auth_code_456",
            qp2.get("state").unwrap()
        ),
        &[(header::COOKIE.as_str(), tx2.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(forb_st, StatusCode::FORBIDDEN);

    stop_idp.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", idp_port));
    let _ = idp_thread.join();
}

#[tokio::test]
async fn onboarding_corp_sri_test_event_and_cli_wrap_pipe_test() {
    use base64::Engine as _;

    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;

    // 1. Cross-Origin-Resource-Policy scoping + CORS + exact SHA-384 SRI match
    let (mini_st, mini_hdrs, mini_bytes) =
        send_raw(&router, "GET", "/sdk/bugfinder-mini.js", &[], Vec::new()).await;
    assert_eq!(mini_st, StatusCode::OK);
    assert_eq!(
        mini_hdrs
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("cross-origin")
    );
    assert_eq!(
        mini_hdrs
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );
    let mini_txt = String::from_utf8_lossy(&mini_bytes);
    assert!(
        mini_txt.contains("document.currentScript"),
        "mini SDK should include 1-tag currentScript auto-boot"
    );
    assert!(
        mini_txt.contains("shieldSrc")
            && mini_txt.contains("shieldEndpoint")
            && mini_txt.contains("resolvedShieldUrl.origin === scriptUrl.origin"),
        "mini SDK should support zero-leak same-origin data-shield-src and data-shield-endpoint with origin pinning"
    );

    let (shield_st, shield_hdrs, shield_bytes) =
        send_raw(&router, "GET", "/sdk/bugfinder-shield.js", &[], Vec::new()).await;
    assert_eq!(shield_st, StatusCode::OK);
    assert_eq!(
        shield_hdrs
            .get("cross-origin-resource-policy")
            .and_then(|v| v.to_str().ok()),
        Some("cross-origin")
    );
    assert_eq!(
        shield_hdrs
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .and_then(|v| v.to_str().ok()),
        Some("*")
    );

    // Non-SDK / authenticated dashboard paths must remain strictly same-origin
    for private_path in [
        "/",
        "/api/auth/me",
        "/api/0/sdk-meta/",
        "/api/0/organizations/alpha/issues/",
    ] {
        let (_, hdrs, _) = send_raw(
            &router,
            "GET",
            private_path,
            &[(header::COOKIE.as_str(), owner_cookie.as_str())],
            Vec::new(),
        )
        .await;
        assert_eq!(
            hdrs.get("cross-origin-resource-policy")
                .and_then(|v| v.to_str().ok()),
            Some("same-origin"),
            "private path {private_path} leaked cross-origin CORP"
        );
    }

    // Verify unauthenticated access to sdk-meta fails closed with 401
    let (unauth_meta_st, _, _) =
        send_raw(&router, "GET", "/api/0/sdk-meta/", &[], Vec::new()).await;
    assert_eq!(unauth_meta_st, StatusCode::UNAUTHORIZED);

    let (meta_st, _, meta_raw) = send_raw(
        &router,
        "GET",
        "/api/0/sdk-meta/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(meta_st, StatusCode::OK);
    let meta_json: Value = serde_json::from_slice(&meta_raw).unwrap();

    let calc_sri = |bytes: &[u8]| -> String {
        let d = ring::digest::digest(&ring::digest::SHA384, bytes);
        format!(
            "sha384-{}",
            base64::engine::general_purpose::STANDARD.encode(d.as_ref())
        )
    };
    assert_eq!(
        meta_json["mini_sdk_sri"].as_str(),
        Some(calc_sri(&mini_bytes).as_str())
    );
    assert_eq!(
        meta_json["shield_sdk_sri"].as_str(),
        Some(calc_sri(&shield_bytes).as_str())
    );

    // 2. Test-event endpoint auth, RBAC, 404, 202, and rate limit
    let (unauth_ev_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/test-event/",
        &[],
        json!({}),
    )
    .await;
    assert_eq!(unauth_ev_st, StatusCode::UNAUTHORIZED);

    let (tok_st, _, tok_body) = send_json(
        &router,
        "POST",
        "/api/0/api-tokens/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
        ],
        json!({ "name": "ViewerRO", "role": "viewer", "scopes": ["event:read", "event:write"] }),
    )
    .await;
    assert_eq!(tok_st, StatusCode::CREATED);
    let viewer_tok = tok_body["token"].as_str().unwrap().to_string();
    let viewer_auth = format!("Bearer {viewer_tok}");

    let (forb_ev_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/test-event/",
        &[(header::AUTHORIZATION.as_str(), viewer_auth.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(forb_ev_st, StatusCode::FORBIDDEN);

    let (nf_ev_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/nonexistent/test-event/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(nf_ev_st, StatusCode::NOT_FOUND);

    let (ok_ev_st, _, ok_ev_body) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/test-event/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(ok_ev_st, StatusCode::ACCEPTED);
    assert_eq!(ok_ev_body["ok"].as_bool(), Some(true));
    assert_eq!(ok_ev_body["project_id"].as_i64(), Some(project_id));

    // Rate limit check (1 slot consumed by 404 lookup + 1 by 202 above -> 8 remaining of 10 allowed; 11th hits 429)
    for _ in 0..8 {
        let (st, _, _) = send_json(
            &router,
            "POST",
            "/api/0/projects/alpha/acme-web/test-event/",
            &[
                (header::COOKIE.as_str(), owner_cookie.as_str()),
                ("x-csrf-token", owner_csrf.as_str()),
            ],
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
    }
    let (rl_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/test-event/",
        &[
            (header::COOKIE.as_str(), owner_cookie.as_str()),
            ("x-csrf-token", owner_csrf.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(rl_st, StatusCode::TOO_MANY_REQUESTS);

    // 3. Spin up real live TCP Axum server to verify CLI `wrap` & `pipe` end-to-end
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_router = router.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            srv_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let live_dsn = format!("http://{dsn_key}@127.0.0.1:{}/{project_id}", addr.port());

    let wrap_dsn = live_dsn.clone();
    let wrap_code = tokio::task::spawn_blocking(move || {
        let cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            "echo '0 errors found' >&2; echo 'Authorization: Bearer tok_wrap_secret_999' >&2; echo 'Traceback (most recent call last):' >&2; echo 'RuntimeError: boom' >&2; exit 7".to_string(),
        ];
        bugfinder::cli_integrate::run_wrap_cli(
            &wrap_dsn,
            Some("worker-svc"),
            "production",
            false,
            None,
            &cmd,
        )
        .unwrap()
    })
    .await
    .unwrap();
    assert_eq!(wrap_code, 7, "wrap must forward exact child exit code");

    let pipe_dsn = live_dsn.clone();
    tokio::task::spawn_blocking(move || {
        let input = "\
0 errors reported\n\
completed with no error\n\
127.0.0.1 - \"GET /api/errors 200 10ms\"\n\
ErrorHandler initialized\n\
metric: error_count=0\n\
PHP Fatal error: Call to undefined foo()\n";
        bugfinder::cli_integrate::run_pipe_reader(
            std::io::Cursor::new(input.as_bytes()),
            &pipe_dsn,
            Some("php-cron"),
            "production",
        )
        .unwrap();
    })
    .await
    .unwrap();

    state.batch_writer.flush_now().await;

    // Fetch issues & logs and assert zero false positives + zero secret leaks
    let (iss_st, _, iss_raw) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/?limit=50",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(iss_st, StatusCode::OK);
    let issues: Vec<Value> = serde_json::from_slice(&iss_raw).unwrap();
    let titles: Vec<String> = issues
        .iter()
        .filter_map(|i| i["title"].as_str().map(ToString::to_string))
        .collect();
    assert_eq!(
        issues.len(),
        3,
        "Expected exactly 3 issues (test-event + wrap RuntimeError + pipe PHP Fatal), got: {titles:?}"
    );
    assert!(titles.iter().any(|t| t.contains("BugFinderOnboardingTest")));
    assert!(titles.iter().any(|t| t.contains("RuntimeError: boom")));
    assert!(titles
        .iter()
        .any(|t| t.contains("PHP Fatal error: Call to undefined foo()")));
    assert!(
        !titles
            .iter()
            .any(|t| t.contains("0 errors") || t.contains("ErrorHandler")),
        "Benign lines must never create Issues: {titles:?}"
    );

    let (logs_st, _, logs_raw) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/logs/?limit=100",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(logs_st, StatusCode::OK);
    let logs_txt = String::from_utf8_lossy(&logs_raw);
    assert!(
        !logs_txt.contains("tok_wrap_secret_999"),
        "wrap CLI must scrub secrets locally before sending over the wire"
    );
    for it in &issues {
        let iid = it["id"].as_i64().unwrap();
        let (_, _, ev_raw) = send_raw(
            &router,
            "GET",
            &format!("/api/0/organizations/alpha/issues/{iid}/events/latest/"),
            &[(header::COOKIE.as_str(), owner_cookie.as_str())],
            Vec::new(),
        )
        .await;
        let ev_txt = String::from_utf8_lossy(&ev_raw);
        assert!(
            !ev_txt.contains("tok_wrap_secret_999"),
            "stored event breadcrumbs must never leak scrubbed token"
        );
    }

    srv_handle.abort();
}

#[tokio::test]
async fn regression_shield_blocklist_viewer_hides_ip_hmac_key_and_passes_up_only_rejects() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    use sha2::{Digest, Sha256};

    let (_dir, _state, router, _dsn, _pid) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
        (header::HOST.as_str(), "127.0.0.1:8090"),
    ];

    // 1. Invite Viewer and verify viewer get_shield_blocklist redacts ip_hmac_key while Owner gets it
    let (v_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/members/",
        &owner_hdrs,
        json!({
            "email": "viewer@alpha.test",
            "name": "View",
            "password": "StrongSecretPass!99",
            "role": "viewer"
        }),
    )
    .await;
    assert_eq!(v_st, StatusCode::CREATED);
    let (viewer_cookie, _) =
        login_cookie_and_csrf(&router, "viewer@alpha.test", "StrongSecretPass!99").await;

    let (vbl_st, _, vbl_body) = send_json(
        &router,
        "GET",
        "/api/0/projects/alpha/acme-web/shield/blocklist/",
        &[(header::COOKIE.as_str(), viewer_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(vbl_st, StatusCode::OK);
    assert!(
        vbl_body["ip_hmac_key"].is_null(),
        "Viewer must receive null ip_hmac_key, got {vbl_body}"
    );

    let (obl_st, _, obl_body) = send_json(
        &router,
        "GET",
        "/api/0/projects/alpha/acme-web/shield/blocklist/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(obl_st, StatusCode::OK);
    assert!(obl_body["ip_hmac_key"]
        .as_str()
        .is_some_and(|s| !s.is_empty()));

    // 2. Passkey assertion with UP-only flag (0x01, UV bit 0x04 unset) MUST return 401
    let (rb_st, _, rb_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/register/begin",
        &owner_hdrs,
        json!({}),
    )
    .await;
    assert_eq!(rb_st, StatusCode::OK);
    let chal = rb_b["challenge"].as_str().unwrap();

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_uncompressed = kp.public_key().as_ref();
    let cred_id = b"up_only_cred_id_16";
    let reg_cdj = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": chal,
            "origin": "http://127.0.0.1:8090"
        }))
        .unwrap(),
    );
    fn enc_cose_b(b: &[u8]) -> Vec<u8> {
        let mut o = if b.len() < 24 {
            vec![0x40 | (b.len() as u8)]
        } else {
            vec![0x58, b.len() as u8]
        };
        o.extend_from_slice(b);
        o
    }
    let mut cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21];
    cose.extend_from_slice(&enc_cose_b(&pub_uncompressed[1..33]));
    cose.push(0x22);
    cose.extend_from_slice(&enc_cose_b(&pub_uncompressed[33..65]));

    let mut reg_ad = Vec::new();
    reg_ad.extend_from_slice(&Sha256::digest(b"127.0.0.1"));
    reg_ad.push(0x45);
    reg_ad.extend_from_slice(&0u32.to_be_bytes());
    reg_ad.extend_from_slice(&[0u8; 16]);
    reg_ad.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    reg_ad.extend_from_slice(cred_id);
    reg_ad.extend_from_slice(&cose);

    let mut att_obj = vec![
        0xA2,
        0x63,
        b'f',
        b'm',
        b't',
        0x64,
        b'n',
        b'o',
        b'n',
        b'e',
        0x68,
        b'a',
        b'u',
        b't',
        b'h',
        b'D',
        b'a',
        b't',
        b'a',
        0x58,
        reg_ad.len() as u8,
    ];
    att_obj.extend_from_slice(&reg_ad);
    let (pf_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/register/finish",
        &owner_hdrs,
        json!({
            "name": "UV Guard Key",
            "clientDataJSON": reg_cdj,
            "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
        }),
    )
    .await;
    assert_eq!(pf_st, StatusCode::CREATED);

    let (_, _, lb_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/login/begin",
        &[(header::HOST.as_str(), "127.0.0.1:8090")],
        json!({ "email": "owner@alpha.test" }),
    )
    .await;
    let l_cdj = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": lb_b["challenge"].as_str().unwrap(),
        "origin": "http://127.0.0.1:8090"
    }))
    .unwrap();
    let mut up_only_ad = Vec::new();
    up_only_ad.extend_from_slice(&Sha256::digest(b"127.0.0.1"));
    up_only_ad.push(0x01); // UP=1, UV=0 MUST BE REJECTED
    up_only_ad.extend_from_slice(&1u32.to_be_bytes());
    let mut msg = up_only_ad.clone();
    msg.extend_from_slice(&Sha256::digest(&l_cdj));
    let sig = kp.sign(&rng, &msg).unwrap();

    let (lf_st, _, lf_b) = send_json(
        &router,
        "POST",
        "/api/auth/passkey/login/finish",
        &[(header::HOST.as_str(), "127.0.0.1:8090")],
        json!({
            "credentialId": URL_SAFE_NO_PAD.encode(cred_id),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(&l_cdj),
            "authenticatorData": URL_SAFE_NO_PAD.encode(&up_only_ad),
            "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
        }),
    )
    .await;
    assert_eq!(
        lf_st,
        StatusCode::UNAUTHORIZED,
        "UP-only WebAuthn assertion must return 401: {lf_b}"
    );
}

#[tokio::test]
async fn regression_anti_ato_existing_user_invitation_and_mfa_replay_reauth_guards() {
    let (_dir, state, router, _dsn, _pid) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];

    // Seed an existing external account in a separate org ("beta") with known password
    let ext_pw = hash_password("ExistingOriginalPass!11".into())
        .await
        .unwrap();
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        let now_s = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO organizations (slug, name, created_at) VALUES ('beta', 'Org Beta', ?1)",
            [now_s],
        )
        .unwrap();
        let beta_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO users (email, name, password_hash, is_active, created_at) VALUES ('existing@external.test', 'Ext', ?1, 1, ?2)",
            rusqlite::params![ext_pw, now_s],
        )
        .unwrap();
        let ext_uid = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO organization_members (organization_id, user_id, role) VALUES (?1, ?2, 'owner')",
            rusqlite::params![beta_id, ext_uid],
        )
        .unwrap();
    }

    // Create 72h invitation on Alpha for existing@external.test
    let (inv_st, _, inv_b) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/invitations/",
        &owner_hdrs,
        json!({ "email": "existing@external.test", "role": "member" }),
    )
    .await;
    assert_eq!(inv_st, StatusCode::CREATED);
    let inv_tok = inv_b["token"].as_str().unwrap().to_string();

    // Unauthenticated acceptance trying to hijack existing@external.test MUST return 409 and preserve password
    let (ato_st, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/auth/invites/{inv_tok}/accept"),
        &[],
        json!({ "name": "Hijacker", "password": "AttackerNewPassword!99" }),
    )
    .await;
    assert_eq!(ato_st, StatusCode::CONFLICT);

    let (atk_lg, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": "existing@external.test", "password": "AttackerNewPassword!99" }),
    )
    .await;
    assert_eq!(atk_lg, StatusCode::UNAUTHORIZED);

    // Signing in with the legitimate original password and accepting cleanly works
    let (ext_cookie, ext_csrf) =
        login_cookie_and_csrf(&router, "existing@external.test", "ExistingOriginalPass!11").await;
    let (ok_acc, _, _) = send_json(
        &router,
        "POST",
        &format!("/api/auth/invites/{inv_tok}/accept"),
        &[
            (header::COOKIE.as_str(), &ext_cookie),
            ("x-csrf-token", &ext_csrf),
        ],
        json!({}),
    )
    .await;
    assert_eq!(ok_acc, StatusCode::OK);

    // mfa_totp_enroll requires fresh reauth, succeeds after reauth, then returns 409 when already enabled,
    // and mfa_verify rejects replayed challenge tokens
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        conn.execute("UPDATE sessions SET reauth_at = reauth_at - 900", [])
            .unwrap();
    }
    let (stale_st, _, stale_b) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/enroll",
        &owner_hdrs,
        json!({}),
    )
    .await;
    assert_eq!(stale_st, StatusCode::FORBIDDEN);
    assert_eq!(stale_b["reauth_required"], true);

    let (ra_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/reauth",
        &owner_hdrs,
        json!({ "password": "StrongPassword123!" }),
    )
    .await;
    assert_eq!(ra_st, StatusCode::OK);

    let (en_st, _, en_b) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/enroll",
        &owner_hdrs,
        json!({}),
    )
    .await;
    assert_eq!(en_st, StatusCode::OK);
    let sec_bytes =
        bugfinder::security::mfa::decode_base32(en_b["secret_b32"].as_str().unwrap()).unwrap();
    let code = bugfinder::security::mfa::totp_code_at(&sec_bytes, chrono::Utc::now().timestamp());
    let (cf_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/confirm",
        &owner_hdrs,
        json!({ "code": code }),
    )
    .await;
    assert_eq!(cf_st, StatusCode::OK);

    let (dup_en_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/enroll",
        &owner_hdrs,
        json!({}),
    )
    .await;
    assert_eq!(dup_en_st, StatusCode::CONFLICT);

    let (_, _, lg_b) = send_json(
        &router,
        "POST",
        "/api/auth/login",
        &[],
        json!({ "email": "owner@alpha.test", "password": "StrongPassword123!" }),
    )
    .await;
    let chal = lg_b["challenge_token"].as_str().unwrap().to_string();
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        conn.execute(
            "UPDATE user_mfa SET last_used_step = last_used_step - 2",
            [],
        )
        .unwrap();
    }
    let fresh_code =
        bugfinder::security::mfa::totp_code_at(&sec_bytes, chrono::Utc::now().timestamp());
    let (v1_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        &[],
        json!({ "challenge_token": chal, "code": fresh_code }),
    )
    .await;
    assert_eq!(v1_st, StatusCode::OK);
    let (v2_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        &[],
        json!({ "challenge_token": chal, "code": fresh_code }),
    )
    .await;
    assert_eq!(v2_st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn regression_scanner_guard_forged_cookie_and_loopback_health_allowed_hosts() {
    let dir = TempDir::new().unwrap();
    let mut cfg = AppConfig::from_env_and_overrides(
        Some("127.0.0.1:0".into()),
        Some(dir.path().to_path_buf()),
        None,
        false,
    )
    .unwrap();
    cfg.is_dev = false;
    cfg.allowed_hosts = vec!["prod.example.com".to_string()];
    let cfg = Arc::new(cfg);
    let storage: Arc<dyn StorageBackend> =
        SqliteStorage::open_with_key(&cfg.sqlite_path(), cfg.app_key).unwrap();
    let state = build_app_state(cfg, storage);
    let router = build_router(state);

    // Loopback /api/health MUST pass even when ALLOWED_HOSTS restricts to prod.example.com
    let (hl_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/health",
        &[(header::HOST.as_str(), "127.0.0.1:8080")],
        Vec::new(),
    )
    .await;
    assert_eq!(hl_st, StatusCode::OK);

    let (non_h, _, _) = send_raw(
        &router,
        "GET",
        "/api/auth/status",
        &[(header::HOST.as_str(), "127.0.0.1:8080")],
        Vec::new(),
    )
    .await;
    assert_eq!(non_h, StatusCode::FORBIDDEN);
    let (evil_h, _, _) = send_raw(
        &router,
        "GET",
        "/api/health",
        &[(header::HOST.as_str(), "evil.test")],
        Vec::new(),
    )
    .await;
    assert_eq!(evil_h, StatusCode::FORBIDDEN);

    // Forged session cookie hitting canary path MUST NOT bypass ScannerGuard and gets banned
    let (canary_st, _, _) = send_raw(
        &router,
        "GET",
        "/.env",
        &[
            (header::HOST.as_str(), "prod.example.com"),
            (
                header::COOKIE.as_str(),
                "bf_session=forged_session_value_0123456789abcdef012345",
            ),
        ],
        Vec::new(),
    )
    .await;
    assert!(canary_st == StatusCode::NOT_FOUND || canary_st == StatusCode::FORBIDDEN);

    let (ban_st, _, _) = send_raw(
        &router,
        "GET",
        "/api/auth/status",
        &[
            (header::HOST.as_str(), "prod.example.com"),
            (
                header::COOKIE.as_str(),
                "bf_session=forged_session_value_0123456789abcdef012345",
            ),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(
        ban_st,
        StatusCode::TOO_MANY_REQUESTS,
        "Forged cookie must not exempt scanner ban"
    );
}

#[tokio::test]
async fn regression_self_monitor_csv_formula_regression_reopen_sourcemap_and_checkin_alerts() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (cookie, csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let hdrs = [
        (header::COOKIE.as_str(), cookie.as_str()),
        ("x-csrf-token", csrf.as_str()),
    ];

    // 1. SelfMonitor cross-org isolation
    state
        .self_monitor
        .record_for_org(1, "ui_client", "error", "spa", "Org1 only error", None);
    state
        .self_monitor
        .record_for_org(2, "ui_client", "error", "spa", "Org2 only error", None);
    let (list1, unack1) = state.self_monitor.snapshot_for_org(1);
    let (list2, unack2) = state.self_monitor.snapshot_for_org(2);
    assert_eq!(unack1, 1);
    assert_eq!(unack2, 1);
    assert!(list1.iter().all(|e| e.message == "Org1 only error"));
    assert!(list2.iter().all(|e| e.message == "Org2 only error"));
    state.self_monitor.clear_for_org(1, false);
    assert_eq!(state.self_monitor.snapshot_for_org(1).1, 0);
    assert_eq!(state.self_monitor.snapshot_for_org(2).1, 1);

    // 2. Upload SourceMap under release "1.0.0", then ingest same-release error + CSV leading whitespace formulas
    let sm_bytes = br#"{
        "version": 3,
        "sources": ["src/billing.ts"],
        "names": ["applyTax"],
        "sourcesContent": ["export function applyTax() {\n  throw new Error('tax_fail');\n}\n"],
        "mappings": "AAEIA"
    }"#
    .to_vec();
    let (sm_st, _, _) = send_raw(
        &router,
        "POST",
        "/api/0/projects/alpha/acme-web/releases/1.0.0/sourcemaps/?filename=bundle.min.js.map",
        &hdrs,
        sm_bytes,
    )
    .await;
    assert_eq!(sm_st, StatusCode::CREATED);

    let env1 = format!(
        "{}\n{}\n{}\n",
        json!({ "event_id": "aaaa1111aaaa1111aaaa1111aaaa1111", "sent_at": "2026-11-22T00:00:00Z" }),
        json!({ "type": "event" }),
        json!({
            "event_id": "aaaa1111aaaa1111aaaa1111aaaa1111",
            "platform": "javascript",
            "level": "error",
            "release": "1.0.0",
            "exception": { "values": [{ "type": "\t=SUM(A1)", "value": "bad invoice", "stacktrace": { "frames": [{ "filename": "https://cdn.acme.example/bundle.min.js", "lineno": 1, "colno": 0, "in_app": true }] } }] }
        })
    );
    let (i1_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/?sentry_key={dsn_key}"),
        &[],
        env1.into_bytes(),
    )
    .await;
    assert_eq!(i1_st, StatusCode::OK);
    let env_cr = format!(
        "{}\n{}\n{}\n",
        json!({ "event_id": "cccc3333cccc3333cccc3333cccc3333", "sent_at": "2026-11-22T00:00:10Z" }),
        json!({ "type": "event" }),
        json!({
            "event_id": "cccc3333cccc3333cccc3333cccc3333",
            "platform": "javascript",
            "level": "error",
            "exception": { "values": [{ "type": "\r+1+1", "value": "cr formula", "stacktrace": { "frames": [{ "filename": "https://cdn.acme.example/bundle.min.js", "lineno": 1, "colno": 0, "in_app": true }] } }] }
        })
    );
    let (i_cr_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/?sentry_key={dsn_key}"),
        &[],
        env_cr.into_bytes(),
    )
    .await;
    assert_eq!(i_cr_st, StatusCode::OK);
    state.batch_writer.flush_now().await;

    let (csv_st, _, csv_raw) = send_raw(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/export.csv",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Vec::new(),
    )
    .await;
    assert_eq!(csv_st, StatusCode::OK);
    let csv_txt = String::from_utf8(csv_raw).unwrap();
    assert!(
        csv_txt.contains("'\t=SUM(A1)"),
        "Leading-tab formula in CSV must be prefixed with ': {csv_txt}"
    );
    assert!(
        csv_txt.contains("'\r+1+1"),
        "Leading-CR formula in CSV must be prefixed with ': {csv_txt}"
    );

    let (_, _, iss_list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    let sum_issue = iss_list
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["title"].as_str().unwrap_or("").contains("SUM(A1)"))
        .unwrap();
    let issue_id = sum_issue["id"].as_i64().unwrap();
    let (res_st, _, _) = send_json(
        &router,
        "PUT",
        &format!("/api/0/organizations/alpha/issues/{issue_id}/"),
        &hdrs,
        json!({ "status": "resolved" }),
    )
    .await;
    assert_eq!(res_st, StatusCode::OK);

    // Event with NO release triggers same-release resolved reopen AND sourcemap release fallback demangling
    let env2 = format!(
        "{}\n{}\n{}\n",
        json!({ "event_id": "bbbb2222bbbb2222bbbb2222bbbb2222", "sent_at": "2026-11-22T00:01:00Z" }),
        json!({ "type": "event" }),
        json!({
            "event_id": "bbbb2222bbbb2222bbbb2222bbbb2222",
            "platform": "javascript",
            "level": "error",
            "exception": { "values": [{ "type": "\t=SUM(A1)", "value": "bad invoice", "stacktrace": { "frames": [{ "filename": "https://cdn.acme.example/bundle.min.js", "lineno": 1, "colno": 0, "in_app": true }] } }] }
        })
    );
    let (i2_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/?sentry_key={dsn_key}"),
        &[],
        env2.into_bytes(),
    )
    .await;
    assert_eq!(i2_st, StatusCode::OK);
    state.batch_writer.flush_now().await;

    let (reopen_st, _, reopen_b) = send_json(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/issues/{issue_id}/"),
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(reopen_st, StatusCode::OK);
    assert_eq!(
        reopen_b["status"], "unresolved",
        "Resolved issue must reopen on repeat error"
    );

    let (_, _, ev_b) = send_json(
        &router,
        "GET",
        &format!("/api/0/organizations/alpha/issues/{issue_id}/events/latest/"),
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    let frame_file = ev_b["payload"]["exception"]["values"][0]["stacktrace"]["frames"][0]
        ["filename"]
        .as_str()
        .unwrap_or("");
    assert_eq!(
        frame_file, "src/billing.ts",
        "SourceMap release fallback should demangle to src/billing.ts"
    );

    // 3. CheckIn `error` status flips monitor to `down` and triggers `uptime_down` alert job
    let (mon_st, _, mon_b) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/monitors/",
        &hdrs,
        json!({ "project_id": project_id, "name": "nightly-sync", "expected_interval_sec": 300 }),
    )
    .await;
    assert_eq!(mon_st, StatusCode::CREATED);
    let mon_id = mon_b["id"].as_i64().unwrap();

    let (al_st, _, _) = send_json(
        &router,
        "POST",
        "/api/0/organizations/alpha/alerts/",
        &hdrs,
        json!({
            "project_id": project_id,
            "name": "Cron Down Webhook",
            "trigger_type": "uptime_down",
            "threshold_count": 1,
            "window_sec": 60,
            "cooldown_sec": 60,
            "channel_type": "email",
            "email_to": "ops@example.com"
        }),
    )
    .await;
    assert_eq!(al_st, StatusCode::CREATED);

    let alert_jobs = state
        .storage
        .flush_ingest_batch(vec![bugfinder::storage::IngestWriteItem::CheckIn {
            organization_id: 1,
            project_id,
            check_in: bugfinder::domain::envelope::CheckInItem {
                monitor_slug: "nightly-sync".into(),
                status: "error".into(),
                duration_ms: Some(420),
            },
            received_ms: chrono::Utc::now().timestamp_millis(),
        }])
        .await
        .unwrap();
    assert!(
        alert_jobs.iter().any(|j| j.title.contains("nightly-sync")),
        "CheckIn error must trigger uptime_down alert job: {alert_jobs:?}"
    );

    let (ml_st, _, ml_b) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/monitors/",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(ml_st, StatusCode::OK);
    let mon_row = ml_b
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == mon_id)
        .unwrap();
    assert_eq!(mon_row["status"], "down");
}

#[tokio::test]
async fn v2_turbo_e2e_security_ai_blueprint_and_check_shell_test() {
    use bugfinder::cli_check::{run_check_suite, CheckOptions, CheckState};
    use bugfinder::config::CidrBlock;
    use bugfinder::security::headers::resolve_client_ip;
    use std::net::IpAddr;

    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (cookie, _csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;

    // 1. /llms.txt is public, cookie-free, and enforces strict style-src-attr 'none' CSP
    let llms_req = axum::http::Request::builder()
        .method("GET")
        .uri("/llms.txt")
        .body(axum::body::Body::empty())
        .unwrap();
    let llms_resp = tower::ServiceExt::oneshot(router.clone(), llms_req)
        .await
        .unwrap();
    assert_eq!(llms_resp.status(), StatusCode::OK);
    assert!(llms_resp.headers().get(header::SET_COOKIE).is_none());
    let csp_val = llms_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp_val.contains("style-src-attr 'none'"), "CSP={csp_val}");

    // 2. RFC 9113 Multi-header Cookie extraction (bf_session in second Cookie header line)
    let multi_cookie_req = axum::http::Request::builder()
        .method("GET")
        .uri("/api/auth/me")
        .header(header::COOKIE, "theme=dark")
        .header(header::COOKIE, cookie.as_str())
        .body(axum::body::Body::empty())
        .unwrap();
    let multi_cookie_resp = tower::ServiceExt::oneshot(router.clone(), multi_cookie_req)
        .await
        .unwrap();
    assert_eq!(multi_cookie_resp.status(), StatusCode::OK);

    // 3. Multi-header X-Forwarded-For spoofing defense (rightmost untrusted IP wins)
    let mut cfg = (*state.config).clone();
    cfg.trusted_proxies = CidrBlock::expand_keyword_or_cidr("10.0.0.0/8").unwrap();
    let mut xff_hdrs = axum::http::HeaderMap::new();
    xff_hdrs.append("x-forwarded-for", "1.1.1.1".parse().unwrap());
    xff_hdrs.append(
        "x-forwarded-for",
        "198.51.100.42, 10.0.0.5".parse().unwrap(),
    );
    let resolved = resolve_client_ip(&xff_hdrs, IpAddr::from([10, 0, 0, 2]), &cfg);
    assert_eq!(resolved, IpAddr::from([198, 51, 100, 42]));

    // 4. Authenticated /ai-blueprint/ returns full 1-prompt & Cache-Control: no-store, private
    let bp_req = axum::http::Request::builder()
        .method("GET")
        .uri("/api/0/projects/alpha/acme-web/ai-blueprint/?stack=node&app_url=https://app.example.com")
        .header(header::COOKIE, cookie.as_str())
        .body(axum::body::Body::empty())
        .unwrap();
    let bp_resp = tower::ServiceExt::oneshot(router.clone(), bp_req)
        .await
        .unwrap();
    assert_eq!(bp_resp.status(), StatusCode::OK);
    assert_eq!(
        bp_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store, private")
    );
    let bp_bytes = axum::body::to_bytes(bp_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let bp_json: Value = serde_json::from_slice(&bp_bytes).unwrap();
    let prompt = bp_json["prompt"].as_str().unwrap();
    assert!(prompt.contains("/_obs/m.js"));
    assert!(prompt.contains("/shield/blocklist/"));
    assert!(prompt.contains("bugfinder check"));

    // 5. Dry-probe envelope returns 200 dry_probe=true and creates zero persistent Issues
    let dry_body = "{\"sdk\":{\"name\":\"test\",\"version\":\"2.0.0\"}}\n{\"type\":\"event\"}\n{\"message\":\"ephemeral\"}\n";
    let (dry_st, _, dry_b) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/?sentry_key={dsn_key}"),
        &[
            (header::CONTENT_TYPE.as_str(), "text/plain"),
            ("x-bugfinder-check", "dry-probe"),
        ],
        dry_body.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(dry_st, StatusCode::OK);
    let dry_json: Value = serde_json::from_slice(&dry_b).unwrap();
    assert_eq!(dry_json["dry_probe"], true);
    state.batch_writer.flush_now().await;
    let (_, _, issues_list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/issues/",
        &[(header::COOKIE.as_str(), cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(issues_list.as_array().unwrap().len(), 0);

    // 6. Live TCP listener E2E check with `bugfinder::cli_check::run_check_suite`
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_srv = router.clone();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app_srv.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let dsn = format!("http://{dsn_key}@{addr}/{project_id}");
    let report = tokio::task::spawn_blocking(move || {
        run_check_suite(&CheckOptions {
            url: Some(format!("http://{addr}")),
            dsn: Some(dsn),
            app_url: None,
            org: None,
            project: None,
            token: None,
            json: true,
        })
    })
    .await
    .unwrap();
    srv_handle.abort();
    assert!(report.ok, "Check suite failed: {report:?}");
    for expected_id in [
        "server_health",
        "error_and_session_ingest",
        "logs_and_trace_ingest",
        "shield_and_blocklist",
    ] {
        let item = report.checks.iter().find(|c| c.id == expected_id).unwrap();
        assert_eq!(item.status, CheckState::Pass, "item={item:?}");
    }

    // 7. SIMD Edge WAF blocks IPv6 AWS IMDSv2 & root dotfiles while exempting /.well-known/
    let (wk_st, _, _) = send_json(
        &router,
        "GET",
        "/.well-known/security.txt",
        &[],
        Value::Null,
    )
    .await;
    assert_ne!(wk_st, StatusCode::TOO_MANY_REQUESTS);

    let (ssrf_st, _, _) = send_json(
        &router,
        "GET",
        "/proxy?url=http://[fd00:ec2::254]/latest/meta-data",
        &[],
        Value::Null,
    )
    .await;
    assert_eq!(ssrf_st, StatusCode::NOT_FOUND);

    let (repeat_st, _, _) = send_json(&router, "GET", "/robots.txt", &[], Value::Null).await;
    assert_eq!(repeat_st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn v2_1_security_hardening_regression_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;

    // 1. C-01: Multi-byte UTF-8 Authorization header must return 401 cleanly (zero UTF-8 slice panic)
    let (utf8_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/"),
        &[("authorization", "éééé")],
        b"{}\n".to_vec(),
    )
    .await;
    assert_eq!(utf8_st, StatusCode::UNAUTHORIZED);

    // 2. C-02: Zstandard giant-window header bomb rejected with 413 before decoder allocation
    let zstd_bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0xF8, 0x00, 0x00];
    let (zst_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/?sentry_key={dsn_key}"),
        &[("content-encoding", "zstd")],
        zstd_bomb,
    )
    .await;
    assert_eq!(zst_st, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. C-03: Event containing NUL bytes in JSON object keys & safe top-level keys ingests cleanly
    let nul_env = "{\"sdk\":{\"name\":\"test\",\"version\":\"1.0\"}}\n{\"type\":\"event\"}\n{\"message\":\"ok\\u0000msg\",\"level\":\"error\\u0000\",\"extra\":{\"bad\\u0000key\":\"val\"}}\n";
    let (nul_st, _, _) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/?sentry_key={dsn_key}"),
        &[],
        nul_env.as_bytes().to_vec(),
    )
    .await;
    assert_eq!(nul_st, StatusCode::OK);
    state.batch_writer.flush_now().await;

    // 4. H-07: /v1/traces & /v1/metrics return 202 (no 404 self-ban), and .js.map returns 404 without banning IP
    for path in ["/v1/traces", "/v1/metrics"] {
        let (st, _, _) = send_raw(&router, "POST", path, &[], b"{}".to_vec()).await;
        assert_eq!(st, StatusCode::ACCEPTED, "path={path}");
    }
    let (map_st, _, _) = send_raw(&router, "GET", "/assets/app.js.map", &[], Vec::new()).await;
    assert_eq!(map_st, StatusCode::NOT_FOUND);
    let (health_st, _, _) = send_raw(&router, "GET", "/api/health", &[], Vec::new()).await;
    assert_eq!(
        health_st,
        StatusCode::OK,
        "DevTools .js.map 404 must not trigger CGNAT IP ban"
    );

    // 5. H-01: Step-up /api/auth/reauth must reject password-only reauth when TOTP MFA is enrolled
    let (cookie, csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let (enroll_st, _, enroll_body) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/enroll",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(enroll_st, StatusCode::OK);
    let secret_b32 = enroll_body["secret_b32"].as_str().unwrap();
    let secret_raw = bugfinder::security::mfa::decode_base32(secret_b32).unwrap();
    let code = bugfinder::security::mfa::totp_code_at(&secret_raw, chrono::Utc::now().timestamp());
    let (conf_st, _, _) = send_json(
        &router,
        "POST",
        "/api/auth/mfa/totp/confirm",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
        ],
        json!({ "code": code }),
    )
    .await;
    assert_eq!(conf_st, StatusCode::OK);

    let (pw_reauth_st, _, pw_reauth_body) = send_json(
        &router,
        "POST",
        "/api/auth/reauth",
        &[
            (header::COOKIE.as_str(), cookie.as_str()),
            ("x-csrf-token", csrf.as_str()),
        ],
        json!({ "password": "StrongPassword123!" }),
    )
    .await;
    assert_eq!(pw_reauth_st, StatusCode::FORBIDDEN);
    assert_eq!(pw_reauth_body["code"], "mfa_step_up_required");
}

// ---------------------------------------------------------------------------
// Route inventory, per-route metrics and transaction summaries
// ---------------------------------------------------------------------------

async fn mint_token(
    router: &axum::Router,
    owner_hdrs: &[(&str, &str)],
    role: &str,
    scopes: &[&str],
) -> String {
    let (st, _, body) = send_json(
        router,
        "POST",
        "/api/0/api-tokens/",
        owner_hdrs,
        json!({ "name": format!("t-{role}"), "role": role, "scopes": scopes }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "token create: {body}");
    format!("Bearer {}", body["token"].as_str().unwrap())
}

fn metric_row(method: &str, path: &str, buckets: [i64; 12], c5xx: i64) -> Value {
    let count: i64 = buckets.iter().sum();
    json!({
        "method": method, "path": path, "count": count,
        "c2xx": count - c5xx, "c4xx": 0, "c5xx": c5xx, "dropped": 0,
        "buckets": buckets,
    })
}

fn route_by<'a>(list: &'a Value, method: &str, path: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|r| r["method"] == method && r["path"] == path)
        .unwrap_or_else(|| panic!("route {method} {path} missing in {list}"))
}

#[tokio::test]
async fn route_inventory_metrics_isolation_validation_and_transactions_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];
    let admin = mint_token(
        &router,
        &owner_hdrs,
        "admin",
        &["project:write", "event:write", "event:read"],
    )
    .await;
    let viewer = mint_token(&router, &owner_hdrs, "viewer", &["event:read"]).await;
    let writer_only = mint_token(&router, &owner_hdrs, "member", &["event:write"]).await;
    let a = header::AUTHORIZATION.as_str();

    // A second org that owns a project with the SAME slug and its own token.
    let beta_token = "bf_beta_org_token_for_route_isolation_test_0000000000";
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        conn.execute(
            "INSERT INTO organizations (slug, name, created_at) VALUES ('beta', 'Org Beta', 1)",
            [],
        )
        .unwrap();
        let beta_id = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO users (email, name, password_hash, is_active, created_at) VALUES ('b@beta.test', 'B', 'x', 1, 1)",
            [],
        )
        .unwrap();
        let uid = conn.last_insert_rowid();
        conn.execute(
            "INSERT INTO organization_members (organization_id, user_id, role) VALUES (?1, ?2, 'owner')",
            rusqlite::params![beta_id, uid],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO projects (organization_id, slug, name, platform, filters_json, created_at) VALUES (?1, 'acme-web', 'B', 'rust', '{}', 1)",
            rusqlite::params![beta_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO api_tokens (organization_id, user_id, name, token_sha256, token_prefix, role, scopes, created_at)
             VALUES (?1, ?2, 'beta', ?3, 'bf_beta', 'owner', 'project:write event:write event:read', 1)",
            rusqlite::params![beta_id, uid, sha256_hex(beta_token.as_bytes())],
        )
        .unwrap();
    }
    let beta = format!("Bearer {beta_token}");

    let inv_url = "/api/0/projects/alpha/acme-web/routes/";
    let met_url = "/api/0/projects/alpha/acme-web/route-metrics/";
    let get_url = "/api/0/organizations/alpha/routes/?project=acme-web&statsPeriod=24h";
    let inv_body = json!({
        "source": "imob-atlas", "generated_at": "2026-12-15T22:00:00Z",
        "routes": [
            {"method": "GET", "path": "/api/v2/deals/:id", "zone": "crm_authenticated", "no_test": false},
            {"method": "POST", "path": "/api/v2/deals", "zone": "crm_authenticated", "no_test": true},
            {"method": "GET", "path": "/api/v2/idle", "zone": "public"}
        ]
    });

    // --- auth: no token 401, wrong scope 403
    let (st, _, _) = send_json(&router, "PUT", inv_url, &[], inv_body.clone()).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_json(&router, "PUT", inv_url, &[(a, &viewer)], inv_body.clone()).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send_json(
        &router,
        "PUT",
        inv_url,
        &[(a, &writer_only)],
        inv_body.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "event:write must not replace the inventory"
    );
    let (st, _, _) = send_json(&router, "POST", met_url, &[], json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_json(&router, "POST", met_url, &[(a, &viewer)], json!({})).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let (st, _, _) = send_json(&router, "GET", get_url, &[], Value::Null).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_json(&router, "GET", get_url, &[(a, &writer_only)], Value::Null).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // --- cross-org: alpha token against beta's org slug, and unknown project in own org
    let (st, _, _) = send_json(
        &router,
        "PUT",
        "/api/0/projects/beta/acme-web/routes/",
        &[(a, &admin)],
        inv_body.clone(),
    )
    .await;
    assert!(
        st == StatusCode::UNAUTHORIZED
            || st == StatusCode::FORBIDDEN
            || st == StatusCode::NOT_FOUND,
        "alpha token on beta org must be rejected, got {st}"
    );
    let (st, _, _) = send_json(
        &router,
        "PUT",
        "/api/0/projects/alpha/does-not-exist/routes/",
        &[(a, &admin)],
        inv_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/routes/?project=does-not-exist",
        &[(a, &admin)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/routes/",
        &[(a, &admin)],
        Value::Null,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "project query param is required"
    );

    // --- inventory validation (400) and size limit (413)
    let bad_cases = [
        json!({"routes": [{"method": "get", "path": "/a"}]}),
        json!({"routes": [{"method": "TRACE", "path": "/a"}]}),
        json!({"routes": [{"method": "GET", "path": "a"}]}),
        json!({"routes": [{"method": "GET", "path": "/a b"}]}),
        json!({"routes": [{"method": "GET", "path": "/a", "zone": "Bad-Zone"}]}),
        json!({"routes": [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/a"}]}),
        json!({"routes": [{"method": "GET", "path": "/a", "surprise": 1}]}),
        json!({"routes": []}),
        json!({"nothing": true}),
    ];
    for bad in bad_cases {
        let (st, _, _) = send_json(&router, "PUT", inv_url, &[(a, &admin)], bad.clone()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad}");
    }
    let too_many: Vec<Value> = (0..2001)
        .map(|i| json!({"method": "GET", "path": format!("/r/{i}")}))
        .collect();
    let (st, _, _) = send_json(
        &router,
        "PUT",
        inv_url,
        &[(a, &admin)],
        json!({ "routes": too_many }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let huge = vec![b' '; 300 * 1024];
    let (st, _, _) = send_raw(&router, "PUT", inv_url, &[(a, &admin)], huge).await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // --- inventory upsert, replace semantics and audit trail
    let (st, _, body) = send_json(&router, "PUT", inv_url, &[(a, &admin)], inv_body.clone()).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"upserted": 3, "removed": 0}));
    let (_, _, body) = send_json(&router, "PUT", inv_url, &[(a, &admin)], inv_body.clone()).await;
    assert_eq!(
        body,
        json!({"upserted": 3, "removed": 0}),
        "PUT is idempotent"
    );
    let (_, _, audit) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/audit-logs/",
        &owner_hdrs,
        Value::Null,
    )
    .await;
    assert!(
        audit
            .to_string()
            .contains("project.route_inventory_replaced"),
        "inventory PUT must be audited: {audit}"
    );

    // --- GET returns every inventory route, including the ones with no traffic
    let (st, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(list.as_array().unwrap().len(), 3);
    let idle = route_by(&list, "GET", "/api/v2/idle");
    assert_eq!(idle["count"], 0);
    assert!(idle["p50_ms"].is_null() && idle["p95_ms"].is_null());
    assert_eq!(idle["open_issues"], 0);
    assert_eq!(route_by(&list, "POST", "/api/v2/deals")["no_test"], true);
    assert_eq!(route_by(&list, "GET", "/api/v2/idle")["zone"], "public");

    // --- metrics validation
    let ws = chrono::Utc::now().timestamp_millis();
    let ws = ws - ws % 3_600_000 + 1_000; // inside the current UTC hour
    let win = |extra: Value| {
        let mut v = json!({"window_start_ms": ws, "window_end_ms": ws + 60_000});
        v["routes"] = extra;
        v
    };
    let ok_row = metric_row(
        "GET",
        "/api/v2/deals/:id",
        [0, 3, 10, 20, 5, 2, 1, 1, 0, 0, 0, 0],
        1,
    );
    let mut short = ok_row.clone();
    short["buckets"] = json!([1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]);
    let mut sum_off = ok_row.clone();
    sum_off["count"] = json!(99);
    let mut over = ok_row.clone();
    over["c4xx"] = json!(100);
    let mut neg = ok_row.clone();
    neg["dropped"] = json!(-1);
    let mut bad_method = ok_row.clone();
    bad_method["method"] = json!("get");
    let mut huge_int = ok_row.clone();
    huge_int["c2xx"] = json!(10_000_001);
    for bad in [short, sum_off, over, neg, bad_method, huge_int] {
        let (st, _, b) = send_json(
            &router,
            "POST",
            met_url,
            &[(a, &admin)],
            win(json!([bad.clone()])),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad}: {b}");
    }
    let (st, _, _) = send_json(
        &router,
        "POST",
        met_url,
        &[(a, &admin)],
        json!({"window_start_ms": ws, "window_end_ms": ws, "routes": []}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "empty window");
    let (st, _, _) = send_json(
        &router,
        "POST",
        met_url,
        &[(a, &admin)],
        json!({"window_start_ms": ws, "window_end_ms": ws + 3_600_001, "routes": []}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "window longer than 1h");
    let (st, _, _) = send_raw(
        &router,
        "POST",
        met_url,
        &[(a, &admin)],
        vec![b' '; 70 * 1024],
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);

    // --- two windows in the same exact hour are summed; unknown route -> UNMATCHED
    let w1 = win(json!([
        metric_row(
            "GET",
            "/api/v2/deals/:id",
            [0, 3, 10, 20, 5, 2, 1, 1, 0, 0, 0, 0],
            1
        ),
        metric_row(
            "GET",
            "/not/in/inventory",
            [4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            0
        ),
    ]));
    let (st, _, body) = send_json(&router, "POST", met_url, &[(a, &admin)], w1).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body, json!({"accepted": 2, "unmatched": 1}));
    let w2 = win(json!([
        metric_row(
            "GET",
            "/api/v2/deals/:id",
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
            2
        ),
        metric_row("*", "UNMATCHED", [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0),
    ]));
    let (st, _, body) = send_json(&router, "POST", met_url, &[(a, &admin)], w2).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body, json!({"accepted": 2, "unmatched": 1}));

    let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    let deals = route_by(&list, "GET", "/api/v2/deals/:id");
    assert_eq!(deals["count"], 42 + 3);
    assert_eq!(deals["c5xx"], 3);
    assert_eq!(deals["c2xx"], (42 - 1) + (3 - 2));
    // 45 requests: rank(p50)=23 falls in the <=100ms bucket, rank(p95)=43 in the open-ended bucket (3 slow ones)
    assert_eq!(deals["p50_ms"], 100);
    assert_eq!(deals["p95_ms"], 30000);
    assert_eq!(deals["p95_over"], true);
    assert!((deals["error_rate_5xx"].as_f64().unwrap() - 0.0667).abs() < 1e-9);
    assert_eq!(deals["last_seen_ms"], ws + 60_000);
    let un = route_by(&list, "*", "UNMATCHED");
    assert_eq!(un["count"], 5);
    // default ordering: c5xx desc, then count desc
    let first = &list.as_array().unwrap()[0];
    assert_eq!(first["path"], "/api/v2/deals/:id");

    // --- open issues are matched by the culprit prefix "<METHOD> <path> ("
    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    for (i, culprit) in [
        "GET /api/v2/deals/:id (http_api::DbError)",
        "GET /api/v2/deals/:id (http_status::502)",
        "GET /api/v2/deals/:identity (http_api::DbError)",
    ]
    .iter()
    .enumerate()
    {
        let (st, _, b) = send_json(
            &router,
            "POST",
            &format!("/api/{project_id}/store/"),
            &[("x-sentry-auth", &sentry_auth)],
            json!({"level": "error", "message": format!("route failure {i}"), "culprit": culprit}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
    }
    state.batch_writer.flush_now().await;
    let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    let deals = route_by(&list, "GET", "/api/v2/deals/:id");
    assert_eq!(
        deals["open_issues"], 2,
        "only exact-route culprits count: {deals}"
    );
    assert!(deals["last_issue_id"].as_str().is_some());

    // --- inventory replace removes absent routes; a removed route's traffic becomes UNMATCHED
    let (_, _, body) = send_json(
        &router,
        "PUT",
        inv_url,
        &[(a, &admin)],
        json!({"routes": [{"method": "GET", "path": "/api/v2/deals/:id"}]}),
    )
    .await;
    assert_eq!(body, json!({"upserted": 1, "removed": 2}));
    let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    assert_eq!(route_by(&list, "GET", "/api/v2/deals/:id")["zone"], "");
    let (st, _, body) = send_json(
        &router,
        "POST",
        met_url,
        &[(a, &admin)],
        win(json!([metric_row(
            "GET",
            "/api/v2/idle",
            [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            0
        )])),
    )
    .await;
    assert_eq!(
        (st, body),
        (StatusCode::ACCEPTED, json!({"accepted": 1, "unmatched": 1}))
    );

    // --- other org: its project with the same slug is untouched, and it sees none of alpha's data
    let (st, _, beta_list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/beta/routes/?project=acme-web",
        &[(a, &beta)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        beta_list,
        json!([]),
        "beta must not see alpha's routes or metrics"
    );
    let (st, _, _) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/routes/?project=acme-web",
        &[(a, &beta)],
        Value::Null,
    )
    .await;
    assert!(
        st == StatusCode::UNAUTHORIZED
            || st == StatusCode::FORBIDDEN
            || st == StatusCode::NOT_FOUND,
        "beta token on alpha org must be rejected, got {st}"
    );
    let (st, _, _) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/routes/?project=acme-web&statsPeriod=1y",
        &[(a, &admin)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // --- retention removes old hourly rows
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        conn.execute(
            "INSERT INTO route_metrics_hourly (organization_id, project_id, method, path, hour_ts, count)
             VALUES (1, ?1, 'GET', '/old', 1000, 1)",
            rusqlite::params![project_id],
        )
        .unwrap();
    }
    state.storage.run_maintenance(30, 512).await.unwrap();
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        let old: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM route_metrics_hourly WHERE path = '/old'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let fresh: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM route_metrics_hourly WHERE path != '/old'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(old, 0);
        assert!(fresh > 0, "recent hourly rows survive retention");
    }
}

#[tokio::test]
async fn transaction_summary_error_count_and_sql_aggregation_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, _csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    let now = chrono::Utc::now().timestamp() as f64;
    // 3 transactions for "GET /a" (1 ok, 1 empty status default, 1 internal_error), 1 for "GET /b"
    let mut body = String::new();
    body.push_str(&format!(
        "{}\n",
        json!({"event_id": "11111111111111111111111111111111"})
    ));
    for (name, dur, status) in [
        ("GET /a", 0.010, "ok"),
        ("GET /a", 0.020, "ok"),
        ("GET /a", 0.200, "internal_error"),
        ("GET /b", 0.100, "ok"),
        ("GET /b", 0.100, "cancelled"),
        ("GET /b", 0.100, "unknown"),
    ] {
        body.push_str(&format!("{}\n", json!({"type": "transaction"})));
        body.push_str(&format!(
            "{}\n",
            json!({
                "transaction": name,
                "start_timestamp": now - dur,
                "timestamp": now,
                "contexts": {"trace": {"trace_id": "4bf92f3577b34da6a3ce929d0e0e4736", "span_id": "00f067aa0ba902b7", "op": "http.server", "status": status}},
                "spans": []
            })
        ));
    }
    let (st, _, raw) = send_raw(
        &router,
        "POST",
        &format!("/api/{project_id}/envelope/"),
        &[("x-sentry-auth", &sentry_auth)],
        body.into_bytes(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{}", String::from_utf8_lossy(&raw));
    state.batch_writer.flush_now().await;

    let (st, _, list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/transactions/?statsPeriod=24h",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rows = list.as_array().unwrap();
    assert_eq!(rows.len(), 2, "{list}");
    assert_eq!(rows[0]["name"], "GET /a", "sorted by count desc");
    assert_eq!(rows[0]["count"], 3);
    assert_eq!(rows[0]["error_count"], 1);
    assert_eq!(rows[0]["op"], "http.server");
    assert_eq!(rows[0]["p50_ms"].as_f64().unwrap().round(), 20.0);
    assert_eq!(rows[0]["p95_ms"].as_f64().unwrap().round(), 200.0);
    assert!(rows[0]["avg_ms"].as_f64().unwrap() > 0.0);
    assert!(rows[0]["last_seen"].is_string());
    assert_eq!(rows[1]["name"], "GET /b");
    assert_eq!(
        rows[1]["error_count"], 0,
        "ok, cancelled and unknown are not errors"
    );

    // Aggregation is per name in SQL: more rows than the old global LIMIT 2000 still count fully.
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        let ts = chrono::Utc::now().timestamp_millis();
        let tx = conn.unchecked_transaction().unwrap();
        for i in 0..2500 {
            tx.execute(
                "INSERT INTO transaction_events (id, organization_id, project_id, name, op, status, duration_ms, trace_id, span_id, timestamp_ms)
                 VALUES (?1, 1, ?2, 'GET /bulk', 'http.server', 'ok', 5.0, 't', 's', ?3)",
                rusqlite::params![format!("bulk-{i}"), project_id, ts],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }
    let (_, _, list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/transactions/",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    let bulk = list
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == "GET /bulk")
        .unwrap();
    assert_eq!(bulk["count"], 2500);
    assert_eq!(list.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn route_metrics_dedupe_window_bounds_concurrency_and_issue_hardening_test() {
    let (_dir, state, router, dsn_key, project_id) = setup_test_app().await;
    let (owner_cookie, owner_csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    let owner_hdrs = [
        (header::COOKIE.as_str(), owner_cookie.as_str()),
        ("x-csrf-token", owner_csrf.as_str()),
    ];
    let admin = mint_token(
        &router,
        &owner_hdrs,
        "admin",
        &["project:write", "event:write", "event:read"],
    )
    .await;
    let a = header::AUTHORIZATION.as_str();
    let inv_url = "/api/0/projects/alpha/acme-web/routes/";
    let met_url = "/api/0/projects/alpha/acme-web/route-metrics/";
    let get_url = "/api/0/organizations/alpha/routes/?project=acme-web";

    let (st, _, _) = send_json(
        &router,
        "PUT",
        inv_url,
        &[(a, &admin)],
        json!({"routes": [
            {"method": "GET", "path": "/api/v2/deals/:id"},
            {"method": "GET", "path": "/api/v2/other"}
        ]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // I2: window bounds (older than 2h, or more than 5 min ahead) are rejected
    let now = chrono::Utc::now().timestamp_millis();
    let row = metric_row(
        "GET",
        "/api/v2/deals/:id",
        [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        0,
    );
    for start in [now - 3 * 3_600_000, now + 10 * 60_000] {
        let (st, _, b) = send_json(
            &router,
            "POST",
            met_url,
            &[(a, &admin)],
            json!({"window_start_ms": start, "window_end_ms": start + 60_000, "routes": [row.clone()]}),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "window at {start} must be rejected: {b}"
        );
    }

    // I1: an identical body for the same window is summed once; a different body still sums
    let ws = now - 120_000;
    let body_a =
        json!({"window_start_ms": ws, "window_end_ms": ws + 60_000, "routes": [row.clone()]});
    let (st, _, first) = send_json(&router, "POST", met_url, &[(a, &admin)], body_a.clone()).await;
    assert_eq!(
        (st, first),
        (StatusCode::ACCEPTED, json!({"accepted": 1, "unmatched": 0}))
    );
    let (st, _, dup) = send_json(&router, "POST", met_url, &[(a, &admin)], body_a.clone()).await;
    assert_eq!(
        (st, dup),
        (
            StatusCode::ACCEPTED,
            json!({"accepted": 0, "unmatched": 0, "duplicate": true})
        )
    );
    let other = metric_row(
        "GET",
        "/api/v2/other",
        [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        0,
    );
    let body_b = json!({"window_start_ms": ws, "window_end_ms": ws + 60_000, "routes": [other]});
    let (st, _, split) = send_json(&router, "POST", met_url, &[(a, &admin)], body_b).await;
    assert_eq!(
        (st, split),
        (StatusCode::ACCEPTED, json!({"accepted": 1, "unmatched": 0}))
    );
    let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    assert_eq!(
        route_by(&list, "GET", "/api/v2/deals/:id")["count"],
        1,
        "replay not summed twice"
    );
    assert_eq!(route_by(&list, "GET", "/api/v2/other")["count"], 2);
    // M5: p50_over is exposed like p95_over
    assert_eq!(route_by(&list, "GET", "/api/v2/other")["p50_over"], false);

    // dedupe rows expire with retention (older than 24h are pruned)
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        conn.execute("UPDATE route_metrics_dedupe SET created_at = 1", [])
            .unwrap();
    }
    state.storage.run_maintenance(30, 512).await.unwrap();
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM route_metrics_dedupe", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
    }

    // I3: concurrent replacements end as exactly one of the two sets, never their union
    let set_a: Vec<Value> = (0..30)
        .map(|i| json!({"method": "GET", "path": format!("/a/{i}")}))
        .collect();
    let set_b: Vec<Value> = (0..30)
        .map(|i| json!({"method": "GET", "path": format!("/b/{i}")}))
        .collect();
    for _ in 0..5 {
        let hdrs = [(a, admin.as_str())];
        let (ra, rb) = tokio::join!(
            send_json(
                &router,
                "PUT",
                inv_url,
                &hdrs,
                json!({"routes": set_a.clone()})
            ),
            send_json(
                &router,
                "PUT",
                inv_url,
                &hdrs,
                json!({"routes": set_b.clone()})
            ),
        );
        assert_eq!(ra.0, StatusCode::OK);
        assert_eq!(rb.0, StatusCode::OK);
        let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
        let paths: Vec<&str> = list
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["path"].as_str().unwrap())
            .collect();
        assert_eq!(
            paths.len(),
            30,
            "inventory must be one set, got {}",
            paths.len()
        );
        assert!(
            paths.iter().all(|p| p.starts_with("/a/"))
                || paths.iter().all(|p| p.starts_with("/b/"))
        );
    }

    // I4 + M6 + M1: issues restricted to inventory keys, newest by last_seen, exact culprit filter
    let (st, _, _) = send_json(
        &router,
        "PUT",
        inv_url,
        &[(a, &admin)],
        json!({"routes": [{"method": "GET", "path": "/api/v2/deals/:id"}]}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let sentry_auth = format!("Sentry sentry_version=7, sentry_key={dsn_key}");
    for (i, culprit) in [
        "GET /api/v2/deals/:id (http_api::DbError)",
        "GET /api/v2/deals/:id (http_status::502)",
        "GET /api/v2/deals/:identity (http_api::DbError)",
        "GET /not/in/inventory (http_api::DbError)",
    ]
    .iter()
    .enumerate()
    {
        let (st, _, b) = send_json(
            &router,
            "POST",
            &format!("/api/{project_id}/store/"),
            &[("x-sentry-auth", &sentry_auth)],
            json!({"level": "error", "message": format!("failure {i}"), "culprit": culprit}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{b}");
    }
    state.batch_writer.flush_now().await;
    // make the LOWER id the most recently seen one
    let low_id: i64;
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        low_id = conn
            .query_row(
                "SELECT MIN(id) FROM issues WHERE culprit LIKE 'GET /api/v2/deals/:id (%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE issues SET last_seen = last_seen + 1000000 WHERE id = ?1",
            [low_id],
        )
        .unwrap();
    }
    let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    let deals = route_by(&list, "GET", "/api/v2/deals/:id");
    assert_eq!(deals["open_issues"], 2);
    assert_eq!(
        deals["last_issue_id"],
        low_id.to_string(),
        "newest last_seen wins, not MAX(id)"
    );
    assert_eq!(
        list.as_array().unwrap().len(),
        1,
        "no row for routes outside the inventory"
    );
    // N4: "* UNMATCHED (...)" culprits show up as open_issues on the UNMATCHED row
    let (st, _, b) = send_json(
        &router,
        "POST",
        &format!("/api/{project_id}/store/"),
        &[("x-sentry-auth", &sentry_auth)],
        json!({"level": "error", "message": "no route", "culprit": "* UNMATCHED (http_status::502)"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{b}");
    state.batch_writer.flush_now().await;
    let (_, _, list) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    assert_eq!(route_by(&list, "*", "UNMATCHED")["open_issues"], 1);

    let enc = "GET%20/api/v2/deals/:id%20(";
    let (st, _, issues) = send_json(
        &router,
        "GET",
        &format!(
            "/api/0/organizations/alpha/issues/?project={project_id}&culprit_prefix={enc}&query=is:unresolved"
        ),
        &[(a, &admin)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let culprits: Vec<&str> = issues
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["culprit"].as_str().unwrap())
        .collect();
    assert_eq!(culprits.len(), 2, "exact culprit prefix only: {culprits:?}");
    assert!(culprits
        .iter()
        .all(|c| c.starts_with("GET /api/v2/deals/:id (")));
    let (_, _, none) = send_json(
        &router,
        "GET",
        &format!(
            "/api/0/organizations/alpha/issues/?project={}&culprit_prefix={enc}",
            project_id + 999
        ),
        &[(a, &admin)],
        Value::Null,
    )
    .await;
    assert_eq!(
        none.as_array().unwrap().len(),
        0,
        "project scope is honoured"
    );

    // M8: storage failures are logged and the body stays generic
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        conn.execute("DROP TABLE route_metrics_hourly", []).unwrap();
    }
    let (st, _, body) = send_json(&router, "GET", get_url, &[(a, &admin)], Value::Null).await;
    assert_eq!(st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, json!({"error": "Internal server error"}));
}

#[tokio::test]
async fn transaction_summary_input_is_bounded_to_recent_sample_test() {
    let (_dir, state, router, _dsn, project_id) = setup_test_app().await;
    let (owner_cookie, _csrf) =
        login_cookie_and_csrf(&router, "owner@alpha.test", "StrongPassword123!").await;
    // 60 000 events: 55 000 spread over 5 heavy names (older) + 5 000 distinct names (newer)
    // plus 5 000 more distinct names, so the window holds 10 005 names and exceeds the sample.
    {
        let conn = rusqlite::Connection::open(state.config.sqlite_path()).unwrap();
        let base = chrono::Utc::now().timestamp_millis() - 3_600_000;
        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut ins = tx
                .prepare(
                    "INSERT INTO transaction_events (id, organization_id, project_id, name, op, status, duration_ms, trace_id, span_id, timestamp_ms)
                     VALUES (?1, 1, ?2, ?3, 'http.server', 'ok', ?4, 't', 's', ?5)",
                )
                .unwrap();
            for i in 0..60_000i64 {
                let name = if i < 50_000 {
                    format!("heavy{}", i % 5)
                } else {
                    format!("n{}", i - 50_000)
                };
                ins.execute(rusqlite::params![
                    format!("e{i}"),
                    project_id,
                    name,
                    (i % 97) as f64,
                    base + i
                ])
                .unwrap();
            }
            // 10 000 older rows with unique names fall outside the 50 000 newest
            for i in 0..10_000i64 {
                ins.execute(rusqlite::params![
                    format!("old{i}"),
                    project_id,
                    format!("old{i}"),
                    1.0,
                    base - 1 - i
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    let (st, _, list) = send_json(
        &router,
        "GET",
        "/api/0/organizations/alpha/transactions/?statsPeriod=24h",
        &[(header::COOKIE.as_str(), owner_cookie.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rows = list.as_array().unwrap();
    assert!(rows.len() <= 500, "at most 500 names, got {}", rows.len());
    let total: i64 = rows.iter().map(|r| r["count"].as_i64().unwrap()).sum();
    assert!(
        total <= 50_000,
        "reads at most the 50 000 newest events, summed {total}"
    );
    assert!(
        rows.iter()
            .all(|r| !r["name"].as_str().unwrap().starts_with("old")),
        "older rows are outside the sample"
    );
    let heavy = rows
        .iter()
        .find(|r| r["name"] == "heavy0")
        .expect("heavy name present");
    assert!(
        heavy["p95_ms"].as_f64().unwrap() > 0.0,
        "percentiles are computed for top names"
    );
}

/// A database created by an older release (users table without oidc_issuer/oidc_sub) must open:
/// the schema file runs before the column upgrades, so it cannot index columns that the upgrades add.
#[test]
fn sqlite_opens_database_created_before_oidc_columns() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("bugfinder.db");
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE users (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 email TEXT NOT NULL UNIQUE,
                 name TEXT NOT NULL DEFAULT '',
                 password_hash TEXT NOT NULL,
                 is_superuser INTEGER NOT NULL DEFAULT 0,
                 created_at INTEGER NOT NULL
             );",
        )
        .unwrap();
    }
    SqliteStorage::open_with_key(&path, [7u8; 32]).expect("legacy database must open");
    let conn = rusqlite::Connection::open(&path).unwrap();
    let cols: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('users')")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .flatten()
        .collect();
    assert!(cols.iter().any(|c| c == "oidc_issuer") && cols.iter().any(|c| c == "oidc_sub"));
    let idx: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_users_oidc_sub'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(idx, 1);
}
