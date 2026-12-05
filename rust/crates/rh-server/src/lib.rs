//! Axum HTTP, SSE, and WebSocket server for Rust Harness.

#![recursion_limit = "512"]

pub mod config;
pub mod error;
pub mod live_runner;
pub mod routes_core;
pub mod routes_platform;
pub mod routes_resources;
pub mod routes_sessions;
pub mod state;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::HeaderValue;
use axum::http::Method;
use axum::http::header::HeaderName;
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ORIGIN, VARY,
};
use axum::middleware::{self, Next};
use axum::response::Response;
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;

pub use config::{ServerConfig, detect_default_web_ui_dir};
pub use error::{ServerError, ServerResult};
pub use state::AppState;

/// Construct the complete Axum router with optional `base_path` nesting and CORS/trace layers.
pub fn build_router(state: Arc<AppState>) -> Router {
    let api_router = Router::new()
        .merge(routes_sessions::session_routes())
        .merge(routes_resources::resource_routes())
        .merge(routes_platform::platform_routes())
        .merge(routes_core::core_routes(&state));

    let base_path = state.config.normalized_base_path();
    let app = if base_path.is_empty() {
        api_router
    } else {
        let with_slash = format!("{base_path}/");
        Router::new()
            .route(
                &with_slash,
                axum::routing::get(routes_core::root_spa_or_fallback),
            )
            .nest(&base_path, api_router)
    };

    app.with_state(state)
        .layer(middleware::from_fn(inject_request_id))
        .layer(middleware::from_fn(apply_origin_aware_cors))
        .layer(TraceLayer::new_for_http())
}

/// Match upstream FastAPI `CORSMiddleware`: emit CORS headers only when the
/// incoming request carries an `Origin` header (including `OPTIONS` preflight).
async fn apply_origin_aware_cors(req: Request, next: Next) -> Response {
    let origin = req.headers().get(ORIGIN).cloned();
    if origin.is_some() && req.method() == Method::OPTIONS {
        let mut resp = Response::new(axum::body::Body::empty());
        *resp.status_mut() = axum::http::StatusCode::NO_CONTENT;
        let headers = resp.headers_mut();
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        headers.insert(
            ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD"),
        );
        headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static("*"));
        headers.insert(VARY, HeaderValue::from_static("Origin"));
        return resp;
    }
    let mut resp = next.run(req).await;
    if origin.is_some() {
        let headers = resp.headers_mut();
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
        headers.insert(VARY, HeaderValue::from_static("Origin"));
    }
    resp
}

async fn inject_request_id(req: Request, next: Next) -> Response {
    let header_name = HeaderName::from_static("x-request-id");
    let incoming = req
        .headers()
        .get(&header_name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let request_id = incoming.unwrap_or_else(rh_db::generate_uuid_hex);
    let mut resp = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&request_id) {
        resp.headers_mut().entry(header_name).or_insert(val);
    }
    resp
}

/// Bind and serve `rh-server` on the configured host and port.
pub async fn serve(config: ServerConfig) -> ServerResult<()> {
    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .map_err(|e| ServerError::bad_request(format!("invalid bind address: {e}")))?;
    let listener = TcpListener::bind(addr).await?;
    let state = Arc::new(AppState::from_config(config)?);
    serve_on_listener(listener, state).await
}

/// Serve `rh-server` on an already-bound [`TcpListener`].
pub async fn serve_on_listener(listener: TcpListener, state: Arc<AppState>) -> ServerResult<()> {
    if let Ok(local_addr) = listener.local_addr() {
        *state.bound_addr.write().await = Some(local_addr.to_string());
    }
    let router = build_router(state);
    axum::serve(listener, router).await?;
    Ok(())
}
