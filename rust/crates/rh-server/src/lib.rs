//! Axum HTTP, SSE, and WebSocket server for Rust Harness.

#![recursion_limit = "256"]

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
use tokio::net::TcpListener;
use tower_http::cors::{Any, CorsLayer};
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
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any),
        )
        .layer(TraceLayer::new_for_http())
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
