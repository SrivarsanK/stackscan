use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use serde_json::{Value, json};

use crate::error::AppError;
use crate::routes::AppState;

pub async fn health_check(State(state): State<Arc<AppState>>) -> Result<Json<Value>, AppError> {
    state.cache.ping()?;
    Ok(Json(json!({
        "status": "ok",
        "database": "ok",
        "oauth_enabled": state.config.oauth_enabled(),
        "version": env!("CARGO_PKG_VERSION"),
    })))
}
