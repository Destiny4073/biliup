//! 投稿模板封面预览。
//!
//! 图片在保存模板时随请求体一起提交，由 `common::template_cover` 按模板 id 写到
//! `<工作目录>/cover/tpl-<模板id>.<ext>`（Fleet 模板为 `cover/fleet-tpl-<id>.<ext>`）。
//! - `GET /v1/upload/streamers/{id}/cover`：读取本机模板上传的封面；
//! - `GET /v1/fleet/templates/{id}/cover`：读取 Fleet 模板上传的封面（读取逻辑复用这里）。

use crate::server::common::live_image::sniff_image_type;
use crate::server::common::template_cover::TEMPLATE_COVER_DIR;
use crate::server::errors::text_error;
use crate::server::infrastructure::connection_pool::ConnectionPool;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use std::path::Path as FsPath;

fn valid_cover_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 80 || name.contains("..") {
        return false;
    }
    if !name
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
    {
        return false;
    }
    let Some(ext) = FsPath::new(name).extension().and_then(|ext| ext.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg" | "jpeg" | "png" | "webp"
    )
}

fn uploaded_cover_name(cover_path: &str) -> Option<&str> {
    let name = cover_path.trim().strip_prefix("cover/")?;
    if !valid_cover_name(name) {
        return None;
    }
    let stem = name.rsplit_once('.').map(|(stem, _)| stem)?;
    let id = stem
        .strip_prefix("fleet-tpl-")
        .or_else(|| stem.strip_prefix("tpl-"))?;
    (!id.is_empty() && id.chars().all(|ch| ch.is_ascii_digit())).then_some(name)
}

async fn serve_cover_file(name: &str) -> Response {
    let path = FsPath::new(TEMPLATE_COVER_DIR).join(name);
    let bytes = match tokio::fs::read(&path).await {
        Ok(bytes) => bytes,
        Err(_) => return text_error(StatusCode::NOT_FOUND, "封面不存在"),
    };
    let kind = sniff_image_type(&bytes).unwrap_or("application/octet-stream");
    let response = (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(kind)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response();
    crate::server::api::renders::sandbox_media_response(response)
}

/// 按模板当前的 `cover_path` 返回上传的封面图片；自定义路径 / `@live` / 空都按没有上传封面处理。
pub async fn serve_template_cover(cover_path: Option<String>) -> Response {
    let Some(name) = cover_path.as_deref().and_then(uploaded_cover_name) else {
        return text_error(StatusCode::NOT_FOUND, "这个模板没有上传的封面");
    };
    serve_cover_file(name).await
}

pub async fn get_local_template_cover(
    State(pool): State<ConnectionPool>,
    Path(id): Path<i64>,
) -> Response {
    let cover_path = match sqlx::query_scalar::<_, Option<String>>(
        "SELECT cover_path FROM uploadstreamers WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&pool)
    .await
    {
        Ok(row) => row.flatten(),
        Err(_) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, "读取模板封面失败"),
    };
    serve_template_cover(cover_path).await
}
