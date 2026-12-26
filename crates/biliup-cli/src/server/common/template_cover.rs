//! 投稿模板封面模式与直播间封面的约定。
//!
//! 模板的 `cover_path` 仍是一个字符串，除了普通路径外约定：
//! - 空：不设置封面，由 B 站随机生成；
//! - `@live`：开录时把直播间封面下载到 `data/cover/<录像文件名>.<ext>`，投稿时使用。
//! - `cover/tpl-<模板id>.<ext>`：保存模板时随请求提交的图片，服务端按模板 id 命名后落盘；
//!   Fleet 模板用 `cover/fleet-tpl-<id>.<ext>` 避免和本机模板 id 撞名。

use crate::server::common::util::{Recorder, write_file_atomically};
use crate::server::core::downloader::cover_downloader;
use crate::server::infrastructure::models::upload_streamer::UploadStreamer;
use base64::Engine as _;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// 模板封面选择「直播间封面」时 `cover_path` 中保存的保留值。
pub const LIVE_COVER_MARKER: &str = "@live";
/// 直播间封面按场次保存的目录（相对服务工作目录）。
pub const LIVE_COVER_DIR: &str = "data/cover";
/// 上传的模板封面图片保存目录（相对服务工作目录）。
pub const TEMPLATE_COVER_DIR: &str = "cover";
/// 模板封面图片上限。
pub const MAX_TEMPLATE_COVER_BYTES: usize = cover_downloader::MAX_UPLOAD_COVER_BYTES;
/// 模板保存请求体上限：5 MiB 图片 base64 后约 7 MB，再留出模板字段余量。
pub const MAX_TEMPLATE_SAVE_BYTES: usize = 9 * 1024 * 1024;

/// 保存模板时随请求体一起提交的待上传封面（base64）。
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverUpload {
    pub data: String,
}

/// 已校验并转码好的模板封面字节。
pub struct PreparedCover {
    bytes: Bytes,
    ext: &'static str,
}

pub fn is_live_cover(cover_path: Option<&str>) -> bool {
    cover_path.is_some_and(|value| value.trim() == LIVE_COVER_MARKER)
}

/// 按本次录像文件名找开录时下载好的直播间封面（WebP 已转成 JPG，只会是 jpg/png）。
pub fn live_cover_file(recorder: &Recorder) -> Option<PathBuf> {
    let dir = Path::new(LIVE_COVER_DIR);
    let stem = recorder.format_filename();
    ["jpg", "png"]
        .into_iter()
        .map(|ext| dir.join(format!("{stem}.{ext}")))
        .find(|path| path.is_file())
}

/// 把模板的 `cover_path` 解析成投稿时实际使用的本地路径。
///
/// `recording_recorder` 必须是使用录像文件名模板的 Recorder（上传流程里 recorder 会被改成
/// 标题模板，不能用改过的那个）。`@live` 找不到文件时返回空，由 B 站随机生成封面。
pub fn resolve_upload_cover_path(
    cover_path: Option<&str>,
    recording_recorder: &Recorder,
) -> Option<String> {
    let raw = cover_path.map(str::trim).filter(|value| !value.is_empty())?;
    if raw == LIVE_COVER_MARKER {
        return live_cover_file(recording_recorder)
            .map(|path| path.to_string_lossy().into_owned());
    }
    Some(raw.to_string())
}

/// 返回一份封面路径已解析好的模板副本；`@live` 取不到文件时清空 `cover_path`。
pub fn resolved_template(
    template: &UploadStreamer,
    recording_recorder: &Recorder,
) -> UploadStreamer {
    let mut template = template.clone();
    if is_live_cover(template.cover_path.as_deref()) {
        template.cover_path = resolve_upload_cover_path(template.cover_path.as_deref(), recording_recorder);
    }
    template
}

/// 从保存模板的 JSON 请求体里取出并移除 `cover_upload` 字段。
pub fn take_cover_upload(body: &mut Value) -> Result<Option<CoverUpload>, String> {
    let Some(object) = body.as_object_mut() else {
        return Ok(None);
    };
    let Some(raw) = object.remove("cover_upload") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(None);
    }
    serde_json::from_value(raw)
        .map(Some)
        .map_err(|e| format!("封面图片参数无效：{e}"))
}

/// 解码并校验随模板提交的封面图片；WebP 统一转成 JPG。
pub async fn prepare_cover_upload(upload: &CoverUpload) -> Result<PreparedCover, String> {
    if upload.data.is_empty() {
        return Err("图片内容为空".to_string());
    }
    // 先按 base64 长度挡下超大请求，避免为超限内容分配解码内存
    if upload.data.len() > MAX_TEMPLATE_COVER_BYTES.div_ceil(3) * 4 + 8 {
        return Err("封面图片最大 5 MB，压缩或裁小一点再上传".to_string());
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(upload.data.as_bytes())
        .map_err(|_| "封面图片编码无效".to_string())?;
    if raw.is_empty() {
        return Err("图片内容为空".to_string());
    }
    if raw.len() > MAX_TEMPLATE_COVER_BYTES {
        return Err("封面图片最大 5 MB，压缩或裁小一点再上传".to_string());
    }
    let (bytes, ext) = cover_downloader::prepare_uploaded_cover(Bytes::from(raw))
        .await
        .map_err(|error| format!("{error:#}"))?;
    Ok(PreparedCover { bytes, ext })
}

/// 保存模板封面到 `<工作目录>/cover/<stem>.<jpg|png>`，返回可写入 `cover_path` 的相对路径。
pub async fn save_template_cover(stem: &str, cover: &PreparedCover) -> Result<String, String> {
    let dir = Path::new(TEMPLATE_COVER_DIR);
    tokio::fs::create_dir_all(dir)
        .await
        .map_err(|e| format!("创建封面目录失败: {e}"))?;
    let name = format!("{stem}.{}", cover.ext);
    write_file_atomically(&dir.join(&name), &cover.bytes)
        .await
        .map_err(|e| format!("保存封面文件失败: {e}"))?;
    Ok(format!("{TEMPLATE_COVER_DIR}/{name}"))
}

/// 同一模板换封面导致扩展名变化（如 png → jpg）时，删掉其他扩展名的旧文件。
pub async fn remove_other_cover_variants(stem: &str, keep: Option<&str>) {
    for ext in ["jpg", "png"] {
        let relative = format!("{TEMPLATE_COVER_DIR}/{stem}.{ext}");
        if keep == Some(relative.as_str()) {
            continue;
        }
        let _ = tokio::fs::remove_file(&relative).await;
    }
}

/// 模板删除时清理它自己的上传封面文件。
pub async fn remove_template_cover_files(stem: &str) {
    remove_other_cover_variants(stem, None).await;
}
