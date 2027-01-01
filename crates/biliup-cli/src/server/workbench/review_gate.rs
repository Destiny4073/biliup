//! 后处理步骤 `rm_review`（过审后删除录像）的审核状态判定。
//!
//! 只拦「确实拿到 B 站投稿回执（BV 或 av 稿件号）」的分段：对应稿件在创作中心「已通过」列表里
//! 且 `state == 0`（开放浏览）才放行清理；没有回执的分段不受本功能约束，交回普通保留规则。
//! 登录失败、接口报错、网络超时或没在拉到的列表里找到 BV 时一律视为「未确认过审」，保留文件。

use crate::server::infrastructure::connection_pool::ConnectionPool;
use biliup::credential::login_by_cookies;
use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use tracing::{info, warn};

use super::store;

/// 每个候选账号每轮最多翻几页「已通过」稿件（账号不足页数时 `recent_archives` 会自动停在末页）。
const MAX_PUBLISHED_PAGES: u32 = 10;
/// 单轮最多尝试多少个候选 Cookie，避免候选过多时把一轮清理拖得太久。
const MAX_COOKIE_CANDIDATES: usize = 8;

type FetchFuture = Pin<Box<dyn Future<Output = Option<HashSet<String>>> + Send>>;

/// 查询一组到期 `pending_delete` 分段里哪些允许删除（已过审公开，或本身没有 BV 回执不受保护）。
pub(crate) async fn allowed_segment_ids(
    pool: &ConnectionPool,
    segment_ids: &[i64],
    proxy: Option<&str>,
) -> sqlx::Result<HashSet<i64>> {
    allowed_segment_ids_with(pool, segment_ids, proxy.map(str::to_owned), |cookie, proxy| {
        Box::pin(async move { fetch_passed_for_cookie(&cookie, proxy.as_deref()).await })
    })
    .await
}

async fn allowed_segment_ids_with<F>(
    pool: &ConnectionPool,
    segment_ids: &[i64],
    proxy: Option<String>,
    mut fetcher: F,
) -> sqlx::Result<HashSet<i64>>
where
    F: FnMut(String, Option<String>) -> FetchFuture,
{
    let mut allowed = HashSet::new();
    if segment_ids.is_empty() {
        return Ok(allowed);
    }
    let session_ids: Vec<i64> = sqlx::query_scalar(
        "SELECT DISTINCT session_id FROM segments WHERE id IN (SELECT value FROM json_each(?))",
    )
    .bind(sqlx::types::Json(segment_ids))
    .fetch_all(pool)
    .await?;
    if session_ids.is_empty() {
        return Ok(allowed);
    }
    let receipts = store::playback_receipts(pool, &session_ids).await?;

    let mut protected: Vec<(i64, String)> = Vec::new();
    let mut wanted = HashSet::new();
    for &id in segment_ids {
        match receipts.get(&id) {
            // 没有投稿回执的分段不归 rm_review 管，保持原来的清理规则。
            None => {
                allowed.insert(id);
            }
            Some((archive, _)) if !archive.trim().is_empty() => {
                wanted.insert(archive.clone());
                protected.push((id, archive.clone()));
            }
            Some(_) => {
                allowed.insert(id);
            }
        }
    }
    if protected.is_empty() {
        return Ok(allowed);
    }

    let mut cookies: Vec<String> = Vec::new();
    let mut push_cookie = |raw: Option<String>| {
        if let Some(value) = raw {
            let trimmed = value.trim().to_string();
            if !trimmed.is_empty() && !cookies.contains(&trimmed) {
                cookies.push(trimmed);
            }
        }
    };
    // 优先用房间当前绑定的投稿模板 Cookie，其次是默认 cookies.json，再用已登记的 B 站账号兜底
    //（模板中途换过号或删掉时，旧稿件仍有机会用当时的投稿账号查到）。
    let template_cookies: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT DISTINCT u.user_cookie FROM segments g
         JOIN stream_sessions s ON s.id = g.session_id
         JOIN livestreamers l ON l.id = s.streamer_id
         JOIN uploadstreamers u ON u.id = l.upload_streamers_id
         WHERE g.id IN (SELECT value FROM json_each(?)) AND u.user_cookie IS NOT NULL",
    )
    .bind(sqlx::types::Json(segment_ids))
    .fetch_all(pool)
    .await?;
    for cookie in template_cookies {
        push_cookie(cookie);
    }
    push_cookie(Some("cookies.json".to_string()));
    let registered: Vec<String> =
        sqlx::query_scalar("SELECT value FROM configuration WHERE key = 'bilibili-cookies'")
            .fetch_all(pool)
            .await?;
    for cookie in registered {
        push_cookie(Some(cookie));
    }

    let mut passed: HashSet<String> = HashSet::new();
    for cookie in cookies.into_iter().take(MAX_COOKIE_CANDIDATES) {
        if wanted.iter().all(|w| passed.contains(w)) {
            break;
        }
        if let Some(found) = fetcher(cookie, proxy.clone()).await {
            passed.extend(found);
        }
    }

    let mut approved_bv = HashSet::new();
    for (id, archive) in protected {
        if passed.contains(&archive) {
            approved_bv.insert(archive);
            allowed.insert(id);
        }
    }
    if !approved_bv.is_empty() {
        info!(count = approved_bv.len(), "过审后删除：部分稿件已确认过审公开，放行对应本地录像");
    }
    Ok(allowed)
}

/// 拉取一个账号「已通过」列表，返回状态为 `0`（开放浏览）的 BV / av 标识集合。
/// 登录或请求失败返回 `None`（调用方按未确认过审处理）。
async fn fetch_passed_for_cookie(cookie: &str, proxy: Option<&str>) -> Option<HashSet<String>> {
    let bili = match login_by_cookies(cookie, proxy).await {
        Ok(bili) => bili,
        Err(error) => {
            warn!(cookie = %cookie, error = %error, "过审后删除：Cookie 登录失败，跳过该凭据");
            return None;
        }
    };
    match bili
        .recent_archives("pubed", 1, Some(MAX_PUBLISHED_PAGES))
        .await
    {
        Ok(archives) => {
            let mut set = HashSet::new();
            for archive in archives {
                if archive.state != 0 {
                    continue;
                }
                set.insert(archive.bvid.clone());
                set.insert(format!("av{}", archive.aid));
            }
            Some(set)
        }
        Err(error) => {
            warn!(cookie = %cookie, error = %error, "过审后删除：读取 B 站已发布稿件列表失败，跳过该凭据");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::infrastructure::connection_pool::ConnectionManager;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    struct Fixture {
        _dir: TempDir,
        pool: ConnectionPool,
        session_id: i64,
    }

    async fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let pool = ConnectionManager::new_pool(dir.path().join("data.sqlite3").to_str().unwrap())
            .await
            .unwrap();
        sqlx::query("INSERT INTO livestreamers (id, url, remark) VALUES (1, 'https://a', 'a')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO uploadstreamers (id, template_name, tags, user_cookie) VALUES (10, 't', '[]', 'primary.json')")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE livestreamers SET upload_streamers_id = 10 WHERE id = 1")
            .execute(&pool)
            .await
            .unwrap();
        let session_id: i64 = sqlx::query_scalar(
            "INSERT INTO stream_sessions(name, url, title, date, live_cover_path, kind, streamer_id)
             VALUES ('a', 'https://a', 't', '2027-01-01 00:00:00', '', 'source', 1) RETURNING id",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        Fixture {
            _dir: dir,
            pool,
            session_id,
        }
    }

    async fn add_segment(f: &Fixture, name: &str, receipt: Option<&str>) -> i64 {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO segments (session_id, path, container, state, start_ms, end_ms)
             VALUES (?, ?, 'flv', 'pending_delete', 0, 1000) RETURNING id",
        )
        .bind(f.session_id)
        .bind(format!("/tmp/{name}"))
        .fetch_one(&f.pool)
        .await
        .unwrap();
        if let Some(archive) = receipt {
            let mut publications = serde_json::Map::new();
            publications.insert(id.to_string(), serde_json::json!([archive, 1]));
            let snapshot = serde_json::json!({
                "session_id": f.session_id,
                "bvid": archive,
                "publications": serde_json::Value::Object(publications),
            });
            sqlx::query(
                "INSERT INTO upload_observation_tasks (id, source, scheduler_group, task_order, state, created_at, updated_at, snapshot)
                 VALUES (?, 'automatic', 'g', ?, 'succeeded', 0, ?, ?)",
            )
            .bind(format!("task-{id}"))
            .bind(id)
            .bind(id)
            .bind(snapshot.to_string())
            .execute(&f.pool)
            .await
            .unwrap();
        }
        id
    }

    #[test]
    fn rm_review_step_parses_and_serializes_like_rm() {
        use crate::server::infrastructure::models::hook_step::HookStep;

        let step: HookStep = serde_json::from_value(serde_json::json!("rm_review")).unwrap();
        assert_eq!(step, HookStep::Remove("rm_review".into()));
        assert_eq!(
            serde_json::to_value(&step).unwrap(),
            serde_json::json!("rm_review")
        );
        let plain: HookStep = serde_json::from_value(serde_json::json!("rm")).unwrap();
        assert_eq!(plain, HookStep::Remove("rm".into()));
    }

    #[tokio::test]
    async fn only_segments_with_passed_receipts_are_allowed() {
        let f = fixture().await;
        let passed = add_segment(&f, "a.flv", Some("BV1PASS")).await;
        let pending = add_segment(&f, "b.flv", Some("BV1PENDING")).await;
        let plain = add_segment(&f, "c.flv", None).await;

        let allowed = allowed_segment_ids_with(
            &f.pool,
            &[passed, pending, plain],
            None,
            |cookie, _proxy| {
                Box::pin(async move {
                    if cookie == "primary.json" {
                        Some(HashSet::from(["BV1PASS".to_string(), "av999".to_string()]))
                    } else {
                        None
                    }
                })
            },
        )
        .await
        .unwrap();

        assert!(allowed.contains(&passed), "已过审 BV 应放行");
        assert!(allowed.contains(&plain), "无 BV 回执的分段不受 rm_review 约束");
        assert!(!allowed.contains(&pending), "未确认过审的 BV 必须保留");
    }

    #[tokio::test]
    async fn login_or_query_failure_keeps_receipt_segments_and_falls_back_to_other_cookies() {
        let f = fixture().await;
        let seg = add_segment(&f, "a.flv", Some("av42")).await;
        sqlx::query(
            "INSERT INTO configuration (key, value) VALUES ('bilibili-cookies', 'fallback.json')",
        )
        .execute(&f.pool)
        .await
        .unwrap();

        // 主模板 Cookie 登录失败，已登记兜底 Cookie 里查到 av42（列表里以 BV 形式存在，集合同时含 av{aid}）。
        let fallback_used = Arc::new(Mutex::new(false));
        let flag = fallback_used.clone();
        let allowed = allowed_segment_ids_with(&f.pool, &[seg], None, move |cookie, _proxy| {
            let flag = flag.clone();
            Box::pin(async move {
                if cookie == "primary.json" {
                    None
                } else if cookie == "fallback.json" {
                    *flag.lock().unwrap() = true;
                    Some(HashSet::from(["BV1AV42".to_string(), "av42".to_string()]))
                } else {
                    None
                }
            })
        })
        .await
        .unwrap();
        assert!(*fallback_used.lock().unwrap());
        assert!(allowed.contains(&seg));

        // 全部凭据都查不到该稿件时（比如仍在审核中），不放行删除。
        let blocked = allowed_segment_ids_with(&f.pool, &[seg], None, |_cookie, _proxy| {
            Box::pin(async move { Some(HashSet::new()) })
        })
        .await
        .unwrap();
        assert!(blocked.is_empty());
    }
}
