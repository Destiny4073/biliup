use crate::server::errors::{AppError, report_to_response};
use crate::server::infrastructure::connection_pool::ConnectionPool;
use crate::server::infrastructure::models::Configuration;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use biliup::uploader::bilibili::{ArchivePage, BiliBili};
use biliup::uploader::credential::{LoginInfo, login_by_cookies, normalize_credential_path};
use error_stack::{Report, ResultExt};
use ormlite::Model;
use serde::Deserialize;

/// B站投稿预处理端点
pub async fn archive_pre_endpoint(
    State(pool): State<ConnectionPool>,
) -> Result<Json<serde_json::Value>, Response> {
    // 获取所有B站Cookie配置
    let configurations = Configuration::select()
        .where_("key = 'bilibili-cookies'")
        .fetch_all(&pool)
        .await
        .change_context(AppError::Unknown)
        .map_err(report_to_response)?;

    // 尝试使用每个Cookie进行登录
    for cookies in configurations {
        if let Ok(bili) = login_by_cookies(cookies.value, None).await {
            return Ok(Json(
                bili.archive_pre()
                    .await
                    .change_context(AppError::Unknown)
                    .map_err(report_to_response)?,
            ));
        }
    }

    // 没有可用的Cookie
    Err(report_to_response(Report::from(AppError::Custom(
        "无可用 cookie 文件".to_string(),
    ))))
}

async fn first_available_bili(pool: &ConnectionPool) -> Result<BiliBili, Response> {
    let configurations = Configuration::select()
        .where_("key = 'bilibili-cookies'")
        .fetch_all(pool)
        .await
        .change_context(AppError::Unknown)
        .map_err(report_to_response)?;
    for cookies in configurations {
        if let Ok(bili) = login_by_cookies(cookies.value, None).await {
            return Ok(bili);
        }
    }
    Err(report_to_response(Report::from(AppError::Custom(
        "无可用 cookie 文件".to_string(),
    ))))
}

/// 新版投稿页的顶层分区列表（human_type2）
pub async fn archive_human_type2_list_endpoint(
    State(pool): State<ConnectionPool>,
) -> Result<Json<serde_json::Value>, Response> {
    let bili = first_available_bili(&pool).await?;
    Ok(Json(
        bili.human_type2_list()
            .await
            .change_context(AppError::Unknown)
            .map_err(report_to_response)?,
    ))
}

/// 新版投稿页的默认话题列表（搜索框为空时的候选，与「搜索更多话题」同源）
#[derive(Debug, Deserialize)]
pub struct TopicListQuery {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub type_id: Option<u32>,
    #[serde(default)]
    pub type_pid: Option<u32>,
}

/// 新版投稿页的话题搜索
#[derive(Debug, Deserialize)]
pub struct TopicSearchQuery {
    pub keywords: String,
}

pub async fn archive_topic_list_endpoint(
    State(pool): State<ConnectionPool>,
    Query(query): Query<TopicListQuery>,
) -> Result<Json<serde_json::Value>, Response> {
    let bili = first_available_bili(&pool).await?;
    Ok(Json(
        bili.topic_type_list(
            query.title.as_deref().unwrap_or_default(),
            query.type_id,
            query.type_pid,
        )
        .await
        .change_context(AppError::Unknown)
        .map_err(report_to_response)?,
    ))
}

pub async fn archive_topic_search_endpoint(
    State(pool): State<ConnectionPool>,
    Query(query): Query<TopicSearchQuery>,
) -> Result<Json<serde_json::Value>, Response> {
    let keywords = query.keywords.trim();
    if keywords.is_empty() {
        return Err(report_to_response(Report::from(AppError::Custom(
            "请输入话题关键词".to_string(),
        ))));
    }
    let bili = first_available_bili(&pool).await?;
    Ok(Json(
        bili.topic_search(keywords)
            .await
            .change_context(AppError::Unknown)
            .map_err(report_to_response)?,
    ))
}

/// 新版投稿页的「加入合集」列表：按模板所选的投稿账号读取
#[derive(Debug, Default, Deserialize)]
pub struct SeasonListQuery {
    /// 本地模板的投稿账号选择值：`account:<配置 ID>`、已登记的凭据路径；
    /// `account:current` 需配合 template_id 解析
    #[serde(default)]
    pub account: Option<String>,
    /// Fleet 模板的投稿账号 B 站 mid
    #[serde(default)]
    pub mid: Option<u64>,
    /// 编辑已有模板时的模板 ID，用于解析 `account:current`
    #[serde(default)]
    pub template_id: Option<i64>,
}

fn empty_season_page() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "seasons": [], "total": 0 }))
}

/// 把模板表单里的投稿账号选择换成凭据文件路径；没选账号或找不到已登记账号时返回 None。
async fn season_cookie_path(
    pool: &ConnectionPool,
    query: &SeasonListQuery,
) -> Result<Option<String>, Response> {
    let account = query
        .account
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if let Some(account) = account {
        if let Some(selector) = account.strip_prefix("account:") {
            if selector == "current" {
                let Some(template_id) = query.template_id else {
                    return Ok(None);
                };
                let path: Option<String> = sqlx::query_scalar(
                    "SELECT user_cookie FROM uploadstreamers WHERE id = ? AND user_cookie IS NOT NULL AND user_cookie <> ''",
                )
                .bind(template_id)
                .fetch_optional(pool)
                .await
                .change_context(AppError::Unknown)
                .map_err(report_to_response)?;
                return Ok(path);
            }
            let Ok(id) = selector.parse::<i64>() else {
                return Ok(None);
            };
            let path: Option<String> = sqlx::query_scalar(
                "SELECT value FROM configuration WHERE id = ? AND key = 'bilibili-cookies'",
            )
            .bind(id)
            .fetch_optional(pool)
            .await
            .change_context(AppError::Unknown)
            .map_err(report_to_response)?;
            return Ok(path);
        }
        // 只有已登记的凭据路径可以作为投稿账号读取
        let path: Option<String> = sqlx::query_scalar(
            "SELECT value FROM configuration WHERE key = 'bilibili-cookies' AND value = ?",
        )
        .bind(account)
        .fetch_optional(pool)
        .await
        .change_context(AppError::Unknown)
        .map_err(report_to_response)?;
        return Ok(path);
    }
    if let Some(mid) = query.mid.filter(|mid| *mid > 0) {
        let configurations = Configuration::select()
            .where_("key = 'bilibili-cookies'")
            .fetch_all(pool)
            .await
            .change_context(AppError::Unknown)
            .map_err(report_to_response)?;
        for configuration in configurations {
            let Ok(path) = normalize_credential_path(&configuration.value) else {
                continue;
            };
            let Ok(file) = std::fs::File::open(path) else {
                continue;
            };
            let Ok(info) = serde_json::from_reader::<_, LoginInfo>(std::io::BufReader::new(file))
            else {
                continue;
            };
            if info.token_info.mid == mid {
                return Ok(Some(configuration.value));
            }
        }
    }
    Ok(None)
}

/// 新版投稿页的「加入合集」列表；未选择投稿账号或读取不到合集时返回空列表。
pub async fn archive_season_list_endpoint(
    State(pool): State<ConnectionPool>,
    Query(query): Query<SeasonListQuery>,
) -> Result<Json<serde_json::Value>, Response> {
    let Some(cookie_path) = season_cookie_path(&pool, &query).await? else {
        return Ok(empty_season_page());
    };
    let Ok(bili) = login_by_cookies(&cookie_path, None).await else {
        return Ok(empty_season_page());
    };
    let Ok(page) = bili.seasons(1, 50).await else {
        return Ok(empty_season_page());
    };
    let value = serde_json::to_value(page).map_err(|e| {
        report_to_response(Report::from(AppError::Custom(format!(
            "序列化合集列表失败: {e}"
        ))))
    })?;
    Ok(Json(value))
}

async fn get_registered_cookie(pool: &ConnectionPool, id: i64) -> Result<Configuration, Response> {
    Configuration::select()
        .where_("id = ? AND key = 'bilibili-cookies'")
        .bind(id)
        .fetch_optional(pool)
        .await
        .change_context(AppError::Unknown)
        .map_err(report_to_response)?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "B 站用户不存在").into_response())
}

async fn login_registered_user(pool: &ConnectionPool, id: i64) -> Result<BiliBili, Response> {
    let cookie = get_registered_cookie(pool, id).await?;
    login_by_cookies(&cookie.value, None)
        .await
        .change_context(AppError::Custom("无法读取或刷新该用户凭据".into()))
        .map_err(report_to_response)
}

/// 获取已登记 B 站用户的信息；客户端只能提交不透明的数据库 ID。
pub async fn get_user_profile_endpoint(
    Path(id): Path<i64>,
    State(pool): State<ConnectionPool>,
) -> Result<Json<serde_json::Value>, Response> {
    let bili = login_registered_user(&pool, id).await?;

    // 获取用户信息
    Ok(Json(
        bili.my_info()
            .await
            .change_context(AppError::Unknown)
            .map_err(report_to_response)?,
    ))
}

fn default_page() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
pub struct ArchivesQuery {
    #[serde(default)]
    status: Option<String>,
    #[serde(default = "default_page")]
    from_page: u32,
    #[serde(default = "default_page")]
    max_pages: u32,
}

impl ArchivesQuery {
    fn validate(&self) -> Result<&'static str, (StatusCode, &'static str)> {
        if self.from_page == 0 {
            return Err((StatusCode::BAD_REQUEST, "from_page 必须大于等于 1"));
        }
        if !(1..=20).contains(&self.max_pages) {
            return Err((StatusCode::BAD_REQUEST, "max_pages 必须在 1 到 20 之间"));
        }
        match self.status.as_deref().unwrap_or("all") {
            "all" => Ok("is_pubing,pubed,not_pubed"),
            "is_pubing" => Ok("is_pubing"),
            "pubed" => Ok("pubed"),
            "not_pubed" => Ok("not_pubed"),
            _ => Err((StatusCode::BAD_REQUEST, "无效的稿件状态")),
        }
    }
}

/// 获取一个明确账号的远程 B 站稿件列表。
pub async fn get_user_archives_endpoint(
    Path(id): Path<i64>,
    State(pool): State<ConnectionPool>,
    Query(query): Query<ArchivesQuery>,
) -> Result<Json<ArchivePage>, Response> {
    let status = query.validate().map_err(IntoResponse::into_response)?;
    let bili = login_registered_user(&pool, id).await?;
    let page = bili
        .recent_archives_page(status, query.from_page, Some(query.max_pages))
        .await
        .change_context(AppError::Unknown)
        .map_err(report_to_response)?;
    Ok(Json(page))
}

#[cfg(test)]
mod tests {
    use super::{
        ArchivesQuery, SeasonListQuery, archive_season_list_endpoint, get_registered_cookie,
        season_cookie_path,
    };
    use crate::server::infrastructure::connection_pool::ConnectionManager;
    use axum::extract::{Query, State};
    use axum::http::StatusCode;

    #[test]
    fn archives_query_has_safe_bounds_and_known_statuses() {
        let default = ArchivesQuery {
            status: None,
            from_page: 1,
            max_pages: 1,
        };
        assert_eq!(default.validate().unwrap(), "is_pubing,pubed,not_pubed");

        for query in [
            ArchivesQuery {
                status: None,
                from_page: 0,
                max_pages: 1,
            },
            ArchivesQuery {
                status: None,
                from_page: 1,
                max_pages: 0,
            },
            ArchivesQuery {
                status: None,
                from_page: 1,
                max_pages: 21,
            },
            ArchivesQuery {
                status: Some("unknown".into()),
                from_page: 1,
                max_pages: 1,
            },
        ] {
            assert_eq!(query.validate().unwrap_err().0, StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn season_list_without_account_is_empty_without_network() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        let body = archive_season_list_endpoint(
            State(pool),
            Query(SeasonListQuery::default()),
        )
        .await
        .unwrap()
        .0;
        assert_eq!(body["seasons"].as_array().unwrap().len(), 0);
        assert_eq!(body["total"], 0);
    }

    #[tokio::test]
    async fn season_cookie_path_uses_only_the_selected_registered_account() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        let cookie_path = dir.path().join("account.json");
        std::fs::write(
            &cookie_path,
            serde_json::json!({
                "cookie_info": {"cookies": []},
                "sso": [],
                "token_info": {
                    "access_token": "token",
                    "expires_in": 3600,
                    "mid": 42,
                    "refresh_token": "refresh"
                },
                "platform": null
            })
            .to_string(),
        )
        .unwrap();
        let cookie_text = cookie_path.to_string_lossy().into_owned();
        let id = sqlx::query(
            "INSERT INTO configuration (key, value) VALUES ('bilibili-cookies', ?)",
        )
        .bind(&cookie_text)
        .execute(&pool)
        .await
        .unwrap()
        .last_insert_rowid();

        let by_selector = SeasonListQuery {
            account: Some(format!("account:{id}")),
            ..Default::default()
        };
        assert_eq!(
            season_cookie_path(&pool, &by_selector).await.unwrap(),
            Some(cookie_text.clone())
        );

        let by_path = SeasonListQuery {
            account: Some(cookie_text.clone()),
            ..Default::default()
        };
        assert_eq!(
            season_cookie_path(&pool, &by_path).await.unwrap(),
            Some(cookie_text.clone())
        );

        let by_mid = SeasonListQuery {
            mid: Some(42),
            ..Default::default()
        };
        assert_eq!(
            season_cookie_path(&pool, &by_mid).await.unwrap(),
            Some(cookie_text)
        );

        for query in [
            SeasonListQuery {
                account: Some("account:999999".into()),
                ..Default::default()
            },
            SeasonListQuery {
                account: Some("unregistered.json".into()),
                ..Default::default()
            },
            SeasonListQuery {
                mid: Some(43),
                ..Default::default()
            },
            SeasonListQuery::default(),
        ] {
            assert_eq!(season_cookie_path(&pool, &query).await.unwrap(), None);
        }
    }

    #[tokio::test]
    async fn profile_and_archive_lookup_cannot_select_other_configuration_types() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("data.sqlite3");
        let pool = ConnectionManager::new_pool(db.to_str().unwrap())
            .await
            .unwrap();
        let config = sqlx::query("INSERT INTO configuration (key, value) VALUES ('config', '{}')")
            .execute(&pool)
            .await
            .unwrap();
        let cookie = sqlx::query(
            "INSERT INTO configuration (key, value) VALUES ('bilibili-cookies', 'cookie.json')",
        )
        .execute(&pool)
        .await
        .unwrap();

        assert_eq!(
            get_registered_cookie(&pool, config.last_insert_rowid())
                .await
                .unwrap_err()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            get_registered_cookie(&pool, cookie.last_insert_rowid())
                .await
                .unwrap()
                .key,
            "bilibili-cookies"
        );
    }
}
