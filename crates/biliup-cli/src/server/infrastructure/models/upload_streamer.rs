use ormlite::{Insert, Model};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 上传配置模型
/// 存储视频上传到B站时的各种配置参数
#[derive(Model, Debug, Clone, Serialize, Deserialize)]
#[ormlite(table = "uploadstreamers")]
pub struct UploadStreamer {
    /// 主键ID
    pub id: i64,
    /// 模板名称
    pub template_name: String,
    /// 视频标题
    pub title: Option<String>,
    /// 分区ID
    pub tid: Option<u16>,
    /// 新版分区 human_type2
    pub human_type2: Option<u32>,
    /// 参与话题 ID
    pub topic_id: Option<u32>,
    /// 参与话题名称
    pub topic_name: Option<String>,
    /// 话题对应的活动 ID
    pub mission_id: Option<u32>,
    /// 加入合集 ID
    pub season_id: Option<i64>,
    /// 加入合集名称（仅用于回显）
    pub season_name: Option<String>,
    /// 此稿件不生成更新推送：1 不生成 / 0 生成；未选择合集时为空
    pub no_disturbance: Option<u8>,
    /// 创作声明：-1 内容无需标注 / 1 含AI生成内容 / 2 含虚构演绎内容 / 3 内容含营销信息 / 4 个人观点，仅供参考；转载时为空
    pub creation_statement_id: Option<i32>,
    /// 添加水印：0 关 / 1 开
    pub watermark: Option<u8>,
    /// 允许二创：1 允许 / -1 不允许
    pub recreate: Option<i8>,
    /// 在个人空间-投稿中隐藏：1 隐藏 / 2 显示
    pub space_hidden: Option<u8>,
    /// 版权类型（1-自制，2-转载，3-其他创作声明）
    pub copyright: Option<u8>,
    /// 转载来源
    pub copyright_source: Option<String>,
    /// 封面路径
    pub cover_path: Option<String>,
    /// 视频简介
    pub description: Option<String>,
    /// 动态内容
    pub dynamic: Option<String>,
    /// 延迟发布时间（秒）或绝对 Unix 时间戳
    pub dtime: Option<u32>,
    /// 定时发布：相对场次开播日期的天数偏移（0=当天，1=第2天……13=第14天）
    pub schedule_day: Option<u8>,
    /// 定时发布：时（0-23）
    pub schedule_hour: Option<u8>,
    /// 定时发布：分（0-55，5 分钟间隔）
    pub schedule_minute: Option<u8>,
    /// 定时发布：时区偏移（相对 UTC 的分钟数，例如 UTC+8 = 480）
    pub schedule_utc_offset: Option<i16>,
    /// 杜比音效
    pub dolby: Option<u8>,
    /// Hi-Res音质
    pub hires: Option<u8>,
    /// 充电专属
    pub charging_pay: Option<u8>,
    /// 禁止转载
    pub no_reprint: Option<u8>,
    /// 仅自己可见
    pub is_only_self: Option<u8>,
    /// 上传者
    pub uploader: Option<String>,
    /// 用户Cookie
    pub user_cookie: Option<String>,
    /// 标签列表（JSON格式）
    #[ormlite(json)]
    pub tags: Vec<String>, // not null
    /// 制作人员信息
    pub credits: Option<Value>,
    /// 开启精选评论
    pub up_selection_reply: Option<bool>,
    /// 关闭评论
    pub up_close_reply: Option<bool>,
    /// 关闭弹幕
    pub up_close_danmu: Option<bool>,
    /// 额外字段
    pub extra_fields: Option<String>,
}

/// 插入上传配置的数据结构
/// 用于创建新的上传配置记录
#[derive(Model, Insert, Debug, Clone, Serialize, Deserialize)]
#[ormlite(table = "uploadstreamers", returns = "UploadStreamer")]
pub struct InsertUploadStreamer {
    pub id: Option<i64>,
    pub template_name: String,
    pub title: Option<String>,
    pub tid: Option<u16>,
    pub human_type2: Option<u32>,
    pub topic_id: Option<u32>,
    pub topic_name: Option<String>,
    pub mission_id: Option<u32>,
    pub season_id: Option<i64>,
    pub season_name: Option<String>,
    pub no_disturbance: Option<u8>,
    pub creation_statement_id: Option<i32>,
    pub watermark: Option<u8>,
    pub recreate: Option<i8>,
    pub space_hidden: Option<u8>,
    pub copyright: Option<u8>,
    pub copyright_source: Option<String>,
    pub cover_path: Option<String>,
    pub description: Option<String>,
    pub dynamic: Option<String>,
    pub dtime: Option<u32>,
    pub schedule_day: Option<u8>,
    pub schedule_hour: Option<u8>,
    pub schedule_minute: Option<u8>,
    pub schedule_utc_offset: Option<i16>,
    pub dolby: Option<u8>,
    pub hires: Option<u8>,
    pub charging_pay: Option<u8>,
    pub no_reprint: Option<u8>,
    pub uploader: Option<String>,
    pub user_cookie: Option<String>,
    #[ormlite(json)]
    pub tags: Vec<String>, // not null
    pub credits: Option<Value>,
    pub up_selection_reply: Option<u8>,
    pub up_close_reply: Option<u8>,
    pub up_close_danmu: Option<u8>,
    pub extra_fields: Option<String>,
    pub is_only_self: Option<u8>,
}

pub(crate) fn is_noop_uploader(uploader: Option<&str>) -> bool {
    uploader
        .map(str::trim)
        .is_some_and(|value| value.eq_ignore_ascii_case("noop"))
}

impl UploadStreamer {
    pub(crate) fn is_noop_uploader(&self) -> bool {
        is_noop_uploader(self.uploader.as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::is_noop_uploader;

    #[test]
    fn noop_uploader_matches_case_insensitively() {
        assert!(is_noop_uploader(Some("Noop")));
        assert!(is_noop_uploader(Some("noop")));
        assert!(is_noop_uploader(Some("NOOP")));
    }

    #[test]
    fn noop_uploader_ignores_surrounding_whitespace() {
        assert!(is_noop_uploader(Some("  Noop  ")));
    }

    #[test]
    fn noop_uploader_rejects_missing_or_other_uploaders() {
        assert!(!is_noop_uploader(None));
        assert!(!is_noop_uploader(Some("")));
        assert!(!is_noop_uploader(Some("biliup-rs")));
    }
}
