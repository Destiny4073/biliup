//! Fleet 投稿模板的封面文件原先只在控制面上（保存模板时随请求落盘到 `cover/fleet-tpl-<id>.<ext>`），
//! 模板下发给节点后节点上没有这个文件，投稿时只能由 B 站随机封面。
//!
//! 现在拼期望状态时给模板带上文件的指纹（[`annotate`]），节点落地完模板后按指纹把文件补齐
//! （[`ensure`]）：已经一致就什么都不做，缺了或换了图就经节点那条已认证的控制通道分段拉取、
//! 校验后再原子落盘。不开 HTTP 口子，也不让节点指定路径：控制面只认这个模板自己的托管封面文件。
//! 模板删了、封面清了、换了扩展名，节点上不再被引用的那份一并清掉。

use super::ha::Link;
use super::model::{DesiredTemplate, TemplateCover};
use super::protocol::{CoverChunk, CoverPull, NodeMessage, COVER_PULL_CHUNK};
use super::store;
use crate::server::common::template_cover::{MAX_TEMPLATE_COVER_BYTES, TEMPLATE_COVER_DIR};
use crate::server::common::util::write_file_atomically;
use crate::server::errors::AppResult;
use crate::server::infrastructure::connection_pool::ConnectionPool;
use base64::Engine as _;
use error_stack::ResultExt;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

/// 托管封面文件的扩展名，与 [`crate::server::common::template_cover::remove_other_cover_variants`] 一致
const EXTENSIONS: [&str; 2] = ["jpg", "png"];
/// 等一段封面数据的时限。超时就放弃这个模板，下一次下发期望状态时再试
const PULL_TIMEOUT: Duration = Duration::from_secs(10);
/// 一轮补齐的总时限：控制面迟迟不回时不能把后面的对账一直拖着
const SYNC_BUDGET: Duration = Duration::from_secs(60);

fn stem(template_id: i64) -> String {
    format!("fleet-tpl-{template_id}")
}

fn relative_path(template_id: i64, ext: &str) -> String {
    format!("{TEMPLATE_COVER_DIR}/{}.{ext}", stem(template_id))
}

/// `cover_path` 是这个模板的托管封面文件（`cover/fleet-tpl-<id>.<jpg|png>`）时返回它。
/// 别的路径（本机自己上传的 `cover/tpl-<id>`、任意本地路径、`@live`）不归这里管
pub fn managed_cover_path(template_id: i64, cover_path: Option<&str>) -> Option<String> {
    let raw = cover_path.map(str::trim).filter(|value| !value.is_empty())?;
    let ext = raw
        .strip_prefix(&format!("{TEMPLATE_COVER_DIR}/{}.", stem(template_id)))?;
    EXTENSIONS.contains(&ext).then(|| raw.to_string())
}

/// 文件内容的 SHA-256（小写十六进制）与长度
pub fn fingerprint(bytes: &[u8]) -> TemplateCover {
    TemplateCover {
        sha256: store::hex(&Sha256::digest(bytes)),
        len: bytes.len() as u64,
    }
}

/// 控制面：给期望状态里的模板补上封面指纹。不是托管封面路径、或文件读不到（被手动删了）就不带，
/// 节点那边照旧没有封面可用
pub async fn annotate(templates: &mut [DesiredTemplate]) {
    annotate_in(Path::new(""), templates).await;
}

async fn annotate_in(root: &Path, templates: &mut [DesiredTemplate]) {
    for template in templates.iter_mut() {
        template.cover = None;
        let Some(path) = managed_cover_path(template.id, template.spec.cover_path.as_deref()) else {
            continue;
        };
        match tokio::fs::read(root.join(&path)).await {
            Ok(bytes) => template.cover = Some(fingerprint(&bytes)),
            Err(e) => tracing::debug!(template = template.id, path, error = %e, "fleet template cover is missing"),
        }
    }
}

/// 控制面：按节点要的一段读出封面数据。只认这个模板自己的托管封面文件，长度与范围不对直接拒绝
pub async fn read_chunk(pull: &CoverPull, cover_path: Option<&str>) -> CoverChunk {
    read_chunk_in(Path::new(""), pull, cover_path).await
}

async fn read_chunk_in(root: &Path, pull: &CoverPull, cover_path: Option<&str>) -> CoverChunk {
    let refused = |error: &str| CoverChunk {
        template_id: pull.template_id,
        offset: pull.offset,
        data: String::new(),
        error: Some(error.to_string()),
    };
    let Some(path) = managed_cover_path(pull.template_id, cover_path) else {
        return refused("这个模板没有可拉取的封面");
    };
    if pull.len == 0 || pull.len > COVER_PULL_CHUNK {
        return refused("要的长度不对");
    }
    let mut file = match tokio::fs::File::open(root.join(&path)).await {
        Ok(file) => file,
        Err(_) => return refused("控制面上的封面文件不在了"),
    };
    let Ok(total) = file.metadata().await.map(|metadata| metadata.len()) else {
        return refused("读不到控制面上的封面文件");
    };
    let Some(end) = pull.offset.checked_add(u64::from(pull.len)) else {
        return refused("要的范围不对");
    };
    if end > total {
        return refused("要的范围超出了封面文件");
    }
    let mut data = vec![0u8; pull.len as usize];
    if file
        .seek(std::io::SeekFrom::Start(pull.offset))
        .await
        .is_err()
        || file.read_exact(&mut data).await.is_err()
    {
        return refused("读控制面上的封面文件失败");
    }
    CoverChunk {
        template_id: pull.template_id,
        offset: pull.offset,
        data: base64::engine::general_purpose::STANDARD.encode(data),
        error: None,
    }
}

/// 控制面：这台节点能不能拉这个模板的封面，能的话返回模板的 `cover_path`。
/// 只认它期望状态里会有的模板：分派给它的房间在用的；它在主备配对里时镜像给它的也算
pub async fn pullable_path(
    pool: &ConnectionPool,
    node: i64,
    template: i64,
    paired: bool,
) -> AppResult<Option<String>> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT cover_path FROM fleet_templates WHERE id = ? AND (? OR id IN \
         (SELECT template_id FROM fleet_rooms WHERE node_id = ? AND releasing_node_id IS NULL \
         AND deleted_at IS NULL))",
    )
    .bind(template)
    .bind(paired)
    .bind(node)
    .fetch_optional(pool)
    .await
    .change_context(store::db_error("read the cover of a pullable template"))
    .map(Option::flatten)
}

/// 节点侧：落地线程发起拉取，会话循环把控制面的应答用 [`CoverSync::deliver`] 交回来。
/// 同一时刻只有一个在途请求，应答按（模板 id、偏移）对上号；没有请求在等的应答直接丢
#[derive(Default)]
pub struct CoverSync {
    inflight: Mutex<Option<InFlight>>,
    /// 连接没了之后不再发请求，直接失败
    closed: AtomicBool,
}

struct InFlight {
    pull: CoverPull,
    tx: tokio::sync::oneshot::Sender<CoverChunk>,
}

impl CoverSync {
    /// 会话循环调用：交回一段封面。返回它是不是某个在等请求的应答
    pub fn deliver(&self, chunk: CoverChunk) -> bool {
        let mut inflight = self.inflight.lock().unwrap();
        let Some(waiting) = inflight.as_mut() else {
            return false;
        };
        if waiting.pull.template_id != chunk.template_id || waiting.pull.offset != chunk.offset {
            return false;
        }
        let waiting = inflight.take().expect("checked above");
        let _ = waiting.tx.send(chunk);
        true
    }

    /// 连接断了：在等的请求立刻失败（不等超时），之后的请求也直接失败
    pub fn disconnect(&self) {
        self.closed.store(true, Ordering::Release);
        self.inflight.lock().unwrap().take();
    }

    fn forget(&self) {
        self.inflight.lock().unwrap().take();
    }

    async fn pull(&self, link: &Link, pull: CoverPull, deadline: tokio::time::Instant) -> Result<Vec<u8>, String> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        {
            let mut inflight = self.inflight.lock().unwrap();
            if self.closed.load(Ordering::Acquire) {
                return Err("控制通道断了".into());
            }
            if inflight.is_some() {
                return Err("上一段封面还没回来".into());
            }
            *inflight = Some(InFlight { pull: pull.clone(), tx });
        }
        let sent = match link {
            Link::Node(frames) => frames.send(NodeMessage::CoverPull(pull.clone())).is_ok(),
            Link::Controller(_) => false,
        };
        if !sent {
            self.disconnect();
            return Err("控制通道断了".into());
        }
        let limit = tokio::time::Instant::now()
            .checked_add(PULL_TIMEOUT)
            .expect("far future")
            .min(deadline);
        let chunk = match tokio::time::timeout_at(limit, rx).await {
            Ok(Ok(chunk)) => chunk,
            // 只有 [`CoverSync::disconnect`] 会丢开发送端
            Ok(Err(_)) => return Err("控制通道断了".into()),
            Err(_) => {
                self.forget();
                return Err("等控制面回封面数据超时".into());
            }
        };
        if let Some(error) = chunk.error {
            return Err(format!("控制面给不了封面：{error}"));
        }
        base64::engine::general_purpose::STANDARD
            .decode(chunk.data.as_bytes())
            .map_err(|_| "控制面回的封面数据编码不对".to_string())
    }
}

/// 节点：让本地的 `path` 与控制面的封面指纹 `cover` 一致。已经一致就什么都不做；
/// 否则分段拉取，整体校验 SHA-256 通过才原子落盘。拉不下来的返回原因，本地旧文件原样留着
pub async fn ensure(
    link: &Link,
    sync: &CoverSync,
    template_id: i64,
    path: &str,
    cover: &TemplateCover,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    ensure_in(Path::new(""), link, sync, template_id, path, cover, deadline).await
}

async fn ensure_in(
    root: &Path,
    link: &Link,
    sync: &CoverSync,
    template_id: i64,
    path: &str,
    cover: &TemplateCover,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    let target = root.join(path);
    if let Ok(bytes) = tokio::fs::read(&target).await
        && fingerprint(&bytes) == *cover
    {
        return Ok(());
    }
    if cover.len > MAX_TEMPLATE_COVER_BYTES as u64 {
        return Err(format!("封面太大（{} 字节）", cover.len));
    }
    let mut bytes = Vec::with_capacity(cover.len as usize);
    let mut offset = 0u64;
    while offset < cover.len {
        let len = u32::try_from((cover.len - offset).min(u64::from(COVER_PULL_CHUNK)))
            .unwrap_or(COVER_PULL_CHUNK);
        let part = sync
            .pull(
                link,
                CoverPull {
                    template_id,
                    offset,
                    len,
                },
                deadline,
            )
            .await?;
        if part.len() != len as usize {
            return Err(format!("控制面回了 {} 字节，要的是 {len} 字节", part.len()));
        }
        offset += u64::from(len);
        bytes.extend_from_slice(&part);
    }
    if fingerprint(&bytes) != *cover {
        return Err(format!(
            "拉下来的封面与控制面的指纹不符（{} 字节）",
            bytes.len()
        ));
    }
    write_file_atomically(&target, &bytes)
        .await
        .map_err(|e| format!("保存封面文件失败：{e}"))
}

/// 节点：清掉这个模板不再被引用的托管封面文件（换了扩展名、控制面上清掉了封面）。
/// `keep` 是本地模板行现在引用的那一份，传 `None` 两个扩展名都删
pub async fn prune(template_id: i64, keep: Option<&str>) {
    prune_in(Path::new(""), template_id, keep).await;
}

async fn prune_in(root: &Path, template_id: i64, keep: Option<&str>) {
    for ext in EXTENSIONS {
        let relative = relative_path(template_id, ext);
        if keep == Some(relative.as_str()) {
            continue;
        }
        let _ = tokio::fs::remove_file(root.join(&relative)).await;
    }
}

/// 节点：托管模板的本地行没了之后清掉它的封面文件。别的本地模板行还指着这个文件的（jpg 或 png）就留着。
/// 只给远端节点用：控制面的「本机」节点与控制面共用一个工作目录，那里的文件归控制面管
pub async fn release(pool: &ConnectionPool, template_id: i64) {
    let referenced: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM uploadstreamers WHERE cover_path IN (?, ?)",
    )
    .bind(relative_path(template_id, EXTENSIONS[0]))
    .bind(relative_path(template_id, EXTENSIONS[1]))
    .fetch_one(pool)
    .await
    // 数不出来就当还有人在用：宁可留一个没人引用的文件，不删别人正用着的
    .unwrap_or(1);
    if referenced == 0 {
        prune(template_id, None).await;
    }
}

/// 一轮补齐的时间预算用完的时刻
pub fn sync_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + SYNC_BUDGET
}

#[cfg(test)]
mod tests {
    use super::super::protocol::{self, ControllerMessage};
    use super::*;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    const ID: i64 = 7;

    fn cover(len: usize) -> TemplateCover {
        fingerprint(&vec![7u8; len])
    }

    /// 假控制面：`root` 是它的封面目录所在；每收到一段请求就从那里读文件应答，`refuse` 不为空时一律拒绝。
    /// 返回节点这头的连接、拉取状态，以及控制面收到的请求
    fn fake_controller(
        root: &Path,
        cover_path: Option<String>,
        refuse: Option<&'static str>,
    ) -> (Link, Arc<CoverSync>, mpsc::UnboundedReceiver<CoverPull>) {
        let (requests_tx, mut requests_rx) = mpsc::unbounded_channel::<NodeMessage>();
        let (seen_tx, seen_rx) = mpsc::unbounded_channel();
        let sync = Arc::new(CoverSync::default());
        let responder = Arc::downgrade(&sync);
        let root = root.to_path_buf();
        tokio::spawn(async move {
            while let Some(NodeMessage::CoverPull(pull)) = requests_rx.recv().await {
                let _ = seen_tx.send(pull.clone());
                let chunk = match refuse {
                    Some(error) => CoverChunk {
                        template_id: pull.template_id,
                        offset: pull.offset,
                        data: String::new(),
                        error: Some(error.to_string()),
                    },
                    None => read_chunk_in(&root, &pull, cover_path.as_deref()).await,
                };
                if let Some(sync) = responder.upgrade() {
                    sync.deliver(chunk);
                }
            }
        });
        (Link::Node(requests_tx), sync, seen_rx)
    }

    fn node_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(TEMPLATE_COVER_DIR)).unwrap();
        root
    }

    fn controller_root(bytes: &[u8], ext: &str) -> (tempfile::TempDir, String) {
        let root = tempfile::tempdir().unwrap();
        let path = relative_path(ID, ext);
        std::fs::create_dir_all(root.path().join(TEMPLATE_COVER_DIR)).unwrap();
        std::fs::write(root.path().join(&path), bytes).unwrap();
        (root, path)
    }

    async fn pulled(requests: &mut mpsc::UnboundedReceiver<CoverPull>) -> Vec<CoverPull> {
        let mut pulls = Vec::new();
        while let Ok(pull) = requests.try_recv() {
            pulls.push(pull);
        }
        pulls
    }

    #[test]
    fn only_the_fleet_convention_counts_as_a_managed_cover() {
        assert_eq!(
            managed_cover_path(ID, Some(" cover/fleet-tpl-7.jpg ")),
            Some("cover/fleet-tpl-7.jpg".into())
        );
        for other in [
            "",
            "@live",
            "cover/tpl-7.jpg",
            "cover/fleet-tpl-17.jpg",
            "cover/fleet-tpl-7.gif",
            "cover/fleet-tpl-7.jpg.part",
            "D:/pics/cover/fleet-tpl-7.jpg",
        ] {
            assert_eq!(managed_cover_path(ID, Some(other)), None, "{other}");
        }
        assert_eq!(managed_cover_path(ID, None), None);
    }

    #[test]
    fn template_cover_is_an_added_field_so_both_sides_can_be_old() {
        let old_wire = serde_json::json!({ "id": ID, "template_name": "t" });
        let template: DesiredTemplate = serde_json::from_value(old_wire.clone()).unwrap();
        assert_eq!(template.cover, None);
        let mut new_wire = old_wire.clone();
        new_wire["cover"] = serde_json::json!({ "sha256": "ab", "len": 3 });
        let template: DesiredTemplate = serde_json::from_value(new_wire).unwrap();
        assert_eq!(template.spec.template_name, "t");
        assert_eq!(template.cover.as_ref().map(|c| c.len), Some(3));
        assert!(serde_json::to_value(&DesiredTemplate { cover: None, ..template }).unwrap().get("cover").is_none());
    }

    #[tokio::test]
    async fn a_missing_cover_is_pulled_in_chunks_and_written_whole() {
        let node = node_root();
        let bytes: Vec<u8> = (0..2_500_000u32).map(|i| i.wrapping_mul(31) as u8).collect();
        let (controller, path) = controller_root(&bytes, "png");
        let (link, sync, mut requests) = fake_controller(controller.path(), Some(path.clone()), None);

        ensure_in(node.path(), &link, &sync, ID, &path, &fingerprint(&bytes), sync_deadline())
            .await
            .unwrap();
        assert_eq!(std::fs::read(node.path().join(&path)).unwrap(), bytes);
        let requests = pulled(&mut requests).await;
        assert_eq!(
            requests.iter().map(|pull| (pull.offset, pull.len)).collect::<Vec<_>>(),
            vec![
                (0, COVER_PULL_CHUNK),
                (u64::from(COVER_PULL_CHUNK), COVER_PULL_CHUNK),
                (2 * u64::from(COVER_PULL_CHUNK), 2_500_000 - 2 * COVER_PULL_CHUNK)
            ]
        );
    }

    #[tokio::test]
    async fn a_matching_cover_costs_no_request_and_a_stale_one_is_replaced() {
        let node = node_root();
        let (controller, path) = controller_root(b"new cover", "jpg");
        std::fs::write(node.path().join(&path), b"old cover").unwrap();
        let (link, sync, mut requests) = fake_controller(controller.path(), Some(path.clone()), None);
        let wanted = fingerprint(b"new cover");

        ensure_in(node.path(), &link, &sync, ID, &path, &wanted, sync_deadline())
            .await
            .unwrap();
        assert_eq!(pulled(&mut requests).await.len(), 1, "a stale cover is pulled again");
        assert_eq!(std::fs::read(node.path().join(&path)).unwrap(), b"new cover");

        ensure_in(node.path(), &link, &sync, ID, &path, &wanted, sync_deadline())
            .await
            .unwrap();
        assert!(pulled(&mut requests).await.is_empty(), "a matching cover is not pulled");
        assert_eq!(
            std::fs::read_dir(node.path().join(TEMPLATE_COVER_DIR)).unwrap().count(),
            1,
            "no temp file is left behind"
        );
    }

    #[tokio::test]
    async fn a_refused_or_corrupt_chunk_leaves_the_local_file_alone() {
        let node = node_root();
        let path = relative_path(ID, "jpg");
        std::fs::write(node.path().join(&path), b"old cover").unwrap();

        let (link, sync, _requests) = fake_controller(node.path(), None, Some("封面文件不在了"));
        let error = ensure_in(node.path(), &link, &sync, ID, &path, &cover(10), sync_deadline())
            .await
            .unwrap_err();
        assert!(error.contains("封面文件不在了"), "{error}");

        let (controller, path) = controller_root(b"something else", "jpg");
        let (link, sync, _requests) = fake_controller(controller.path(), Some(path.clone()), None);
        let error = ensure_in(node.path(), &link, &sync, ID, &path, &cover(10), sync_deadline())
            .await
            .unwrap_err();
        assert!(error.contains("指纹不符"), "{error}");
        assert_eq!(std::fs::read(node.path().join(&path)).unwrap(), b"old cover");
    }

    #[tokio::test]
    async fn a_controller_that_never_answers_fails_at_the_deadline() {
        let node = node_root();
        let (requests_tx, _never_read) = mpsc::unbounded_channel();
        let sync = CoverSync::default();
        let limit = Duration::from_millis(80);
        let error = ensure_in(
            node.path(),
            &Link::Node(requests_tx),
            &sync,
            ID,
            &relative_path(ID, "jpg"),
            &cover(10),
            tokio::time::Instant::now() + limit,
        )
        .await
        .unwrap_err();
        assert!(error.contains("超时"), "{error}");
        assert!(sync.inflight.lock().unwrap().is_none(), "the request is forgotten");
        assert!(!node.path().join(relative_path(ID, "jpg")).exists());
    }

    #[tokio::test]
    async fn a_closed_link_fails_right_away_and_a_dropped_connection_wakes_the_waiter() {
        let node = node_root();
        let path = relative_path(ID, "jpg");

        // 连接已经关了：不发请求，直接失败
        let (requests_tx, requests_rx) = mpsc::unbounded_channel();
        drop(requests_rx);
        let error = ensure_in(
            node.path(),
            &Link::Node(requests_tx),
            &CoverSync::default(),
            ID,
            &path,
            &cover(10),
            sync_deadline(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("断了"), "{error}");

        // 等应答的时候连接断了：不用等到超时
        let (requests_tx, _keep_open) = mpsc::unbounded_channel();
        let sync = Arc::new(CoverSync::default());
        let task = tokio::spawn({
            let (link, sync) = (Link::Node(requests_tx), Arc::clone(&sync));
            let node = node.path().to_path_buf();
            async move { ensure_in(&node, &link, &sync, ID, &path, &cover(10), sync_deadline()).await }
        });
        while sync.inflight.lock().unwrap().is_none() {
            assert!(!task.is_finished(), "the pull must be waiting for a reply");
            tokio::task::yield_now().await;
        }
        sync.disconnect();
        let error = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("disconnect must wake the waiter")
            .unwrap()
            .unwrap_err();
        assert!(error.contains("断了"), "{error}");
    }

    #[tokio::test]
    async fn late_or_unrelated_chunks_are_dropped() {
        let sync = CoverSync::default();
        let chunk = |template_id, offset| CoverChunk { template_id, offset, data: String::new(), error: None };
        assert!(!sync.deliver(chunk(ID, 0)), "nothing is waiting");
        let (tx, _rx) = tokio::sync::oneshot::channel();
        *sync.inflight.lock().unwrap() = Some(InFlight { pull: CoverPull { template_id: ID, offset: 4, len: 2 }, tx });
        assert!(!sync.deliver(chunk(ID + 1, 4)));
        assert!(!sync.deliver(chunk(ID, 0)));
        assert!(sync.inflight.lock().unwrap().is_some(), "a wrong chunk must not consume the waiting request");
        assert!(sync.deliver(chunk(ID, 4)));
        assert!(sync.inflight.lock().unwrap().is_none());
        sync.disconnect();
    }

    #[tokio::test]
    async fn the_controller_only_serves_ranges_inside_the_fleet_cover_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let path = relative_path(ID, "jpg");
        std::fs::create_dir_all(root.join(TEMPLATE_COVER_DIR)).unwrap();
        std::fs::write(root.join(&path), (0..3000u32).map(|i| i as u8).collect::<Vec<_>>()).unwrap();
        let pull = |offset, len| CoverPull { template_id: ID, offset, len };
        let decoded = |chunk: &CoverChunk| {
            base64::engine::general_purpose::STANDARD
                .decode(chunk.data.as_bytes())
                .unwrap()
        };

        let chunk = read_chunk_in(root, &pull(1000, 2000), Some(&path)).await;
        assert_eq!(chunk.error, None);
        assert_eq!(chunk.offset, 1000);
        assert_eq!(decoded(&chunk), (1000u32..3000).map(|i| i as u8).collect::<Vec<_>>());

        let chunk = read_chunk_in(root, &pull(1000, 1), Some("cover/tpl-7.jpg")).await;
        assert_eq!(chunk.error.as_deref(), Some("这个模板没有可拉取的封面"));
        let chunk = read_chunk_in(root, &pull(1000, 1), None).await;
        assert_eq!(chunk.error.as_deref(), Some("这个模板没有可拉取的封面"));
        let chunk = read_chunk_in(root, &pull(2000, 1001), Some(&path)).await;
        assert_eq!(chunk.error.as_deref(), Some("要的范围超出了封面文件"));
        let chunk = read_chunk_in(root, &pull(0, 0), Some(&path)).await;
        assert_eq!(chunk.error.as_deref(), Some("要的长度不对"));
        let chunk = read_chunk_in(root, &pull(0, COVER_PULL_CHUNK + 1), Some(&path)).await;
        assert_eq!(chunk.error.as_deref(), Some("要的长度不对"));
        let chunk = read_chunk_in(root, &pull(u64::MAX - 1, 4), Some(&path)).await;
        assert_eq!(chunk.error.as_deref(), Some("要的范围不对"));
        let chunk = read_chunk_in(root, &pull(0, 1), Some(&relative_path(ID, "png"))).await;
        assert_eq!(chunk.error.as_deref(), Some("控制面上的封面文件不在了"));
        assert!(chunk.data.is_empty(), "a refusal carries no data");
    }

    #[tokio::test]
    async fn annotate_skips_templates_without_a_file_on_the_controller() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(TEMPLATE_COVER_DIR)).unwrap();
        std::fs::write(root.join(relative_path(ID, "jpg")), b"cover bytes").unwrap();
        let spec = |cover_path: Option<&str>| DesiredTemplate {
            id: ID,
            spec: serde_json::from_value(serde_json::json!({ "template_name": "t", "cover_path": cover_path })).unwrap(),
            cover: None,
        };
        let mut templates = vec![
            spec(Some(&relative_path(ID, "jpg"))),
            spec(Some(&relative_path(ID, "png"))),
            spec(Some("cover/tpl-7.jpg")),
        ];
        annotate_in(root, &mut templates).await;
        assert_eq!(templates[0].cover, Some(fingerprint(b"cover bytes")));
        assert_eq!(templates[1].cover, None, "file missing on the controller");
        assert_eq!(templates[2].cover, None, "not a fleet-managed path");
    }

    #[tokio::test]
    async fn pruning_removes_every_variant_but_the_one_still_referenced() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(TEMPLATE_COVER_DIR)).unwrap();
        for ext in EXTENSIONS {
            std::fs::write(root.join(relative_path(ID, ext)), b"x").unwrap();
            std::fs::write(root.join(relative_path(ID + 1, ext)), b"x").unwrap();
        }
        prune_in(root, ID, Some(&relative_path(ID, "png"))).await;
        assert!(!root.join(relative_path(ID, "jpg")).exists());
        assert!(root.join(relative_path(ID, "png")).exists());
        prune_in(root, ID, None).await;
        assert!(!root.join(relative_path(ID, "png")).exists());
        assert!(root.join(relative_path(ID + 1, "png")).exists(), "other templates are untouched");
    }

    #[test]
    fn the_cover_frames_round_trip_through_the_wire_format() {
        let frame = serde_json::to_vec(&NodeMessage::CoverPull(CoverPull {
            template_id: ID,
            offset: 12,
            len: 3,
        }))
        .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&frame).unwrap(),
            serde_json::json!({ "type": "cover_pull", "template_id": ID, "offset": 12, "len": 3 })
        );
        assert!(matches!(
            protocol::decode::<NodeMessage>(&frame).unwrap(),
            NodeMessage::CoverPull(pull) if pull == CoverPull { template_id: ID, offset: 12, len: 3 }
        ));

        let frame = serde_json::to_vec(&ControllerMessage::CoverChunk(CoverChunk {
            template_id: ID,
            offset: 12,
            data: "AAEC".into(),
            error: None,
        }))
        .unwrap();
        let wire = serde_json::from_slice::<serde_json::Value>(&frame).unwrap();
        assert_eq!(wire["type"], "cover_chunk");
        assert!(wire.get("error").is_none(), "{wire}");
        assert!(matches!(
            protocol::decode::<ControllerMessage>(&frame).unwrap(),
            ControllerMessage::CoverChunk(chunk) if chunk.data == "AAEC" && chunk.error.is_none()
        ));

        // 控制面拒绝时没有 data 字段
        let refused = serde_json::to_vec(&serde_json::json!({
            "type": "cover_chunk", "template_id": ID, "offset": 0, "error": "gone"
        }))
        .unwrap();
        assert!(matches!(
            protocol::decode::<ControllerMessage>(&refused).unwrap(),
            ControllerMessage::CoverChunk(chunk) if chunk.data.is_empty() && chunk.error.as_deref() == Some("gone")
        ));
    }
}
