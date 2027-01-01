-- 后处理步骤 `rm_review`（过审后删除）：分段进入 `pending_delete` 后，除了引用释放与
-- `delete_after` 到期外，还须等对应 B 站稿件确认过审公开（或已确认无 BV 回执）才清理。
-- review_wait：0 = 普通推迟删除（默认），1 = 额外等待审核确认。
ALTER TABLE segments ADD COLUMN review_wait INTEGER NOT NULL DEFAULT 0;
