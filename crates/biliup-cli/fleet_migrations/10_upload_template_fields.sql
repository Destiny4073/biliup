-- 投稿模板对齐新版 B 站投稿页：创作声明由 creation_statement_id 表达，转载仍用 copyright = 2；
-- 新版分区 human_type2 与旧版 tid 同时可选。
ALTER TABLE fleet_templates ADD COLUMN creation_statement_id INTEGER;
ALTER TABLE fleet_templates ADD COLUMN human_type2 INTEGER;
