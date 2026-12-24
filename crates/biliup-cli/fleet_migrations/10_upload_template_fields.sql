-- 投稿模板对齐新版 B 站投稿页：创作声明由 creation_statement_id 表达，转载仍用 copyright = 2；
-- 新版分区 human_type2 与旧版 tid 同时可选；参与话题与话题对应的活动 ID；加入合集与免打扰推送。
ALTER TABLE fleet_templates ADD COLUMN creation_statement_id INTEGER;
ALTER TABLE fleet_templates ADD COLUMN human_type2 INTEGER;
ALTER TABLE fleet_templates ADD COLUMN topic_id INTEGER;
ALTER TABLE fleet_templates ADD COLUMN topic_name TEXT;
ALTER TABLE fleet_templates ADD COLUMN mission_id INTEGER;
ALTER TABLE fleet_templates ADD COLUMN season_id INTEGER;
ALTER TABLE fleet_templates ADD COLUMN season_name TEXT;
ALTER TABLE fleet_templates ADD COLUMN no_disturbance INTEGER;
