-- 投稿模板对齐新版 B 站投稿页：创作声明由 creation_statement_id 表达，转载仍用 copyright = 2；
-- 添加水印、允许二创、在个人空间-投稿中隐藏；
-- 新版分区 human_type2 与旧版 tid 同时可选；参与话题与话题对应的活动 ID；加入合集与免打扰推送；
-- 固定定时发布（相对直播场次开播日期的天/时/分，及 UTC 分钟偏移时区）。
ALTER TABLE uploadstreamers ADD COLUMN creation_statement_id INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN watermark INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN recreate INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN space_hidden INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN human_type2 INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN topic_id INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN topic_name TEXT;
ALTER TABLE uploadstreamers ADD COLUMN mission_id INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN season_id INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN season_name TEXT;
ALTER TABLE uploadstreamers ADD COLUMN no_disturbance INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN schedule_day INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN schedule_hour INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN schedule_minute INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN schedule_utc_offset INTEGER;
