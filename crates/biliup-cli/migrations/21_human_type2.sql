-- 新版一级分区（投稿页的 human_type2）。单独开一列，不改动存量模板的 tid / tid_v2。
ALTER TABLE uploadstreamers ADD COLUMN human_type2 INTEGER;
