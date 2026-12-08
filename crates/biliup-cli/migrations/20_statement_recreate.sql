-- 投稿模板补齐投稿页的两项能力：
-- creation_statement 是「创作声明」的 id（-1 无需标注 / 1 含AI生成 / 2 含虚构演绎 / 3 含营销信息 / 4 个人观点），
-- allow_recreate 是「允许二创」开关（1 允许 / 0 不允许，B 站接口里对应 recreate = -1 / 1）。
ALTER TABLE uploadstreamers ADD COLUMN creation_statement INTEGER;
ALTER TABLE uploadstreamers ADD COLUMN allow_recreate INTEGER;
