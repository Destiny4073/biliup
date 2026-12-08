-- Fleet 控制面模板同步：创作声明与二创授权
ALTER TABLE fleet_templates ADD COLUMN creation_statement INTEGER;
ALTER TABLE fleet_templates ADD COLUMN allow_recreate INTEGER;
