-- 切片产物文件名用的序号落库：同场次内按创建顺序从 1 开始，只在创建时分配、之后不变。
-- 之前用 COUNT(*) 实时算，删掉较早的切片后后面切片的序号会前移，重导出时文件名
-- 会与其它切片仍在使用的产物撞名（清理时按前缀删除会连带删掉别人的产物）。
-- 已有的行按原来的算法（同场次内 id 不大于它的切片数）补上序号。
ALTER TABLE clips ADD COLUMN file_seq INTEGER;
UPDATE clips
SET file_seq = (
    SELECT COUNT(*)
    FROM clips AS earlier
    WHERE earlier.session_id = clips.session_id AND earlier.id <= clips.id
);
