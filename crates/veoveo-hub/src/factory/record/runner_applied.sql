-- The own tree of the branch and the tracked branch's revision that a runner last applied.
SELECT CASE WHEN NOT applying THEN own_tree END AS own_tree, linked_revision
FROM hub.instance
WHERE deployment = $1 AND link IS NOT NULL
