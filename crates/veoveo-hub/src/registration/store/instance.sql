SELECT deployment, database, launch_id AS "launch_id!"
FROM hub.instance
WHERE token_digest = $1 AND launch_id IS NOT NULL
