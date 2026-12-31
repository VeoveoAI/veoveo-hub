-- Only after the old sandbox is absent or stopped.
UPDATE hub.instance SET launch_id = gen_random_uuid()
WHERE deployment = $1 AND applying AND launch_id IS NULL
RETURNING launch_id AS "launch_id!"
