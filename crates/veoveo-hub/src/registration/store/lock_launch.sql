-- A request admitted by a previous launch must not replace the current client.
SELECT deployment
FROM hub.instance
WHERE deployment = $1 AND launch_id = $2
FOR UPDATE
