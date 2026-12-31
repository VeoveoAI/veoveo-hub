UPDATE hub.instance
SET served_at = NULL
WHERE deployment = $1 AND served_at = $2
