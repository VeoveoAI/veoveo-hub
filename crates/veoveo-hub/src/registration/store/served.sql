-- If the gateway has not acknowledged the start, save the authenticated
-- arrival until the applied program and content commit together.
UPDATE hub.instance
SET served_at = CASE WHEN NOT applying THEN clock_timestamp() END,
    early_registration_at = CASE WHEN applying THEN clock_timestamp() END
WHERE deployment = $1 AND launch_id = $2
  AND EXISTS (SELECT 1 FROM hub.registration WHERE deployment = $1 AND client_id = $3)
