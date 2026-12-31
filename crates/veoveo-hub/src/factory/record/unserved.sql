-- The Hub restarts or creates the instance's sandbox, which ends what its server served.
UPDATE hub.instance
SET served_at = NULL, early_registration_at = NULL, launch_id = NULL, applying = true
WHERE deployment = $1
