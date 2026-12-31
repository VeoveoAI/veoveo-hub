-- Readers observe one complete binding, including a registration that arrived
-- while OpenShell was acknowledging the launch. An unchanged runner keeps its signal.
UPDATE hub.instance
SET revision = $2, linked_revision = $3, own_tree = $4,
    served_at = CASE WHEN applying THEN early_registration_at ELSE served_at END,
    early_registration_at = NULL, applying = false, failed_stage = NULL, failed_message = NULL
WHERE deployment = $1 AND launch_id IS NOT NULL
    AND (($5::uuid IS NULL AND NOT applying) OR ($5 = launch_id AND applying))
