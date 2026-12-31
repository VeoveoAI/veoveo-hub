-- A static deployment can have several successive sandbox launches. A
-- withdrawn instance admits no registration until its previous process stops.
ALTER TABLE hub.instance
    ADD COLUMN launch_id uuid DEFAULT gen_random_uuid(),
    ADD COLUMN applying boolean NOT NULL DEFAULT false,
    ADD COLUMN early_registration_at timestamptz,
    ADD CONSTRAINT instance_launch_coherent CHECK (
        (NOT applying OR served_at IS NULL)
        AND (applying OR early_registration_at IS NULL)
        AND (launch_id IS NOT NULL OR served_at IS NULL)
    );

DROP TRIGGER instance_served_change ON hub.instance;
CREATE TRIGGER instance_served_change
    AFTER UPDATE OF served_at ON hub.instance
    FOR EACH ROW
    WHEN (OLD.served_at IS DISTINCT FROM NEW.served_at)
    EXECUTE FUNCTION kernel.notify_change('deployment');
