-- Reject the arrival write during admission in this disposable database.
-- Ordinary registration inserts and the initial instance remain permitted.
DO $fixture$
BEGIN
    CREATE FUNCTION hub.registration_fixture_refuse_served() RETURNS trigger
        LANGUAGE plpgsql AS $refuse$
        BEGIN
            RAISE EXCEPTION 'fixture refuses launch arrival';
        END;
        $refuse$;
    CREATE TRIGGER registration_fixture_refuse_served
        BEFORE UPDATE OF served_at ON hub.instance
        FOR EACH ROW EXECUTE FUNCTION hub.registration_fixture_refuse_served();
END;
$fixture$;
