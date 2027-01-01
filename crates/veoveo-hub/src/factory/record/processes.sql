-- veoveo: unbounded (one instance or every instance in the Factory workspace)
SELECT deployment, launch_id, served_at
FROM hub.instance
WHERE $1::uuid IS NULL OR deployment = $1
