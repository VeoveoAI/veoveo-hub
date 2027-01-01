-- veoveo: unbounded (one launch per instance in the Factory workspace)
-- veoveo: scan (workspace inventory and reconciliation compare every deployment with one complete sandbox listing)
SELECT deployment, launch_id, served_at
FROM hub.instance
ORDER BY deployment
