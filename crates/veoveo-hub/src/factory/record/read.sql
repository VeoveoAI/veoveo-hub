SELECT revision, launch_id, served_at, failed_stage, failed_message, warning,
    ungranted_providers, link, linked_repository, tracked_branch, tracked_branch_name,
    linked_revision
FROM hub.instance
WHERE deployment = $1
