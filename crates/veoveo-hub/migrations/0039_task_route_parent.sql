-- A child Task, one another server's call created, names the Task that call came from,
-- so cancelling that Task through the Hub cancels the child too. The parent is kept by
-- its server, deployment and the identifier its server issued, not by its route, so a
-- parent whose route retention removed first leaves the link as it was.
ALTER TABLE hub.task_route
    ADD COLUMN parent_server text CHECK (parent_server <> ''),
    ADD COLUMN parent_deployment uuid,
    ADD COLUMN parent_task text CHECK (octet_length(parent_task) BETWEEN 1 AND 512),
    ADD CONSTRAINT task_route_parent_whole CHECK (
        (parent_server IS NULL) = (parent_deployment IS NULL)
        AND (parent_server IS NULL) = (parent_task IS NULL)
    );

CREATE INDEX task_route_parent ON hub.task_route (parent_server, parent_deployment, parent_task)
    WHERE parent_server IS NOT NULL;

COMMENT ON COLUMN hub.task_route.parent_server IS
    'The server of the Task a child Task''s creating call came from; NULL for a Task a '
    'caller''s own call or an inline call created.';
COMMENT ON COLUMN hub.task_route.parent_deployment IS
    'The deployment of the Task a child Task''s creating call came from.';
COMMENT ON COLUMN hub.task_route.parent_task IS
    'The identifier its server issued for the Task a child Task''s creating call came from.';
COMMENT ON COLUMN hub.task_route.delegated_caller IS
    'The caller a Task of a server with declared uses acts for while it runs: for a child '
    'Task, with the servers its creating call came through and the deadline of its route, '
    'at most seven days. NULL for every other route, and for a child recorded after its '
    'parent stopped running. It goes with its route.';
