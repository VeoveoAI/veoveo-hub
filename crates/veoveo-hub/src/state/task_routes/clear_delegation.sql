-- A child Task recorded after its parent stopped running acts for no caller.
UPDATE hub.task_route SET delegated_caller = NULL WHERE id = $1 AND tenant = $2
