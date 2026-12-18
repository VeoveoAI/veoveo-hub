-- The retained client IDs of this actor's sign-ins, without any session identifiers.
SELECT DISTINCT oauth_client_id
FROM hub.refresh_family
WHERE tenant = $1 AND principal_id = $2 AND protected_resource = $3 AND authorization_server = $4
ORDER BY oauth_client_id
LIMIT 101
