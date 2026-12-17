# Console Audit Readers

## Standards And Protocols

| Boundary | Supported profile |
|---|---|
| HTTP, RFC 9110 | Profile-scoped authenticated JSON reads, POST view admission and streaming JSON Lines export; responses use `no-store` |
| Server-Sent Events | Partition-filtered notifications and `Last-Event-ID` recovery through sealed block sequences |
| PostgreSQL 19 through core's `AuditStore` | Parameterized SQL filtering and keyset pagination, partition-scoped change streams on the `audit` channel, exact-record access receipts |
| Veoveo audit envelope | Owner-declared classes and targets, closed record summaries, queries and export framing; reads admit every class stored in `audit.detail_type` |

`/admin/{profile}/console/audit` provides partitions, views, records, summary, stream
and export routes. The audit scope is checked on the acting principal. Its tenant
selects a tenant partition, while installation reads also require an administrator
or auditor role. Requests recheck token expiry, session validity and JWT revocation.
The browser's navigation hint never authorizes a request.

The installation can additionally bind one exact MCP App URI in
`VEOVEO_AUDIT_VIEWER_APP`. After admitting a linked tool of that App from a
signed-in administrator or auditor, the Hub signs the App URI in the direct
forwarded request context. Only the App's currently routed platform deployment
at a trusted native endpoint may carry it. Factory branches and runners are
outside this authority. The first server token exchange carries the proof back
to the Hub. The proof adds no scope to the user's Computer or browser family.

Partitions, views and paged records can admit that browser proof. They recheck
the source user's Computer profile and browser-client binding, direct acting
principal, current App resource admission, and the registered deployment,
alongside the existing session, revocation and partition checks. The signed
context is required on the immediate exchange. Summaries, live streams and
exports still require `audit:read`. A direct API caller with that scope uses
the existing authorization rules.

Opening a view commits one `audit.view` record and returns its ID with a fifteen-minute
lifetime. Pages, daily summaries and the event stream reference that record. Store
checks its actor, selected partition, class and age in SQL. A missing or
expired receipt returns 410. The receipt is an identifier, not a credential, and
does not replace current authorization. Stream reconnects reuse the receipt.

Pages, streams and exports read through `HubState::audit_reader`, whose registry
joins the Hub's own vocabulary with every class stored in `audit.detail_type`, so
records a registered server appended through its own login decode. The reader is built
for each request, because servers declare classes while the Hub runs. Record
targets decode only when the Hub registers their kind; a server's records name core
targets, such as a resource by its URI.

Record filters run before SQL pagination. Record UUIDs order pages; cursors include
that order and the selected partition. Summaries read the grouped daily view.

The stream subscribes to the partition's record and block changes before reading its
checkpoint. Record changes invalidate the view immediately. Sealed block sequences
advance the reconnect cursor in commit order. Reconnect recovery reads only that
partition's blocks, with sixteen blocks per page and at most 64 pages per recovery.
Retention gaps reset the browser queries. Events carry invalidations and checkpoints;
the browser obtains rows from the authorized page endpoint. Catalog changes, token
expiry and the fifteen-minute connection limit close the stream. Each connection
holds a shared Console stream slot, limited to three per principal and sixteen total.

Export commits an `audit.export` marker and waits up to ten seconds for sealing. Store then
captures the partition checkpoint and retention anchor in one transaction. The
download reads that retained interval in block commit order and applies content
filters in SQL. Its page cursor, page size and display order do not truncate or order
the export. A deletion from the frozen interval aborts the body. Session expiry,
catalog changes and a ten-minute deadline also abort it. The typed completion footer
distinguishes a finished download from a partial body. Exports share the stream slots.
