# Scoped MCP tools and guarded results

[العربية](mcp-session.ar.md) · [Offline example](../examples/scoped_mcp.py)

Run `python -m examples.scoped_mcp` from the project root. The example uses a temporary pin file and in-memory callbacks. It prints a valid title, retires a proposal and discards a response whose title is numeric.

## Host responsibilities

1. Review tool definitions before pinning. Protect the pin file from server writes. Use a stable, host-configured `server` namespace for each server and authorization scope. Never put tokens in that name. A matching digest establishes continuity with a reviewed definition. It cannot guarantee tool behavior. Pinning and `offer()` verify continuity against approved digests; they do not run `guard_tool_definition` or rewrite `offer.tools` descriptions, which reach the model as original server definitions. Use `review_tool_definitions(tools)` for an explicit `DefinitionReview` (`approved`, `warnings`, `blocked`) before pinning. For CLI approval, add `--guard-content` to `--pin-defs` to refuse batches containing BLOCK definitions with exit code 4 before opening or creating the store; WARN definitions pin normally with a stderr note. Without `--guard-content`, default pinning behavior and exit codes are unchanged.
2. Create a `ToolSession(store_path)` per active context. Call `bind(server=..., principal=..., list_tools=..., call_tool=..., authorize=..., confirm=...)` with the authenticated principal and synchronous callbacks bound to that connection. Rebind on **every** credential, scope, connection or request-parameter change, even for the same user. Call `close()` on disconnect. Serialize dispatch and teardown in the host, including the final handoff to the transport.
3. Supply a fresh decoded `tools/list` result from `list_tools(cursor)`, starting with `None`. The adapter handles authentication, deadlines, subscriptions and strict JSON decoding, including duplicate keys and preserving numeric constraints. Use single-round requests only. Never supply results of multi-round retries. Return the original UTF-8 JSON result object as bytes or text from `call_tool(name, args)`, without the JSON-RPC envelope. Re-encoding a parsed dict can hide duplicate keys.
4. Save `offer = session.offer()` on the host and present only `offer.tools` to the model. Review `offer.report` privately. Only unchanged pinned tools are offered. Send observed method names to `session.handle_notification(method)`. A list-change event retires offers immediately. The next offer reloads all pages. **Invalidate before editing pins** and finish the edit before the next offer. Use `session.invalidate()` whenever freshness is uncertain.
5. Pass the saved offer and proposed tool name and arguments to `session.dispatch(offer, name, args)`. The host's `authorize(principal, name, args)` must check permissions, object ownership, argument shape and values. Return an `ActionGate` decision. A trusted `confirm` callback must return exactly `True` for confirmation, followed by a fresh policy check. The session does not enforce `inputSchema` automatically.
6. Treat `CatalogError` as unavailable and `ActionDenied` as a pre-call refusal. A `ResultError` means the action **may have happened**. Discard the response and reconcile its effects before considering another call. Never retry automatically or pass raw data on failure. For `ALLOW`, forward only `result.sanitized`. Route `WARN` to the host's review policy. Keep findings private. Output remains untrusted data.

## Subset pinning for restricted output schemas

`select_session_tools(tools)` is an opt-in helper for hosts using `ToolSession`'s restricted result profile. If any pinned, unchanged tool has an `outputSchema` outside the supported profile, `ToolSession.offer()` fails closed for the whole catalog (`CatalogError`). Filtering before pinning avoids letting one tool disable every sibling tool. `server_tools` holds the tools of all pages:

```python
from scripts.mcp_guard import review_tool_definitions, pin_tool_definitions
from scripts.mcp_session import select_session_tools

selection = select_session_tools(server_tools)          # detached tools + excluded reasons
review = review_tool_definitions(selection.tools)       # reads the wording, decides nothing
if review.blocked:                                      # approve nothing from this server
    raise ValueError(f"blocked tools: {[item['name'] for item in review.blocked]}")
report = pin_tool_definitions(selection.tools, store_path, server=scope, exact=True)
if report.changed:                                      # nothing was saved, what was approved before still counts
    raise ValueError(f"changed since the approval: {[item['name'] for item in report.changed]}")
```

A pin is an approval, so stop at `review.blocked`, and let a person read the tools in `review.warnings`. `exact=True` makes this batch the whole approval for the scope. Without it, a tool that an earlier batch pinned stays approved, even if it is excluded or blocked now, and its unsupported `outputSchema` can still make `offer()` fail. The report lists what lost its approval in `removed`. On the command line the same is `--pin-defs ... --guard-content --exact`.

Stop at `report.changed` too. When one definition differs from the approved one, the whole batch is refused: nothing is saved or removed, and every older approval stays in force. Let a person read the new definitions. To accept them, pin the batch without the changed tools, which ends their old approval, and then pin the whole batch, both times with `exact=True`.

`selection.tools` holds detached, individually compatible definitions (valid tool name and `inputSchema` object, bounded JSON, supported `outputSchema`). `selection.excluded` lists omitted names and a short `reason` (including duplicate names). Unpinned server tools appear in `offer.report.new` and are never included in `offer.tools`. Non-object entries or non-list inputs raise `ValueError`.

A session reads everything that the server lists, not only the pinned tools. It refuses the whole list when one definition has an invalid name, no `inputSchema`, the name of another tool or more than 64 levels, and when the list holds more than 1,024 tools or 2 MiB of JSON. The size counts as ASCII JSON, so an Arabic letter takes six characters. Leaving such a tool unpinned is not enough. `selection.list_problem` then says what is wrong, and is empty otherwise. `select_session_pages` leaves these tools out of what the session reads. It counts names, number and size over all pages together, because two pages can each be fine and still be too much for one catalog:

```python
from scripts.mcp_session import select_session_pages

list_tools = select_session_pages(fetch_page)           # fetch_page(cursor): your own request for one page
session.bind(server=scope, principal=user, list_tools=list_tools, call_tool=call_tool, authorize=authorize)
```

Make one `list_tools` for each session. Several threads can read lists at the same time. Ask for the next page with the `nextCursor` that `list_tools` returned, as a session does. It is the cursor of the server with a mark behind it, such as `~5f3a9c1e.7`, which says which list it belongs to. `fetch_page` gets it without the mark. A digest stands in the place of a cursor that is too long for a mark. You can ask for a page again.

`list_tools` remembers 256 pages, and forgets first what a list has left behind. Behind a forgotten cursor it counts names, number and size from zero, so the session can refuse that list. Behind a forgotten digest it raises `ValueError`. In both cases read the list again from its first page.

## Freshness and records

Each page starts its own clock when received. The earliest deadline wins, capped by `max_ttl_ms` (60 seconds by default). Missing, zero or negative TTL on any page makes the entire offer single-use. Most servers today omit `ttlMs` (or send `ttlMs: 0`), so a saved `offer` is retired after one dispatch and each uncached dispatch re-fetches and re-verifies the catalog (two `tools/list` requests per tool call: one for `offer()` and one during pre-dispatch revalidation). On uncached servers, call `offer = session.offer()` for each new proposal rather than reusing a previous `offer`. The selected definition is rechecked against fresh pages and pins before policy evaluation and again after confirmation. No tool result is cached. Public and private pages stay within the binding. Mixing scopes or receiving a partial list fails the refresh. No stale fallback is used.

`session.audit_log()` returns detached copies of the last 64 lifecycle events, including pin counts and up to eight changed definition records per verification. Keep this history on the trusted host. It can span rebindings and contains tool names and digests. It omits arguments, responses and principals. Maintain separate application logs if you need a durable record of actions.

## Supported result profile

Only successful, complete results with a `content` array of text blocks (possibly empty) are accepted. Only block type, text and optional `structuredContent` reach the guard. It scans string keys and values separately. In addition, string-array items (such as `observations` lists) and `content` text blocks are scanned together as one newline-joined text stream so instructions split across array elements do not evade pattern boundaries through JSON separators or field order. Extra stream findings are prefixed with `text-stream:`. Metadata and extensions are dropped from the model-facing projection, and model-facing output still uses the sanitized wrapper produced by the structured scan. Joining adjacent strings trades off a narrow false-positive surface on prose or security notes that place trigger words in neighboring list items, and cannot see reassembly across separate tool calls or turns. Limits include 256 KiB of UTF-8 input, nesting depth 48, a 4,096-node budget including keys, bounded display paths and conservative number precision. Images, audio, resource blocks and incomplete results are rejected.

A pinned `outputSchema` requires `structuredContent`, even for a permitted JSON null. The host checks both original and sanitized data. An unsupported schema on a verified tool makes the whole offer unavailable. Supported schemas have an object root with implicit or explicit JSON Schema 2020-12 and may use boolean subschemas. Supported keywords include `title`, `description`, `type` (including unions), `enum`, `const`, `properties`, `required`, `additionalProperties`, `items`, numeric bounds, string length, and item and property counts. Other keywords including `$ref`, `pattern` and `oneOf` are rejected even in unused branches. No external schemas are fetched.

See the MCP specifications for [caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching) and [tool results](https://modelcontextprotocol.io/specification/2026-07-28/server/tools). This optional integration implements a restricted profile. Existing `ToolCatalog` integrations remain unchanged.
