# Scoped MCP tools and guarded results

[العربية](mcp-session.ar.md) · [Offline example](../examples/scoped_mcp.py)

Run `python -m examples.scoped_mcp` from the project root. The example uses a temporary pin file and in-memory callbacks. It prints a valid title, retires a proposal and discards a response whose title is numeric.

## Host responsibilities

1. Review tool definitions before pinning. Protect the pin file from server writes. Use a stable, host-configured `server` namespace for each server and authorization scope. Never put tokens in that name. A matching digest establishes continuity with a reviewed definition. It cannot guarantee tool behavior.
2. Create a `ToolSession(store_path)` per active context. Call `bind(server=..., principal=..., list_tools=..., call_tool=..., authorize=..., confirm=...)` with the authenticated principal and synchronous callbacks bound to that connection. Rebind on **every** credential, scope, connection or request-parameter change, even for the same user. Call `close()` on disconnect. Serialize dispatch and teardown in the host, including the final handoff to the transport.
3. Supply a fresh decoded `tools/list` result from `list_tools(cursor)`, starting with `None`. The adapter handles authentication, deadlines, subscriptions and strict JSON decoding, including duplicate keys and preserving numeric constraints. Use single-round requests only. Never supply results of multi-round retries. Return the original UTF-8 JSON result object as bytes or text from `call_tool(name, args)`, without the JSON-RPC envelope. Re-encoding a parsed dict can hide duplicate keys.
4. Save `offer = session.offer()` on the host and present only `offer.tools` to the model. Review `offer.report` privately. Only unchanged pinned tools are offered. Send observed method names to `session.handle_notification(method)`. A list-change event retires offers immediately. The next offer reloads all pages. **Invalidate before editing pins** and finish the edit before the next offer. Use `session.invalidate()` whenever freshness is uncertain.
5. Pass the saved offer and proposed tool name and arguments to `session.dispatch(offer, name, args)`. The host's `authorize(principal, name, args)` must check permissions, object ownership, argument shape and values. Return an `ActionGate` decision. A trusted `confirm` callback must return exactly `True` for confirmation, followed by a fresh policy check. The session does not enforce `inputSchema` automatically.
6. Treat `CatalogError` as unavailable and `ActionDenied` as a pre-call refusal. A `ResultError` means the action **may have happened**. Discard the response and reconcile its effects before considering another call. Never retry automatically or pass raw data on failure. For `ALLOW`, forward only `result.sanitized`. Route `WARN` to the host's review policy. Keep findings private. Output remains untrusted data.

## Freshness and records

Each page starts its own clock when received. The earliest deadline wins, capped by `max_ttl_ms` (60 seconds by default). Missing, zero or negative TTL on any page makes the entire offer single-use. The selected definition is rechecked against fresh pages and pins before policy evaluation and again after confirmation. No tool result is cached. Public and private pages stay within the binding. Mixing scopes or receiving a partial list fails the refresh. No stale fallback is used.

`session.audit_log()` returns detached copies of the last 64 lifecycle events, including pin counts and up to eight changed definition records per verification. Keep this history on the trusted host. It can span rebindings and contains tool names and digests. It omits arguments, responses and principals. Maintain separate application logs if you need a durable record of actions.

## Supported result profile

Only successful, complete results with a `content` array of text blocks (possibly empty) are accepted. Only block type, text and optional `structuredContent` reach the guard. It scans string keys and values separately. Metadata and extensions are dropped. Limits include 256 KiB of UTF-8 input, nesting depth 48, a 4,096-node budget including keys, bounded display paths and conservative number precision. Images, audio, resource blocks and incomplete results are rejected.

A pinned `outputSchema` requires `structuredContent`, even for a permitted JSON null. The host checks both original and sanitized data. An unsupported schema on a verified tool makes the whole offer unavailable. Supported schemas have an object root with implicit or explicit JSON Schema 2020-12 and may use boolean subschemas. Supported keywords include `title`, `description`, `type` (including unions), `enum`, `const`, `properties`, `required`, `additionalProperties`, `items`, numeric bounds, string length, and item and property counts. Other keywords including `$ref`, `pattern` and `oneOf` are rejected even in unused branches. No external schemas are fetched.

See the MCP specifications for [caching](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching) and [tool results](https://modelcontextprotocol.io/specification/2026-07-28/server/tools). This optional integration implements a restricted profile. Existing `ToolCatalog` integrations remain unchanged.
