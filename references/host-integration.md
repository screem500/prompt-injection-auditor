# Host integration

How to connect these checks to the program that runs your agent. The guards read
words and can be passed by new wording. The checks on this page do not depend on
wording: the host decides whether a tool may run.

The code imports from `scripts.`, which works from a copy of the repository.
After `pip install`, import from `prompt_injection_auditor.` instead.

**بالعربية.** طريقة ربط هذه الفحوص بالبرنامج الذي يشغّل وكيلك. الحارسان يقرآن
الكلمات وقد تتجاوزهما صياغة جديدة. أما فحوص هذه الصفحة فلا تعتمد على الصياغة: يقرر
المضيف هل يُسمح للأداة بالعمل. تستورد الأمثلة من `scripts.` داخل نسخة المستودع،
وبعد التثبيت عبر pip استورد من `prompt_injection_auditor.`.

## Enforce permission before a tool runs

Use `ActionGate` in the host's tool dispatcher. Register the tool handlers in trusted application code and pass the principal from the authenticated session. The host's policy can allow, deny, or require confirmation. For confirmation, the gate checks the policy again before calling the tool. The policy, confirmation interface, and handler receive separate copies of the same argument snapshot.

```python
import json

from scripts.action_gate import ActionGate, Decision

draft = {"status": "draft"}


def authorize(principal, tool_id, args):
    if (principal == "editor-42" and tool_id == "drafts/set_status"
            and args == {"status": "ready"}):
        return Decision.CONFIRM
    return Decision.DENY


def confirm(principal, tool_id, args):
    print(json.dumps({"principal": principal, "tool": tool_id, "arguments": args}))
    return input("Approve this action? [y/N] ") == "y"


gate = ActionGate(
    {"drafts/set_status": lambda args: draft.update(status=args["status"])},
    authorize,
    confirm,
)

# Use the authenticated identity from your application here.
gate.dispatch("editor-42", "drafts/set_status", {"status": "ready"})
```

Route sensitive operations through the gate and keep the handler registry and approval UI under host control. The confirmation callback must show the exact arguments and return `True` only after approval for that call. The synchronous API raises `ActionDenied` before invoking a handler when an action is rejected. Keep resource-level permission checks in the backend that performs the action, especially when permissions can change concurrently.

**بالعربية.** ضع `ActionGate` في مسار استدعاء الأدوات داخل التطبيق. خذ هوية صاحب الطلب من الجلسة الموثوقة، وحدّد سياسة الإذن بحسب الأداة والوسائط، واعرض العملية نفسها للموافقة. تتحقق البوابة من الإذن مرة أخرى بعد الموافقة وقبل استدعاء الأداة.

## Run the MCP host example

Run `python -m examples.mcp_host` from the repository root. The [offline example](../examples/mcp_host.py) uses a temporary pin store and a note held in memory. It reads the note, asks whether to rename it, and then rejects a request from the old catalog generation and a request for a tool whose definition changed. Enter `y` to approve the demo rename or press Enter to decline.

The host pins reviewed definitions before reading the tool list. It saves the generation when it offers the tools and provides the authenticated principal at dispatch. The gate checks the same generation again after confirmation. The example runs synchronously in one thread. In a concurrent host, coordinate the final check and start of dispatch with catalog invalidation. Collect user confirmation outside that coordination boundary.

**بالعربية.** يشغّل الأمر مثالًا محليًا بلا اتصال. عند عرض الأدوات يحفظ المضيف جيل القائمة، ويتحقق من صلاحيته قبل التنفيذ وبعد موافقة المستخدم، ويرفض الأداة التي تغيّر تعريفها إلى أن تُراجَع.

## Refresh MCP tool pins when the catalog changes

```python
from scripts.mcp_catalog import ToolCatalog

catalog = ToolCatalog(list_tools_page, "pins.json", server="trusted-notes/editor")
catalog.refresh()
```

The host provides `list_tools_page(cursor)`, a synchronous callback for `tools/list`. Return the decoded result including `tools` and an optional `nextCursor`, with `None` as the initial input cursor. Use the same configured `server` scope when recording pins. Feed method names from that authenticated session to `catalog.handle_notification(method)` and call `catalog.invalidate()` on disconnect. The change notification triggers verification against the existing pins. Unknown or changed tools require review before becoming available, and missing tools are removed from the offered catalog.

Offer definitions from `catalog.snapshot().tools`. Before dispatching a proposal, check `catalog.is_current(snapshot.generation, tool_name)` and apply the host's action authorization. The host coordinates that final check with dispatch when it needs an atomic boundary. Handle `CatalogError` as an unavailable catalog. [MCP tools and list-change notifications](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#list-changed-notification)

**بالعربية.** اربط إشعار تغيّر قائمة MCP بجلسة العميل الموثوقة. يعيد `ToolCatalog` التحقق من البصمات المسجلة، ويعرض الأدوات المطابقة من الجيل الحالي للقائمة.

## Keep MCP tool offers and results in one authorization context

Run `python -m examples.scoped_mcp` for an [offline example](../examples/scoped_mcp.py). The optional [ToolSession integration](mcp-session.md) combines pin verification, per-page cache expiry, authorization and checks on text and structured results. It supports a limited output schema vocabulary. The host validates arguments and supplies authenticated callbacks. If a result is rejected, the tool may already have run. Never retry automatically.

**بالعربية.** يوضّح [دليل جلسة MCP](mcp-session.ar.md) كيف يُبطل المضيف قائمة الأدوات عند تغيّر الصلاحيات أو البصمات، وكيف يفحص النتائج قبل عرضها على النموذج. يميّز المثال بين منع الاستدعاء مسبقًا واستبعاد النتيجة بعد احتمال تنفيذ الأداة. تجنّب إعادة الاستدعاء تلقائيًا.
