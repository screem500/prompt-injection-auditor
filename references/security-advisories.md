# Security advisory index · فهرس التنبيهات الأمنية

Checked all 24 identifiers on 2026-12-20 against the [published CVE List](https://github.com/CVEProject/cvelistV5/tree/7082ec399cc07e01b2d0b7ce57458decfe27a806). Each row links to a public advisory, maintainer notice or CVE record. Consult the linked record for affected versions and current severity.

طابقنا المعرّفات الـ24 مع قائمة CVE المنشورة في 20 ديسمبر 2026. يربط الجدول كل معرّف بالتنبيه أو إشعار الصيانة أو السجل العام. راجع المصدر لمعرفة الإصدارات المتأثرة ودرجة الخطورة الحالية.

| CVE | Source · المصدر |
| --- | --- |
| CVE-2020-10735 | [Python](https://github.com/python/cpython/issues/95778) |
| CVE-2021-25743 | [Kubernetes](https://github.com/kubernetes/kubernetes/issues/101695) |
| CVE-2024-33899 | [CVE record](https://www.cve.org/CVERecord?id=CVE-2024-33899) |
| CVE-2024-52005 | [git/git](https://github.com/git/git/security/advisories/GHSA-7jjc-gg6m-3329) |
| CVE-2025-3248 | [Langflow](https://www.vulncheck.com/advisories/langflow-unauthenticated-rce) |
| CVE-2025-32711 | [Microsoft](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-32711) |
| CVE-2025-54136 | [cursor/cursor](https://github.com/cursor/cursor/security/advisories/GHSA-24mc-g4xr-4395) |
| CVE-2025-59528 | [FlowiseAI/Flowise](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-3gcm-f6qx-ff7p) |
| CVE-2025-59532 | [openai/codex](https://github.com/openai/codex/security/advisories/GHSA-w5fx-fh39-j5rw) |
| CVE-2025-59536 | [anthropics/claude-code](https://github.com/anthropics/claude-code/security/advisories/GHSA-4fgq-fpq9-mr3g) |
| CVE-2025-61260 | [OpenAI](https://www.cve.org/CVERecord?id=CVE-2025-61260) |
| CVE-2025-6514 | [mcp-remote](https://research.jfrog.com/vulnerabilities/mcp-remote-command-injection-rce-jfsa-2025-001290844/) |
| CVE-2025-68664 | [langchain-ai/langchain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm) |
| CVE-2025-68665 | [langchain-ai/langchainjs](https://github.com/langchain-ai/langchainjs/security/advisories/GHSA-r399-636x-v7f6) |
| CVE-2026-12957 | [aws/language-servers](https://github.com/aws/language-servers/security/advisories/GHSA-xhcr-j4j9-3gh7) |
| CVE-2026-12958 | [aws/language-servers](https://github.com/aws/language-servers/security/advisories/GHSA-6v3r-4p5c-mrp5) |
| CVE-2026-21852 | [anthropics/claude-code](https://github.com/anthropics/claude-code/security/advisories/GHSA-jh7p-qr78-84p7) |
| CVE-2026-2256 | [MS-Agent](https://www.kb.cert.org/vuls/id/431821) |
| CVE-2026-22708 | [cursor/cursor](https://github.com/cursor/cursor/security/advisories/GHSA-82wg-qcm4-fp2w) |
| CVE-2026-28363 | [openclaw/openclaw](https://github.com/openclaw/openclaw/security/advisories/GHSA-3c6h-g97w-fg78) |
| CVE-2026-33017 | [langflow-ai/langflow](https://github.com/langflow-ai/langflow/security/advisories/GHSA-vwmf-pq79-vjvx) |
| CVE-2026-40933 | [FlowiseAI/Flowise](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-c9gw-hvqq-f33r) |
| CVE-2026-50548 | [cursor/cursor](https://github.com/cursor/cursor/security/advisories/GHSA-3p48-7v9f-v5cw) |
| CVE-2026-50549 | [cursor/cursor](https://github.com/cursor/cursor/security/advisories/GHSA-3v8f-48vw-3mjx) |

## Related records · سجلات مترابطة

- Flowise published two separate advisories. The PI-MCP example references CVE-2026-40933. The historical incident review cites CVE-2025-59528.
- The AWS advisories distinguish command execution (CVE-2026-12957) from file writes (CVE-2026-12958).
- The LangChain Python and JavaScript records concern separate implementations. The two Langflow records and the two Cursor DuneSlide records each describe distinct issues.

تخصّ ثغرتا Flowise مشكلتين منفصلتين. يستند مثال PI-MCP إلى تنبيه 2026، ويشير سجل الحوادث إلى تنبيه 2025. تفصل تنبيهات AWS بين تنفيذ الأوامر والكتابة إلى الملفات. يخصّ سجلا LangChain بيئتَي بايثون وجافاسكربت، ويصف كل معرّف ضمن زوجَي Langflow وCursor مشكلة مستقلة.
