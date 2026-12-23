# Cyber Simplified MCP and agent endpoints

Public connection docs for the read-only Cyber Simplified MCP server and A2A endpoint. Results are risk signals from public data, not proof or an accusation.

## MCP server

- Endpoint: https://getcybersimplified.com/mcp
- Transport: Streamable HTTP (JSON-RPC 2.0 over HTTP POST, JSON responses). GET returns 405.
- Protocol versions: 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05
- Registry name: `com.getcybersimplified/cyber-simplified` in the Official MCP Registry: https://registry.modelcontextprotocol.io/v0/servers?search=getcybersimplified
- Listed on Glama: https://glama.ai/mcp/connectors/com.getcybersimplified/cyber-simplified
- Server manifest: [../server.json](../server.json) (same as https://getcybersimplified.com/server.json)
- Docs: https://getcybersimplified.com/developers/#mcp

Client config for remote Streamable HTTP servers:

```json
{"mcpServers":{"cyber-simplified":{"url":"https://getcybersimplified.com/mcp"}}}
```

Public tools need no key. Tools whose names start with `v1_` use your own API key in the `Authorization: Bearer` header.

## A2A endpoint

- Endpoint: https://getcybersimplified.com/a2a (JSON-RPC 2.0, method `message/send`)
- Agent card: https://getcybersimplified.com/.well-known/agent-card.json
- Read-only and stateless: each `message/send` returns the completed task directly.

## Example prompts

Send each prompt as the text of a `message/send` request. The skill can also be chosen with `params.metadata.skillId`.

| Skill | Example prompt |
|---|---|
| bulk-ioc-triage | Triage these indicators: 1.1.1.1, example.com and CVE-2025-54309 |
| pre-kev-radar | Show the top Pre-KEV CVEs most likely to be added to CISA KEV |
| domain-composite-signals | Check the composite risk signals for github.com |
| vendor-risk-momentum | Show recent KEV momentum for the vendor CrushFTP |
| crypto-entity-correlation | Inspect public risk signals for the Ethereum address 0x000000000000000000000000000000000000dEaD |

Example request:

```bash
curl -s https://getcybersimplified.com/a2a -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"role":"user","messageId":"m1","kind":"message","parts":[{"kind":"text","text":"Check the composite risk signals for github.com"}]}}}'
```

## Other discovery files

- https://getcybersimplified.com/llms.txt
- https://getcybersimplified.com/skill.md
- https://getcybersimplified.com/.well-known/mcp/server-card.json
- https://getcybersimplified.com/openapi.json
