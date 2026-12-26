# MCP OpenAPI / Swagger Breaking-Change Diff & Security Auditor

**Zero-browser · Zero-dependency · Sub-second · Pay-Per-Event (`$0.01`/audit, `$0.01`/diff)**

An Apify Store Actor & MCP-ready tool that parses **OpenAPI 3.0 / 3.1** and **Swagger 2.0** specifications (JSON or YAML, remote URL or inline content), runs **14 engineering-grade API security, reliability, schema & pagination checks** (0–100 score), and optionally executes a **breaking-change diff** against a baseline spec with an automatic **SemVer recommendation (`major` / `minor` / `patch`)**.

> 零浏览器、零外部 npm 依赖、秒级冷启动的 Apify Store **Pay-Per-Event + MCP** 工具。支持拉取任意公开 OpenAPI 3.0/3.1 或 Swagger 2.0（JSON/YAML）规范 URL 或直接传入文本，完成 **14 项 API 安全/鉴权/分页/Schema 质量体检（0–100 评分）** 与 **版本间 Breaking-Change 差分审计**，自动给出 `major` / `minor` / `patch` 语义化版本建议。

---

## Why Use This Actor?

- **Built for AI coding agents & CI/CD**: Compact JSON + `tokenOptimizedMarkdown` output fits cleanly inside Claude Code, Cursor, Devin, and GitHub PR comments.
- **Near-zero cold start & cost**: Pure Node.js 20/22 ESM with zero Chromium overhead and zero runtime npm dependencies.
- **Hardened SSRF guard**: Blocks private/RFC 1918/loopback/cloud-metadata IPs, DNS rebinding, non-HTTP(S) schemes, embedded credentials, and unsafe redirects.
- **Honest Pay-Per-Event billing**: SSRF-blocked, HTTP 4xx/5xx, or unparseable specs are **never** charged.

## Pricing (Pay-Per-Event)

| Event Name | Price (USD) | Trigger |
| --- | ---: | --- |
| `actor-start` | `$0.001` | Once per run |
| `openapi-spec-audited` | `$0.010` | Successfully parsed & audited current spec (14 rules) |
| `openapi-spec-diffed` | `$0.010` | Optional baseline spec diff completed cleanly |

## 14 Automated Audit Rules

| Rule ID | Severity | Check |
| --- | --- | --- |
| `SEC_NO_SECURITY_SCHEMES` | high | Missing `components.securitySchemes` / `securityDefinitions` |
| `SEC_UNAUTHENTICATED_OPERATIONS` | high | Write ops (`POST`/`PUT`/`PATCH`/`DELETE`) lacking effective security |
| `SEC_INSECURE_HTTP_SERVER` | high | Plaintext `http://` non-local server URLs |
| `SEC_WILDCARD_OR_WEAK_AUTH` | medium | Query-string API keys or HTTP Basic auth |
| `SEC_MISSING_RATE_LIMIT_HEADERS` | medium | No `429` or `RateLimit`/`X-RateLimit`/`Retry-After` headers documented |
| `REL_MISSING_ERROR_RESPONSES` | medium | Missing `4xx` or `5xx` error responses |
| `REL_UNPAGINATED_ARRAY_RESPONSE` | medium | `GET` returning top-level JSON array without pagination params |
| `SCH_PATH_PARAM_MISMATCH` | high/medium | `{param}` template mismatch or missing `required: true` |
| `SCH_MISSING_OPERATION_ID` | low | Missing `operationId` (hurts SDK gen & MCP tool naming) |
| `SCH_DUPLICATE_OPERATION_ID` | high | Duplicate `operationId` across operations |
| `SCH_MISSING_SCHEMA_TYPE` | medium | Untyped schema with no type/properties/items/enum/composition |
| `SCH_WILDCARD_ADDITIONAL_PROPERTIES` | low | Unconstrained `additionalProperties: true` with no properties |
| `DOC_MISSING_SUMMARY_OR_DESCRIPTION` | low | Operation missing both `summary` and `description` |
| `DOC_DEPRECATED_WITHOUT_GUIDANCE` | low | Deprecated operation/parameter missing migration guidance |

## Breaking-Change Diff Checks

- **Breaking (`major`)**: `ENDPOINT_REMOVED`, `METHOD_REMOVED`, `PARAM_REQUIRED_ADDED`, `PARAM_BECAME_REQUIRED`, `PARAM_REMOVED`, `PARAM_TYPE_CHANGED`, `PARAM_ENUM_NARROWED`, `REQUEST_BODY_BECAME_REQUIRED`, `REQUEST_PROP_REQUIRED_ADDED`, `REQUEST_PROP_BECAME_REQUIRED`, `REQUEST_PROP_REMOVED`, `REQUEST_PROP_TYPE_CHANGED`, `REQUEST_ENUM_NARROWED`, `REQUEST_CONTENT_TYPE_REMOVED`, `RESPONSE_STATUS_REMOVED`, `RESPONSE_PROP_REMOVED`, `RESPONSE_PROP_TYPE_CHANGED`, `RESPONSE_CONTENT_TYPE_REMOVED`, `SECURITY_TIGHTENED`.
- **Non-Breaking (`minor`)**: `ENDPOINT_ADDED`, `METHOD_ADDED`, `PARAM_OPTIONAL_ADDED`, `PARAM_BECAME_OPTIONAL`, `REQUEST_PROP_OPTIONAL_ADDED`, `REQUEST_PROP_BECAME_OPTIONAL`, `RESPONSE_STATUS_ADDED`, `RESPONSE_PROP_ADDED`, `ENUM_EXPANDED`, `OPERATION_DEPRECATED`, `SECURITY_RELAXED` (flagged for security review).

## Input Example

```json
{
  "specUrl": "https://petstore3.swagger.io/api/v3/openapi.json",
  "baselineSpecContent": "openapi: 3.0.3\ninfo:\n  title: Orders\n  version: 1.0.0\n...",
  "resolveInternalRefs": true,
  "maxFindings": 40,
  "includeMarkdownSummary": true
}
```

## MCP Configuration (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "openapi-diff-auditor": {
      "url": "https://mcp.apify.com/?actors=AideaFuture/apify-mcp-openapi-diff-auditor"
    }
  }
}
```

## Local CLI & Tests

```bash
npm run check
npm test
node src/main.mjs --local --input='{"specContent":"{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"Demo\",\"version\":\"1.0.0\"},\"paths\":{}}"}'
```

## License

MIT © 2026 AideaFuture
