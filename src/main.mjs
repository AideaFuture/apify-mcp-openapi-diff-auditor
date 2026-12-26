/**
 * Zero-dependency Apify Actor & MCP entrypoint for `apify-mcp-openapi-diff-auditor`.
 *
 * Uses native Node.js `fetch` directly against Apify REST API v2:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key` header)
 *
 * Also supports `APIFY_INPUT` inline JSON env var fallback and `--local` CLI execution.
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { safeFetchSpec, DEFAULT_FETCH_TIMEOUT_MS, DEFAULT_MAX_SPEC_BYTES } from "./ssrf-guard.mjs";
import { parseSpecText, normalizeOpenApiSpec } from "./yaml-json-parser.mjs";
import { auditOpenApiSpec } from "./openapi-auditor.mjs";
import { diffOpenApiSpecs } from "./openapi-diff.mjs";

export const AUDIT_EVENT_NAME = "openapi-spec-audited";
export const DIFF_EVENT_NAME = "openapi-spec-diffed";

export const DEFAULT_LOCAL_INPUT = Object.freeze({
  specUrl: "https://petstore3.swagger.io/api/v3/openapi.json",
  timeoutMs: DEFAULT_FETCH_TIMEOUT_MS,
  maxSpecBytes: DEFAULT_MAX_SPEC_BYTES,
  resolveInternalRefs: true,
  maxFindings: 40,
  includeMarkdownSummary: true,
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (env.APIFY_INPUT) {
        return JSON.parse(env.APIFY_INPUT);
      }
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset item (HTTP ${res.status})`);
    },

    async charge({ eventName = AUDIT_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) {
        throw new Error(`PPE charge failed (HTTP ${res.status})`);
      }
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

function buildMarkdownSummary(result) {
  const lines = [
    `# ${result.title} (\`${result.apiVersion}\`) — Grade **${result.grade}** (${result.qualityScore}/100)`,
    `- Spec: \`${result.specVersion}\` | Endpoints: ${result.stats.endpointCount} | Ops: ${result.stats.operationCount} | Auth Schemes: ${result.stats.securitySchemeCount}`,
    `- Findings: ${result.findingsSummary.high} high, ${result.findingsSummary.medium} medium, ${result.findingsSummary.low} low`,
  ];
  if (result.diff) {
    lines.push(
      `- Diff (\`${result.diff.baselineVersion}\` → \`${result.diff.currentVersion}\`): **${result.diff.breakingCount} breaking**, ${result.diff.nonBreakingCount} non-breaking → SemVer **\`${result.diff.semverRecommendation}\`**`,
    );
    for (const bc of result.diff.breakingChanges.slice(0, 8)) {
      lines.push(`  - [BREAKING] \`${bc.code}\` @ \`${bc.target}\`: ${bc.message}`);
    }
  }
  if (result.findings.length > 0) {
    lines.push("", "## Top Audit Findings");
    for (const f of result.findings.slice(0, 10)) {
      lines.push(`- **[${f.severity.toUpperCase()}]** \`${f.ruleId}\` @ \`${f.target}\`: ${f.message}`);
    }
  }
  return lines.join("\n");
}

async function loadSpec({ content, url, label }, opts) {
  if (typeof content === "string" && content.trim().length > 0) {
    const { doc, format } = parseSpecText(content);
    const spec = normalizeOpenApiSpec(doc, { resolveRefs: opts.resolveInternalRefs });
    return { spec, source: "inline", format };
  }
  if (typeof url === "string" && url.trim().length > 0) {
    const fetched = await safeFetchSpec(url, {
      fetchImpl: opts.fetchImpl,
      timeoutMs: opts.timeoutMs,
      maxBytes: opts.maxSpecBytes,
      allowLoopbackForTest: opts.allowLoopbackForTest,
      skipDnsLookup: opts.skipDnsLookup,
      lookupImpl: opts.lookupImpl,
    });
    if (!fetched.ok) {
      const err = new Error(`Failed to fetch ${label} spec: HTTP ${fetched.status}`);
      err.code = "HTTP_ERROR";
      throw err;
    }
    const { doc, format } = parseSpecText(fetched.text);
    const spec = normalizeOpenApiSpec(doc, { resolveRefs: opts.resolveInternalRefs });
    return { spec, source: fetched.url, format };
  }
  return null;
}

export async function runOpenApiAuditor(rawInput, deps = {}) {
  const input = {
    specUrl: typeof rawInput?.specUrl === "string" ? rawInput.specUrl.trim() : "",
    specContent: typeof rawInput?.specContent === "string" ? rawInput.specContent : "",
    baselineSpecUrl: typeof rawInput?.baselineSpecUrl === "string" ? rawInput.baselineSpecUrl.trim() : "",
    baselineSpecContent: typeof rawInput?.baselineSpecContent === "string" ? rawInput.baselineSpecContent : "",
    timeoutMs: Math.max(1000, Math.min(25_000, Number(rawInput?.timeoutMs) || DEFAULT_FETCH_TIMEOUT_MS)),
    maxSpecBytes: Math.max(16_384, Math.min(5_000_000, Number(rawInput?.maxSpecBytes) || DEFAULT_MAX_SPEC_BYTES)),
    resolveInternalRefs: rawInput?.resolveInternalRefs !== false,
    maxFindings: Math.max(5, Math.min(100, Number(rawInput?.maxFindings) || 40)),
    includeMarkdownSummary: rawInput?.includeMarkdownSummary !== false,
  };

  if (!input.specContent.trim() && !input.specUrl) {
    throw new Error("Provide either 'specUrl' or 'specContent' in input");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const loadOpts = {
    fetchImpl: deps.fetchImpl,
    timeoutMs: input.timeoutMs,
    maxSpecBytes: input.maxSpecBytes,
    resolveInternalRefs: input.resolveInternalRefs,
    allowLoopbackForTest: deps.allowLoopbackForTest,
    skipDnsLookup: deps.skipDnsLookup,
    lookupImpl: deps.lookupImpl,
  };

  const chargedEvents = [];
  let limitReached = false;

  let currentLoaded;
  try {
    currentLoaded = await loadSpec(
      { content: input.specContent, url: input.specUrl, label: "current" },
      loadOpts,
    );
  } catch (err) {
    const errorItem = {
      status: "error",
      source: input.specContent.trim() ? "inline" : input.specUrl,
      errorCode: err?.code || "ERROR",
      errorMessage: err?.message || String(err),
    };
    await pushData(errorItem);
    // Honest billing: never charge on SSRF-blocked, HTTP, or parse errors.
    return { result: errorItem, chargedEvents, limitReached };
  }

  const audit = auditOpenApiSpec(currentLoaded.spec, { maxFindings: input.maxFindings });
  const result = {
    status: "ok",
    source: currentLoaded.source,
    format: currentLoaded.format,
    ...audit,
    diff: null,
    summary: "",
  };

  const auditCharge = await charge({ eventName: AUDIT_EVENT_NAME, count: 1 });
  chargedEvents.push(AUDIT_EVENT_NAME);
  if (auditCharge?.eventChargeLimitReached) {
    limitReached = true;
  }

  const wantsBaseline = Boolean(input.baselineSpecContent.trim() || input.baselineSpecUrl);
  if (wantsBaseline && !limitReached) {
    try {
      const baseLoaded = await loadSpec(
        { content: input.baselineSpecContent, url: input.baselineSpecUrl, label: "baseline" },
        loadOpts,
      );
      if (baseLoaded) {
        result.diff = diffOpenApiSpecs(baseLoaded.spec, currentLoaded.spec, { maxItems: input.maxFindings });
        const diffCharge = await charge({ eventName: DIFF_EVENT_NAME, count: 1 });
        chargedEvents.push(DIFF_EVENT_NAME);
        if (diffCharge?.eventChargeLimitReached) {
          limitReached = true;
        }
      }
    } catch (err) {
      result.diffError = {
        source: input.baselineSpecContent.trim() ? "inline" : input.baselineSpecUrl,
        errorCode: err?.code || "ERROR",
        errorMessage: err?.message || String(err),
      };
    }
  }

  result.summary = result.diff
    ? `${result.title} (${result.apiVersion}) scored ${result.qualityScore}/100 (${result.grade}); ${result.findingsSummary.total} findings. ${result.diff.summary}`
    : `${result.title} (${result.apiVersion}) scored ${result.qualityScore}/100 (${result.grade}); ${result.findingsSummary.high} high, ${result.findingsSummary.medium} medium, ${result.findingsSummary.low} low findings.`;

  if (input.includeMarkdownSummary) {
    result.tokenOptimizedMarkdown = buildMarkdownSummary(result);
  }

  await pushData(result);
  return { result, chargedEvents, limitReached };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const { result, chargedEvents } = await runOpenApiAuditor(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(`[local] status=${result.status} events=${chargedEvents.join(",") || "none"}`);
    if (result.status !== "ok") process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const { result, chargedEvents, limitReached } = await runOpenApiAuditor(input, {
    pushData: (item) => client.pushData(item),
    charge: (ev) => client.charge(ev),
  });
  console.log(
    `[done] status=${result.status} score=${result.qualityScore ?? "n/a"} events=${chargedEvents.join(",") || "none"} limitReached=${limitReached}`,
  );
  if (result.status !== "ok") process.exitCode = 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
