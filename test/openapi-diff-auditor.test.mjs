import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseSpecText, parseYaml, resolveInternalRefs, normalizeOpenApiSpec } from "../src/yaml-json-parser.mjs";
import { auditOpenApiSpec } from "../src/openapi-auditor.mjs";
import { diffOpenApiSpecs } from "../src/openapi-diff.mjs";
import { assertSafeUrl, safeFetchSpec, SsrfError } from "../src/ssrf-guard.mjs";
import {
  runOpenApiAuditor,
  createApifyRestClient,
  AUDIT_EVENT_NAME,
  DIFF_EVENT_NAME,
} from "../src/main.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

const CLEAN_OAS31 = {
  openapi: "3.1.0",
  info: { title: "Clean Billing API", version: "2.0.0" },
  servers: [{ url: "https://api.example.com/v2" }],
  security: [{ bearerAuth: [] }],
  components: {
    securitySchemes: {
      bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" },
    },
    schemas: {
      Invoice: {
        type: "object",
        required: ["id", "amount"],
        properties: {
          id: { type: "string" },
          amount: { type: "integer" },
        },
      },
      PaginatedInvoices: {
        type: "object",
        properties: {
          data: { type: "array", items: { $ref: "#/components/schemas/Invoice" } },
          nextCursor: { type: "string" },
        },
      },
    },
  },
  paths: {
    "/invoices": {
      get: {
        operationId: "listInvoices",
        summary: "List invoices with cursor pagination",
        parameters: [
          { name: "limit", in: "query", required: false, schema: { type: "integer" } },
          { name: "cursor", in: "query", required: false, schema: { type: "string" } },
        ],
        responses: {
          "200": {
            description: "OK",
            headers: { "X-RateLimit-Remaining": { schema: { type: "integer" } } },
            content: { "application/json": { schema: { $ref: "#/components/schemas/PaginatedInvoices" } } },
          },
          "400": { description: "Bad Request" },
          "429": { description: "Rate limited" },
          "500": { description: "Internal error" },
        },
      },
      post: {
        operationId: "createInvoice",
        summary: "Create invoice",
        requestBody: {
          required: true,
          content: { "application/json": { schema: { $ref: "#/components/schemas/Invoice" } } },
        },
        responses: {
          "201": {
            description: "Created",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Invoice" } } },
          },
          "400": { description: "Bad request" },
          "500": { description: "Server error" },
        },
      },
    },
    "/invoices/{invoiceId}": {
      get: {
        operationId: "getInvoice",
        summary: "Fetch single invoice",
        parameters: [{ name: "invoiceId", in: "path", required: true, schema: { type: "string" } }],
        responses: {
          "200": {
            description: "OK",
            content: { "application/json": { schema: { $ref: "#/components/schemas/Invoice" } } },
          },
          "404": { description: "Not found" },
          "500": { description: "Server error" },
        },
      },
    },
  },
};

test("1. Parses OpenAPI 3.0 YAML with comments, quoted keys, flow styles, block scalars & anchors", () => {
  const yaml = `
---
openapi: "3.0.3"
info:
  title: 'Acme''s Orders API' # inline comment
  version: 1.2.0
  description: |
    Line one # not a comment
    Line two
servers:
  - url: https://api.acme.dev/v1
components:
  securitySchemes:
    bearer: &auth_scheme
      type: http
      scheme: bearer
  schemas:
    Order:
      type: object
      required: [id, status]
      properties:
        id: { type: string }
        status: { type: string, enum: ["open", "paid"] }
paths:
  "/orders/{id}":
    get:
      operationId: getOrder
      summary: Fetch an order
      security: [{ bearer: [] }]
      parameters:
        - name: id
          in: path
          required: true
          schema: { type: string }
      responses:
        "200":
          description: OK
          content:
            application/json:
              schema:
                $ref: "#/components/schemas/Order"
        "404": { description: Not found }
        "500": { description: Error }
`;
  const { doc, format } = parseSpecText(yaml);
  assert.equal(format, "yaml");
  assert.equal(doc.openapi, "3.0.3");
  assert.equal(doc.info.title, "Acme's Orders API");
  assert.match(doc.info.description, /Line one # not a comment\nLine two/);
  assert.deepEqual(doc.components.schemas.Order.required, ["id", "status"]);
  assert.deepEqual(doc.components.schemas.Order.properties.status.enum, ["open", "paid"]);
  const spec = normalizeOpenApiSpec(doc);
  assert.equal(spec.operations.length, 1);
  assert.equal(spec.operations[0].responses["200"].content["application/json"].type, "object");
});

test("2. Resolves YAML anchors, aliases, merge keys, and folded block scalars", () => {
  const y = `
defaults: &defs
  retries: 3
  enabled: true
summary: >-
  First line
  second line
service:
  <<: *defs
  name: worker
`;
  const out = parseYaml(y);
  assert.equal(out.service.retries, 3);
  assert.equal(out.service.enabled, true);
  assert.equal(out.service.name, "worker");
  assert.equal(out.summary, "First line second line");
});

test("3. Rejects malformed JSON, missing openapi/swagger field, and YAML tabs", () => {
  assert.throws(() => parseSpecText("{bad json"), /Invalid JSON/);
  assert.throws(() => parseYaml("a:\n\tb: 1"), /Tabs are not supported/);
  assert.throws(() => normalizeOpenApiSpec({ title: "no version" }), /missing 'openapi'/i);
  assert.throws(() => normalizeOpenApiSpec({ openapi: "2.5.0" }), /Unsupported OpenAPI version/);
});

test("4. Internal $ref resolver handles nested pointers, RFC 6901 escapes, and circular refs safely", () => {
  const doc = {
    components: {
      schemas: {
        "Node/Item": {
          type: "object",
          properties: {
            next: { $ref: "#/components/schemas/Node~1Item" },
            label: { type: "string" },
          },
        },
      },
    },
    paths: {
      "/nodes": {
        get: {
          responses: {
            "200": {
              content: {
                "application/json": { schema: { $ref: "#/components/schemas/Node~1Item" } },
              },
            },
          },
        },
      },
    },
  };
  const resolved = resolveInternalRefs(doc);
  const schema = resolved.paths["/nodes"].get.responses["200"].content["application/json"].schema;
  assert.equal(schema.type, "object");
  assert.equal(schema.properties.next._circular, true);
});

test("5. Audits a clean OpenAPI 3.1 spec with Grade A+ (100/100)", () => {
  const spec = normalizeOpenApiSpec(CLEAN_OAS31);
  const audit = auditOpenApiSpec(spec);
  assert.equal(audit.qualityScore, 100);
  assert.equal(audit.grade, "A+");
  assert.equal(audit.findingsSummary.total, 0);
  assert.equal(audit.stats.endpointCount, 2);
  assert.equal(audit.stats.operationCount, 3);
  assert.equal(audit.stats.securitySchemeCount, 1);
});

test("6. Detects missing auth schemes, unauthenticated writes, plaintext HTTP, and missing rate limits", () => {
  const bad = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "Bad API", version: "0.1.0" },
    servers: [{ url: "http://api.insecure.example.com" }],
    paths: {
      "/items": {
        post: {
          operationId: "createItem",
          summary: "Create",
          responses: { "200": { description: "OK" } },
        },
      },
    },
  });
  const audit = auditOpenApiSpec(bad);
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("SEC_NO_SECURITY_SCHEMES"));
  assert.ok(ids.has("SEC_UNAUTHENTICATED_OPERATIONS"));
  assert.ok(ids.has("SEC_INSECURE_HTTP_SERVER"));
  assert.ok(ids.has("SEC_MISSING_RATE_LIMIT_HEADERS"));
  assert.ok(ids.has("REL_MISSING_ERROR_RESPONSES"));
  assert.ok(audit.qualityScore < 65);
});

test("7. Detects query API key, Basic auth, unpaginated GET array, and path param mismatch", () => {
  const spec = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "Flawed API", version: "1.0.0" },
    servers: [{ url: "http://localhost:8080" }], // localhost allowed!
    components: {
      securitySchemes: {
        qKey: { type: "apiKey", in: "query", name: "api_key" },
        legacyBasic: { type: "http", scheme: "basic" },
      },
    },
    paths: {
      "/users/{userId}": {
        get: {
          parameters: [{ name: "wrongId", in: "path", required: true, schema: { type: "string" } }],
          responses: {
            "200": {
              description: "List",
              content: { "application/json": { schema: { type: "array", items: { type: "object" } } } },
            },
            "400": { description: "Bad" },
            "500": { description: "Err" },
          },
        },
      },
      "/legacy": {
        get: {
          deprecated: true,
          parameters: [{ name: "oldFlag", in: "query", deprecated: true, schema: {} }],
          responses: {
            "200": {
              description: "OK",
              content: { "application/json": { schema: { type: "object", additionalProperties: true } } },
            },
            "429": { description: "Too many" },
            "500": { description: "Err" },
          },
        },
      },
    },
  });
  const audit = auditOpenApiSpec(spec);
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(!ids.has("SEC_INSECURE_HTTP_SERVER"), "localhost http should not be flagged");
  assert.ok(ids.has("SEC_WILDCARD_OR_WEAK_AUTH"));
  assert.ok(ids.has("REL_UNPAGINATED_ARRAY_RESPONSE"));
  assert.ok(ids.has("SCH_PATH_PARAM_MISMATCH"));
  assert.ok(ids.has("SCH_MISSING_OPERATION_ID"));
  assert.ok(ids.has("SCH_MISSING_SCHEMA_TYPE"));
  assert.ok(ids.has("SCH_WILDCARD_ADDITIONAL_PROPERTIES"));
  assert.ok(ids.has("DOC_MISSING_SUMMARY_OR_DESCRIPTION"));
  assert.ok(ids.has("DOC_DEPRECATED_WITHOUT_GUIDANCE"));
});

test("8. Detects duplicate operationId and path param missing explicit required: true", () => {
  const spec = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "Dup", version: "1.0.0" },
    servers: [{ url: "https://api.example.com" }],
    components: { securitySchemes: { jwt: { type: "http", scheme: "bearer" } } },
    paths: {
      "/a/{id}": {
        get: {
          operationId: "dupId",
          summary: "A",
          parameters: [{ name: "id", in: "path", schema: { type: "string" } }],
          responses: { "200": { description: "OK" }, "429": { description: "RL" }, "500": { description: "Err" } },
        },
      },
      "/b": {
        get: {
          operationId: "dupId",
          summary: "B",
          responses: { "200": { description: "OK" }, "400": { description: "Bad" }, "500": { description: "Err" } },
        },
      },
    },
  });
  const audit = auditOpenApiSpec(spec);
  const ids = new Set(audit.findings.map((f) => f.ruleId));
  assert.ok(ids.has("SCH_DUPLICATE_OPERATION_ID"));
  assert.ok(ids.has("SCH_PATH_PARAM_MISMATCH"));
});

test("9. Diff detects removed endpoint, removed method, required param added, and optional->required", () => {
  const base = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "T", version: "1.0.0" },
    paths: {
      "/old": { get: { responses: { "200": { description: "ok" } } } },
      "/users": {
        get: {
          parameters: [{ name: "filter", in: "query", required: false, schema: { type: "string", enum: ["a", "b"] } }],
          responses: { "200": { description: "ok" }, "404": { description: "nf" } },
        },
        delete: { responses: { "204": { description: "del" } } },
      },
    },
  });
  const cur = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "T", version: "2.0.0" },
    paths: {
      "/users": {
        get: {
          parameters: [
            { name: "filter", in: "query", required: true, schema: { type: "string", enum: ["a"] } },
            { name: "tenantId", in: "header", required: true, schema: { type: "string" } },
          ],
          responses: { "200": { description: "ok" } },
        },
      },
    },
  });
  const diff = diffOpenApiSpecs(base, cur);
  const codes = new Set(diff.breakingChanges.map((c) => c.code));
  assert.equal(diff.semverRecommendation, "major");
  assert.ok(codes.has("ENDPOINT_REMOVED"));
  assert.ok(codes.has("METHOD_REMOVED"));
  assert.ok(codes.has("PARAM_BECAME_REQUIRED"));
  assert.ok(codes.has("PARAM_ENUM_NARROWED"));
  assert.ok(codes.has("PARAM_REQUIRED_ADDED"));
  assert.ok(codes.has("RESPONSE_STATUS_REMOVED"));
});

test("10. Diff detects request/response schema breaking changes and security tightening", () => {
  const base = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "Pay", version: "1.0.0" },
    paths: {
      "/charge": {
        post: {
          requestBody: {
            required: false,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: { amount: { type: "number" } },
                },
              },
            },
          },
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: { id: { type: "string" }, fee: { type: "number" } },
                  },
                },
              },
            },
          },
        },
      },
    },
  });
  const cur = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "Pay", version: "2.0.0" },
    security: [{ oauth2: ["write"] }],
    paths: {
      "/charge": {
        post: {
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["currency"],
                  properties: { amount: { type: "integer" }, currency: { type: "string" } },
                },
              },
            },
          },
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: {
                    type: "object",
                    properties: { id: { type: "integer" } },
                  },
                },
              },
            },
          },
        },
      },
    },
  });
  const diff = diffOpenApiSpecs(base, cur);
  const codes = new Set(diff.breakingChanges.map((c) => c.code));
  assert.ok(codes.has("SECURITY_TIGHTENED"));
  assert.ok(codes.has("REQUEST_BODY_BECAME_REQUIRED"));
  assert.ok(codes.has("REQUEST_PROP_TYPE_CHANGED"));
  assert.ok(codes.has("REQUEST_PROP_REQUIRED_ADDED"));
  assert.ok(codes.has("RESPONSE_PROP_REMOVED"));
  assert.ok(codes.has("RESPONSE_PROP_TYPE_CHANGED"));
});

test("11. Diff recommends minor for purely additive changes and patch for identical specs", () => {
  const base = normalizeOpenApiSpec(CLEAN_OAS31);
  const sameDiff = diffOpenApiSpecs(base, base);
  assert.equal(sameDiff.semverRecommendation, "patch");
  assert.equal(sameDiff.breakingCount, 0);
  assert.equal(sameDiff.nonBreakingCount, 0);

  const extended = structuredClone(CLEAN_OAS31);
  extended.info.version = "2.1.0";
  extended.paths["/health"] = {
    get: { operationId: "healthCheck", summary: "Health", responses: { "200": { description: "OK" } } },
  };
  extended.paths["/invoices"].get.parameters.push({
    name: "status",
    in: "query",
    required: false,
    schema: { type: "string" },
  });
  const minorDiff = diffOpenApiSpecs(base, normalizeOpenApiSpec(extended));
  assert.equal(minorDiff.semverRecommendation, "minor");
  assert.equal(minorDiff.hasBreakingChanges, false);
  assert.ok(minorDiff.nonBreakingCount >= 2);
});

test("12. Cross-version diff works cleanly between Swagger 2.0 baseline and OpenAPI 3.0 current", () => {
  const swagger2 = normalizeOpenApiSpec({
    swagger: "2.0",
    info: { title: "Pets", version: "1.0.0" },
    schemes: ["http"],
    host: "pets.example.com",
    basePath: "/v1",
    securityDefinitions: { apiKey: { type: "apiKey", in: "header", name: "X-API-Key" } },
    paths: {
      "/pets": {
        post: {
          parameters: [{ name: "body", in: "body", required: true, schema: { $ref: "#/definitions/Pet" } }],
          responses: { "200": { description: "OK", schema: { $ref: "#/definitions/Pet" } } },
        },
      },
    },
    definitions: {
      Pet: { type: "object", properties: { name: { type: "string" }, tag: { type: "string" } } },
    },
  });
  const oas3 = normalizeOpenApiSpec({
    openapi: "3.0.3",
    info: { title: "Pets", version: "2.0.0" },
    servers: [{ url: "https://pets.example.com/v2" }],
    paths: {
      "/pets": {
        post: {
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { type: "object", properties: { name: { type: "string" }, tag: { type: "string" } } },
              },
            },
          },
          responses: {
            "200": {
              content: {
                "application/json": {
                  schema: { type: "object", properties: { name: { type: "string" } } },
                },
              },
            },
          },
        },
      },
    },
  });
  const audit2 = auditOpenApiSpec(swagger2);
  assert.ok(audit2.findings.some((f) => f.ruleId === "SEC_INSECURE_HTTP_SERVER"));
  const diff = diffOpenApiSpecs(swagger2, oas3);
  assert.equal(diff.semverRecommendation, "major");
  assert.ok(diff.breakingChanges.some((c) => c.code === "RESPONSE_PROP_REMOVED"));
});

test("13. SSRF guard blocks loopback, RFC 1918, cloud metadata, file://, credentials, and DNS rebind", async () => {
  await assert.rejects(() => assertSafeUrl("http://127.0.0.1/spec.json"), (e) => e instanceof SsrfError && e.code === "SSRF_BLOCKED");
  await assert.rejects(() => assertSafeUrl("http://169.254.169.254/latest/meta-data/"), (e) => e.code === "SSRF_BLOCKED");
  await assert.rejects(() => assertSafeUrl("http://10.0.0.5/openapi.yaml"), (e) => e.code === "SSRF_BLOCKED");
  await assert.rejects(() => assertSafeUrl("http://[::1]/openapi.json"), (e) => e.code === "SSRF_BLOCKED");
  await assert.rejects(() => assertSafeUrl("file:///etc/passwd"), (e) => e.code === "BLOCKED_SCHEME");
  await assert.rejects(() => assertSafeUrl("https://user:pass@example.com/spec.json"), (e) => e.code === "BLOCKED_CREDENTIALS");
  await assert.rejects(
    () =>
      assertSafeUrl("https://rebind.example.com/spec.json", {
        lookupImpl: async () => [{ address: "192.168.1.10" }],
      }),
    (e) => e.code === "SSRF_BLOCKED",
  );
});

test("14. safeFetchSpec blocks redirects targeting private metadata IP and oversized specs", async () => {
  await assert.rejects(
    () =>
      safeFetchSpec("https://public.example.com/openapi.json", {
        skipDnsLookup: true,
        fetchImpl: async () =>
          new Response("", { status: 302, headers: { location: "http://169.254.169.254/secret" } }),
      }),
    (e) => e.code === "SSRF_BLOCKED",
  );

  await assert.rejects(
    () =>
      safeFetchSpec("https://public.example.com/huge.json", {
        skipDnsLookup: true,
        maxBytes: 128,
        fetchImpl: async () => new Response("x".repeat(512), { status: 200 }),
      }),
    (e) => e.code === "SPEC_TOO_LARGE",
  );
});

test("15. Fetches & audits a live local loopback OpenAPI YAML server when allowLoopbackForTest is true", async () => {
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "application/yaml" });
    res.end(`
openapi: 3.0.3
info:
  title: Local Test API
  version: 1.0.0
servers:
  - url: https://api.localtest.dev
components:
  securitySchemes:
    bearerAuth: { type: http, scheme: bearer }
paths:
  /ping:
    get:
      operationId: ping
      summary: Ping endpoint
      responses:
        "200": { description: Pong }
        "429": { description: Rate limited }
        "500": { description: Error }
`);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  try {
    const out = await runOpenApiAuditor(
      { specUrl: `http://127.0.0.1:${port}/openapi.yaml` },
      { allowLoopbackForTest: true },
    );
    assert.equal(out.result.status, "ok");
    assert.equal(out.result.format, "yaml");
    assert.equal(out.result.qualityScore, 100);
    assert.deepEqual(out.chargedEvents, [AUDIT_EVENT_NAME]);
    assert.match(out.result.tokenOptimizedMarkdown, /Local Test API/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("16. Honest PPE billing: audit+diff charges both events, SSRF/invalid charges zero, limit stops diff", async () => {
  const charges = [];
  const pushed = [];
  const baseStr = JSON.stringify(CLEAN_OAS31);
  const curObj = structuredClone(CLEAN_OAS31);
  curObj.info.version = "3.0.0";
  delete curObj.paths["/invoices/{invoiceId}"];

  const ok = await runOpenApiAuditor(
    { specContent: JSON.stringify(curObj), baselineSpecContent: baseStr },
    {
      pushData: async (item) => pushed.push(item),
      charge: async (ev) => {
        charges.push(ev.eventName);
        return { eventChargeLimitReached: false };
      },
    },
  );
  assert.deepEqual(charges, [AUDIT_EVENT_NAME, DIFF_EVENT_NAME]);
  assert.equal(ok.result.diff.semverRecommendation, "major");
  assert.equal(pushed.length, 1);

  // SSRF blocked -> zero charges
  const blockedCharges = [];
  const blocked = await runOpenApiAuditor(
    { specUrl: "http://169.254.169.254/openapi.json" },
    { charge: async (ev) => blockedCharges.push(ev.eventName) },
  );
  assert.equal(blocked.result.status, "error");
  assert.equal(blocked.result.errorCode, "SSRF_BLOCKED");
  assert.equal(blockedCharges.length, 0);

  // Charge limit reached after audit -> skips diff cleanly
  const limitedCharges = [];
  const limited = await runOpenApiAuditor(
    { specContent: JSON.stringify(curObj), baselineSpecContent: baseStr },
    {
      charge: async (ev) => {
        limitedCharges.push(ev.eventName);
        return { eventChargeLimitReached: true };
      },
    },
  );
  assert.deepEqual(limitedCharges, [AUDIT_EVENT_NAME]);
  assert.equal(limited.limitReached, true);
  assert.equal(limited.result.diff, null);
});

test("17. Apify REST client supports APIFY_INPUT fallback and sends Bearer + idempotency-key on charge", async () => {
  const calls = [];
  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.test",
      APIFY_TOKEN: "tok_secret",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs1",
      APIFY_DEFAULT_DATASET_ID: "ds1",
      APIFY_ACTOR_RUN_ID: "run1",
      APIFY_INPUT: JSON.stringify({ specContent: "{}" }),
    },
    async (url, init) => {
      calls.push({ url, init });
      return new Response(JSON.stringify({ data: { eventChargeLimitReached: false, chargedCount: 1 } }), {
        status: 201,
      });
    },
  );
  const inp = await client.getInput();
  assert.deepEqual(inp, { specContent: "{}" });
  await client.pushData({ status: "ok" });
  await client.charge({ eventName: AUDIT_EVENT_NAME, count: 1 });
  assert.equal(calls.length, 2);
  assert.equal(calls[0].url, "https://api.apify.test/v2/datasets/ds1/items");
  assert.equal(calls[0].init.headers.Authorization, "Bearer tok_secret");
  assert.equal(calls[1].url, "https://api.apify.test/v2/actor-runs/run1/charge");
  assert.ok(calls[1].init.headers["idempotency-key"]);
});

test("18. All .actor manifests, mcp-manifest.json, and package.json are valid JSON with matching events", () => {
  for (const rel of [
    ".actor/actor.json",
    ".actor/input_schema.json",
    ".actor/dataset_schema.json",
    ".actor/pay_per_event.json",
    "mcp-manifest.json",
    "package.json",
  ]) {
    const raw = fs.readFileSync(path.join(ROOT, rel), "utf8");
    JSON.parse(raw);
  }
  const ppe = JSON.parse(fs.readFileSync(path.join(ROOT, ".actor/pay_per_event.json"), "utf8"));
  const eventNames = ppe.map((entry) => Object.keys(entry)[0]);
  assert.ok(eventNames.includes("actor-start"));
  assert.ok(eventNames.includes(AUDIT_EVENT_NAME));
  assert.ok(eventNames.includes(DIFF_EVENT_NAME));
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.dependencies, undefined, "runtime must have zero external npm dependencies");
});
