/**
 * 14-rule OpenAPI / Swagger API security, reliability, schema & documentation auditor.
 */

const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const PAGINATION_PARAM_RE = /^(limit|page|per_page|perpage|pagesize|page_size|offset|cursor|after|before|next_?token|skip|take)$/i;
const RATE_LIMIT_HEADER_RE = /^(x-)?rate-?limit|retry-after$/i;
const DEPRECATION_GUIDANCE_RE = /(deprecat|replace|instead|use\s+[`/a-z]|sunset|migrat|v\d+)/i;

function isLocalhostServer(url) {
  return /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(:|\/|$)/i.test(String(url ?? ""));
}

function hasSchemaShape(schema) {
  if (!schema || typeof schema !== "object") return false;
  if (schema.$ref) return true;
  return Boolean(
    schema.type ||
      schema.properties ||
      schema.items ||
      schema.oneOf ||
      schema.anyOf ||
      schema.allOf ||
      schema.enum ||
      schema.const !== undefined ||
      schema.additionalProperties !== undefined,
  );
}

function hasRateLimitSignal(op) {
  for (const [status, res] of Object.entries(op.responses)) {
    if (status === "429") return true;
    for (const h of res.headers) {
      if (RATE_LIMIT_HEADER_RE.test(h)) return true;
    }
  }
  return false;
}

function hasErrorResponse(op, prefix) {
  for (const status of Object.keys(op.responses)) {
    if (status === "default" || status.startsWith(prefix)) return true;
  }
  return false;
}

function extractPathTemplateParams(pathStr) {
  const names = [];
  const re = /\{([^}]+)\}/g;
  let m;
  while ((m = re.exec(pathStr)) !== null) {
    names.push(m[1].trim());
  }
  return names;
}

function isArrayResponseSchema(schema) {
  if (!schema || typeof schema !== "object") return false;
  if (schema.type === "array") return true;
  if (Array.isArray(schema.type) && schema.type.includes("array")) return true;
  return false;
}

function computeGrade(score) {
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 78) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

export function auditOpenApiSpec(spec, { maxFindings = 40 } = {}) {
  const findings = [];
  const rulePenalties = new Map();

  function addFinding(ruleId, severity, penalty, target, message, recommendation) {
    findings.push({ ruleId, severity, target, message, recommendation });
    const prev = rulePenalties.get(ruleId) || { total: 0, cap: penalty.cap };
    prev.total = Math.min(prev.cap, prev.total + penalty.each);
    rulePenalties.set(ruleId, prev);
  }

  // Rule 1: SEC_NO_SECURITY_SCHEMES
  const schemeNames = Object.keys(spec.securitySchemes);
  if (schemeNames.length === 0) {
    addFinding(
      "SEC_NO_SECURITY_SCHEMES",
      "high",
      { each: 15, cap: 15 },
      "components.securitySchemes",
      "No securitySchemes/securityDefinitions declared in the specification.",
      "Define explicit auth schemes (e.g. OAuth2, OpenID Connect, Bearer JWT, or header API key).",
    );
  }

  // Rule 3: SEC_INSECURE_HTTP_SERVER
  const insecureServers = spec.servers.filter((s) => /^http:\/\//i.test(s) && !isLocalhostServer(s));
  for (const srv of insecureServers) {
    addFinding(
      "SEC_INSECURE_HTTP_SERVER",
      "high",
      { each: 12, cap: 12 },
      srv,
      `Server URL uses plaintext HTTP (${srv}).`,
      "Use HTTPS (TLS 1.2+) for all non-local API server URLs.",
    );
  }

  // Rule 4: SEC_WILDCARD_OR_WEAK_AUTH
  for (const [name, scheme] of Object.entries(spec.securitySchemes)) {
    if (!scheme || typeof scheme !== "object") continue;
    const type = String(scheme.type || "").toLowerCase();
    const loc = String(scheme.in || "").toLowerCase();
    const httpScheme = String(scheme.scheme || "").toLowerCase();
    if (type === "apikey" && loc === "query") {
      addFinding(
        "SEC_WILDCARD_OR_WEAK_AUTH",
        "medium",
        { each: 6, cap: 6 },
        `securitySchemes.${name}`,
        `API key '${name}' is passed in query string, risking leakage in logs and referrers.`,
        "Move API keys to HTTP Authorization or a dedicated request header (in: header).",
      );
    } else if (type === "basic" || (type === "http" && httpScheme === "basic")) {
      addFinding(
        "SEC_WILDCARD_OR_WEAK_AUTH",
        "medium",
        { each: 4, cap: 6 },
        `securitySchemes.${name}`,
        `Weak HTTP Basic auth scheme '${name}' detected.`,
        "Prefer OAuth 2.0, OpenID Connect, or scoped Bearer tokens.",
      );
    }
  }

  // Track global stats & operationId uniqueness
  const methodBreakdown = {};
  const opIdLocations = new Map();
  let deprecatedCount = 0;
  let anyRateLimit = false;

  for (const op of spec.operations) {
    const loc = `${op.method} ${op.path}`;
    methodBreakdown[op.method] = (methodBreakdown[op.method] || 0) + 1;
    if (op.deprecated) deprecatedCount += 1;
    if (hasRateLimitSignal(op)) anyRateLimit = true;

    // Rule 2: SEC_UNAUTHENTICATED_OPERATIONS
    if (op.effectiveSecurity.length === 0 && !op.explicitEmptySecurity && WRITE_METHODS.has(op.method)) {
      addFinding(
        "SEC_UNAUTHENTICATED_OPERATIONS",
        "high",
        { each: 4, cap: 12 },
        loc,
        `State-changing operation ${loc} has no effective security requirement.`,
        "Apply a security scheme globally or on this operation (or declare security: [] only if intentionally public).",
      );
    }

    // Rule 6: REL_MISSING_ERROR_RESPONSES
    const has4xx = hasErrorResponse(op, "4");
    const has5xx = hasErrorResponse(op, "5");
    if (!has4xx || !has5xx) {
      const missing = !has4xx && !has5xx ? "4xx and 5xx" : !has4xx ? "4xx" : "5xx";
      addFinding(
        "REL_MISSING_ERROR_RESPONSES",
        "medium",
        { each: 2, cap: 10 },
        loc,
        `Operation ${loc} does not document ${missing} error response(s).`,
        "Document structured error responses (e.g. 400, 401, 404, 429, 500 or default).",
      );
    }

    // Rule 7: REL_UNPAGINATED_ARRAY_RESPONSE
    if (op.method === "GET") {
      const okRes = op.responses["200"] || op.responses["201"];
      const jsonSchema = okRes?.content?.["application/json"];
      const hasPagination = op.parameters.some((p) => PAGINATION_PARAM_RE.test(p.name));
      if (isArrayResponseSchema(jsonSchema) && !hasPagination) {
        addFinding(
          "REL_UNPAGINATED_ARRAY_RESPONSE",
          "medium",
          { each: 3, cap: 8 },
          loc,
          `GET collection ${loc} returns an unbounded JSON array without pagination parameters.`,
          "Add limit/cursor/page parameters and return a paginated envelope when datasets can grow.",
        );
      }
    }

    // Rule 8: SCH_PATH_PARAM_MISMATCH
    const templateParams = extractPathTemplateParams(op.path);
    const declaredPathParams = op.parameters.filter((p) => p.in === "path");
    const declaredNames = new Set(declaredPathParams.map((p) => p.name));
    for (const tp of templateParams) {
      if (!declaredNames.has(tp)) {
        addFinding(
          "SCH_PATH_PARAM_MISMATCH",
          "high",
          { each: 6, cap: 12 },
          loc,
          `Path template variable '{${tp}}' is missing a matching 'in: path' parameter definition.`,
          `Declare parameter '${tp}' with 'in: path' and 'required: true'.`,
        );
      }
    }
    for (const dp of declaredPathParams) {
      if (!templateParams.includes(dp.name)) {
        addFinding(
          "SCH_PATH_PARAM_MISMATCH",
          "high",
          { each: 6, cap: 12 },
          loc,
          `Declared path parameter '${dp.name}' is absent from path template '${op.path}'.`,
          `Remove unused path parameter '${dp.name}' or include '{${dp.name}}' in the path.`,
        );
      } else if (dp.declaredRequired !== true) {
        addFinding(
          "SCH_PATH_PARAM_MISMATCH",
          "medium",
          { each: 3, cap: 12 },
          loc,
          `Path parameter '${dp.name}' omits 'required: true' (required by OpenAPI spec).`,
          `Explicitly set 'required: true' on path parameter '${dp.name}'.`,
        );
      }
    }

    // Rule 9 & 10: SCH_MISSING_OPERATION_ID / SCH_DUPLICATE_OPERATION_ID
    if (!op.operationId) {
      addFinding(
        "SCH_MISSING_OPERATION_ID",
        "low",
        { each: 2, cap: 6 },
        loc,
        `Operation ${loc} is missing 'operationId'.`,
        "Add a unique camelCase operationId for clean SDK codegen and MCP tool naming.",
      );
    } else {
      const seen = opIdLocations.get(op.operationId) || [];
      seen.push(loc);
      opIdLocations.set(op.operationId, seen);
    }

    // Rule 11 & 12: SCH_MISSING_SCHEMA_TYPE / SCH_WILDCARD_ADDITIONAL_PROPERTIES
    const checkSchema = (schema, where) => {
      if (!schema || typeof schema !== "object") return;
      if (!hasSchemaShape(schema)) {
        addFinding(
          "SCH_MISSING_SCHEMA_TYPE",
          "medium",
          { each: 2, cap: 8 },
          where,
          `Schema at ${where} lacks type, properties, items, enum, or composition keywords.`,
          "Specify an explicit JSON Schema type and structure.",
        );
      } else if (
        schema.additionalProperties === true &&
        (!schema.properties || Object.keys(schema.properties).length === 0)
      ) {
        addFinding(
          "SCH_WILDCARD_ADDITIONAL_PROPERTIES",
          "low",
          { each: 2, cap: 4 },
          where,
          `Schema at ${where} allows unconstrained additionalProperties: true with no declared properties.`,
          "Enumerate known properties or narrow additionalProperties to a typed schema.",
        );
      }
    };

    for (const p of op.parameters) {
      checkSchema(p.schema, `${loc} param:${p.name}`);
    }
    if (op.requestBody) {
      for (const [mt, schema] of Object.entries(op.requestBody.content)) {
        checkSchema(schema, `${loc} req:${mt}`);
      }
    }
    for (const [status, res] of Object.entries(op.responses)) {
      if (!status.startsWith("2")) continue;
      for (const [mt, schema] of Object.entries(res.content)) {
        checkSchema(schema, `${loc} res:${status}:${mt}`);
      }
    }

    // Rule 13: DOC_MISSING_SUMMARY_OR_DESCRIPTION
    if (!op.summary && !op.description) {
      addFinding(
        "DOC_MISSING_SUMMARY_OR_DESCRIPTION",
        "low",
        { each: 1, cap: 4 },
        loc,
        `Operation ${loc} lacks both 'summary' and 'description'.`,
        "Add a concise summary explaining what the endpoint does for developers and AI agents.",
      );
    }

    // Rule 14: DOC_DEPRECATED_WITHOUT_GUIDANCE
    if (op.deprecated && !DEPRECATION_GUIDANCE_RE.test(op.description)) {
      addFinding(
        "DOC_DEPRECATED_WITHOUT_GUIDANCE",
        "low",
        { each: 2, cap: 3 },
        loc,
        `Deprecated operation ${loc} does not document a replacement or migration guidance.`,
        "Add replacement endpoint and sunset date in the operation description.",
      );
    }
    for (const p of op.parameters) {
      if (p.deprecated) {
        deprecatedCount += 1;
        if (!DEPRECATION_GUIDANCE_RE.test(p.description)) {
          addFinding(
            "DOC_DEPRECATED_WITHOUT_GUIDANCE",
            "low",
            { each: 1, cap: 3 },
            `${loc} param:${p.name}`,
            `Deprecated parameter '${p.name}' lacks migration guidance.`,
            "Document the replacement parameter or sunset timeline.",
          );
        }
      }
    }
  }

  for (const [opId, locs] of opIdLocations.entries()) {
    if (locs.length > 1) {
      addFinding(
        "SCH_DUPLICATE_OPERATION_ID",
        "high",
        { each: 10, cap: 10 },
        opId,
        `Duplicate operationId '${opId}' used across: ${locs.join(", ")}.`,
        "Ensure every operationId is globally unique across the specification.",
      );
    }
  }

  // Rule 5: SEC_MISSING_RATE_LIMIT_HEADERS
  if (spec.operations.length > 0 && !anyRateLimit) {
    addFinding(
      "SEC_MISSING_RATE_LIMIT_HEADERS",
      "medium",
      { each: 5, cap: 5 },
      "responses",
      "No operation documents HTTP 429 or RateLimit / X-RateLimit / Retry-After headers.",
      "Document 429 Too Many Requests and standard RateLimit/Retry-After response headers.",
    );
  }

  let totalPenalty = 0;
  for (const entry of rulePenalties.values()) totalPenalty += entry.total;
  const qualityScore = Math.max(0, Math.min(100, Math.round(100 - totalPenalty)));
  const grade = computeGrade(qualityScore);

  const severityOrder = { high: 0, medium: 1, low: 2 };
  findings.sort((a, b) => (severityOrder[a.severity] ?? 3) - (severityOrder[b.severity] ?? 3));

  const highCount = findings.filter((f) => f.severity === "high").length;
  const mediumCount = findings.filter((f) => f.severity === "medium").length;
  const lowCount = findings.filter((f) => f.severity === "low").length;

  return {
    specVersion: spec.specVersion,
    title: spec.title,
    apiVersion: spec.apiVersion,
    qualityScore,
    grade,
    stats: {
      serverCount: spec.servers.length,
      endpointCount: spec.endpointCount,
      operationCount: spec.operations.length,
      securitySchemeCount: schemeNames.length,
      schemaCount: spec.schemasCount,
      deprecatedCount,
      httpMethodBreakdown: methodBreakdown,
    },
    findingsSummary: {
      total: findings.length,
      high: highCount,
      medium: mediumCount,
      low: lowCount,
      truncated: findings.length > maxFindings,
    },
    findings: findings.slice(0, maxFindings),
  };
}
