/**
 * OpenAPI / Swagger breaking-change diff engine (baseline vs current).
 * Detects breaking and non-breaking API changes and computes a SemVer bump recommendation.
 */

function schemaTypeString(schema) {
  if (!schema || typeof schema !== "object") return "unknown";
  if (Array.isArray(schema.type)) return [...schema.type].sort().join("|");
  if (typeof schema.type === "string") {
    return schema.type === "array" && schema.items
      ? `array<${schemaTypeString(schema.items)}>`
      : schema.type;
  }
  if (schema.properties) return "object";
  if (schema.items) return `array<${schemaTypeString(schema.items)}>`;
  if (schema.$ref) return String(schema.$ref);
  return "unknown";
}

function isRequestTypeNarrowed(baseType, curType) {
  if (baseType === curType || baseType === "unknown") return false;
  if (curType === "unknown") return false;
  if (baseType === "number" && curType === "integer") return true;
  if (baseType.includes("|")) {
    const baseSet = new Set(baseType.split("|"));
    const curParts = curType.split("|");
    return !curParts.every((p) => baseSet.has(p)) || curParts.length < baseSet.size;
  }
  return true;
}

function isResponseTypeChanged(baseType, curType) {
  if (baseType === curType || baseType === "unknown") return false;
  if (curType === "unknown") return true;
  return true;
}

function canonicalSecurityKey(secArray) {
  if (!Array.isArray(secArray) || secArray.length === 0) return "[]";
  return secArray
    .map((req) => {
      if (!req || typeof req !== "object") return "";
      return Object.entries(req)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, scopes]) => `${k}:${Array.isArray(scopes) ? [...scopes].sort().join(",") : ""}`)
        .join("&");
    })
    .sort()
    .join("||");
}

function compareEnums(baseSchema, curSchema, ctx, emitBreaking, emitNonBreaking, breakingCode) {
  if (!Array.isArray(baseSchema?.enum) || !Array.isArray(curSchema?.enum)) return;
  const baseVals = new Set(baseSchema.enum.map((v) => JSON.stringify(v)));
  const curVals = new Set(curSchema.enum.map((v) => JSON.stringify(v)));
  const removed = [...baseVals].filter((v) => !curVals.has(v));
  const added = [...curVals].filter((v) => !baseVals.has(v));
  if (removed.length > 0) {
    emitBreaking(breakingCode, ctx, `Enum values removed: ${removed.join(", ")}.`);
  }
  if (added.length > 0) {
    emitNonBreaking("ENUM_EXPANDED", ctx, `Enum values added: ${added.join(", ")}.`);
  }
}

function compareObjectSchemas(
  baseSchema,
  curSchema,
  pathPrefix,
  direction,
  depth,
  emitBreaking,
  emitNonBreaking,
) {
  if (!baseSchema || !curSchema || depth > 5) return;
  const baseProps = baseSchema.properties && typeof baseSchema.properties === "object" ? baseSchema.properties : null;
  const curProps = curSchema.properties && typeof curSchema.properties === "object" ? curSchema.properties : null;
  if (!baseProps || !curProps) return;

  const baseReq = new Set(Array.isArray(baseSchema.required) ? baseSchema.required : []);
  const curReq = new Set(Array.isArray(curSchema.required) ? curSchema.required : []);

  for (const [prop, bProp] of Object.entries(baseProps)) {
    const loc = `${pathPrefix}.${prop}`;
    const cProp = curProps[prop];
    if (!cProp) {
      if (direction === "response") {
        emitBreaking("RESPONSE_PROP_REMOVED", loc, `Response property '${prop}' was removed.`);
      } else {
        emitBreaking("REQUEST_PROP_REMOVED", loc, `Request property '${prop}' was removed.`);
      }
      continue;
    }

    const bt = schemaTypeString(bProp);
    const ct = schemaTypeString(cProp);
    if (direction === "request" && isRequestTypeNarrowed(bt, ct)) {
      emitBreaking("REQUEST_PROP_TYPE_CHANGED", loc, `Request property '${prop}' type changed from '${bt}' to '${ct}'.`);
    } else if (direction === "response" && isResponseTypeChanged(bt, ct)) {
      emitBreaking("RESPONSE_PROP_TYPE_CHANGED", loc, `Response property '${prop}' type changed from '${bt}' to '${ct}'.`);
    }

    if (direction === "request" && !baseReq.has(prop) && curReq.has(prop)) {
      emitBreaking("REQUEST_PROP_BECAME_REQUIRED", loc, `Request property '${prop}' became required.`);
    } else if (direction === "request" && baseReq.has(prop) && !curReq.has(prop)) {
      emitNonBreaking("REQUEST_PROP_BECAME_OPTIONAL", loc, `Request property '${prop}' became optional.`);
    }

    compareEnums(
      bProp,
      cProp,
      loc,
      emitBreaking,
      emitNonBreaking,
      direction === "request" ? "REQUEST_ENUM_NARROWED" : "RESPONSE_ENUM_CHANGED",
    );

    if (bProp.type === "array" && cProp.type === "array" && bProp.items && cProp.items) {
      compareObjectSchemas(bProp.items, cProp.items, `${loc}[]`, direction, depth + 1, emitBreaking, emitNonBreaking);
    } else {
      compareObjectSchemas(bProp, cProp, loc, direction, depth + 1, emitBreaking, emitNonBreaking);
    }
  }

  for (const [prop] of Object.entries(curProps)) {
    if (Object.prototype.hasOwnProperty.call(baseProps, prop)) continue;
    const loc = `${pathPrefix}.${prop}`;
    if (direction === "request") {
      if (curReq.has(prop)) {
        emitBreaking("REQUEST_PROP_REQUIRED_ADDED", loc, `New required request property '${prop}' added.`);
      } else {
        emitNonBreaking("REQUEST_PROP_OPTIONAL_ADDED", loc, `New optional request property '${prop}' added.`);
      }
    } else {
      emitNonBreaking("RESPONSE_PROP_ADDED", loc, `New response property '${prop}' added.`);
    }
  }
}

export function diffOpenApiSpecs(baseline, current, { maxItems = 40 } = {}) {
  const breakingChanges = [];
  const nonBreakingChanges = [];

  const emitBreaking = (code, target, message) => {
    breakingChanges.push({ code, target, message });
  };
  const emitNonBreaking = (code, target, message) => {
    nonBreakingChanges.push({ code, target, message });
  };

  const basePaths = new Map();
  for (const op of baseline.operations) {
    if (!basePaths.has(op.path)) basePaths.set(op.path, new Map());
    basePaths.get(op.path).set(op.method, op);
  }
  const curPaths = new Map();
  for (const op of current.operations) {
    if (!curPaths.has(op.path)) curPaths.set(op.path, new Map());
    curPaths.get(op.path).set(op.method, op);
  }

  for (const [pathKey, baseMethods] of basePaths.entries()) {
    const curMethods = curPaths.get(pathKey);
    if (!curMethods) {
      emitBreaking("ENDPOINT_REMOVED", pathKey, `Endpoint '${pathKey}' was removed.`);
      continue;
    }

    for (const [method, baseOp] of baseMethods.entries()) {
      const opLoc = `${method} ${pathKey}`;
      const curOp = curMethods.get(method);
      if (!curOp) {
        emitBreaking("METHOD_REMOVED", opLoc, `HTTP method ${opLoc} was removed.`);
        continue;
      }

      if (!baseOp.deprecated && curOp.deprecated) {
        emitNonBreaking("OPERATION_DEPRECATED", opLoc, `Operation ${opLoc} was marked deprecated.`);
      }

      // Security comparison
      const baseSec = canonicalSecurityKey(baseOp.effectiveSecurity);
      const curSec = canonicalSecurityKey(curOp.effectiveSecurity);
      if (baseSec !== curSec) {
        if (baseSec === "[]" && curSec !== "[]") {
          emitBreaking("SECURITY_TIGHTENED", opLoc, `Operation ${opLoc} now requires authentication (${curSec}).`);
        } else if (baseSec !== "[]" && curSec === "[]") {
          emitNonBreaking("SECURITY_RELAXED", opLoc, `Review: operation ${opLoc} removed authentication requirement.`);
        } else {
          emitBreaking("SECURITY_TIGHTENED", opLoc, `Operation ${opLoc} security scheme changed from '${baseSec}' to '${curSec}'.`);
        }
      }

      // Parameters comparison
      const baseParams = new Map(baseOp.parameters.map((p) => [`${p.in}:${p.name}`, p]));
      const curParams = new Map(curOp.parameters.map((p) => [`${p.in}:${p.name}`, p]));

      for (const [pk, bp] of baseParams.entries()) {
        const cp = curParams.get(pk);
        const pLoc = `${opLoc} param:${pk}`;
        if (!cp) {
          emitBreaking("PARAM_REMOVED", pLoc, `Parameter '${pk}' was removed.`);
          continue;
        }
        if (!bp.required && cp.required) {
          emitBreaking("PARAM_BECAME_REQUIRED", pLoc, `Optional parameter '${pk}' became required.`);
        } else if (bp.required && !cp.required) {
          emitNonBreaking("PARAM_BECAME_OPTIONAL", pLoc, `Required parameter '${pk}' became optional.`);
        }
        const bt = schemaTypeString(bp.schema);
        const ct = schemaTypeString(cp.schema);
        if (isRequestTypeNarrowed(bt, ct)) {
          emitBreaking("PARAM_TYPE_CHANGED", pLoc, `Parameter '${pk}' type changed from '${bt}' to '${ct}'.`);
        }
        compareEnums(bp.schema, cp.schema, pLoc, emitBreaking, emitNonBreaking, "PARAM_ENUM_NARROWED");
      }

      for (const [pk, cp] of curParams.entries()) {
        if (baseParams.has(pk)) continue;
        const pLoc = `${opLoc} param:${pk}`;
        if (cp.required) {
          emitBreaking("PARAM_REQUIRED_ADDED", pLoc, `New required parameter '${pk}' added.`);
        } else {
          emitNonBreaking("PARAM_OPTIONAL_ADDED", pLoc, `New optional parameter '${pk}' added.`);
        }
      }

      // Request body comparison
      if (!baseOp.requestBody && curOp.requestBody?.required) {
        emitBreaking("REQUEST_BODY_BECAME_REQUIRED", opLoc, `Required request body was added to ${opLoc}.`);
      } else if (baseOp.requestBody && curOp.requestBody) {
        if (!baseOp.requestBody.required && curOp.requestBody.required) {
          emitBreaking("REQUEST_BODY_BECAME_REQUIRED", opLoc, `Request body became required on ${opLoc}.`);
        }
        for (const [mt, bSchema] of Object.entries(baseOp.requestBody.content)) {
          const cSchema = curOp.requestBody.content[mt];
          if (!cSchema) {
            emitBreaking("REQUEST_CONTENT_TYPE_REMOVED", `${opLoc} req:${mt}`, `Request media type '${mt}' removed.`);
            continue;
          }
          compareObjectSchemas(bSchema, cSchema, `${opLoc} req:${mt}`, "request", 0, emitBreaking, emitNonBreaking);
        }
      }

      // Response comparison
      for (const [status, bRes] of Object.entries(baseOp.responses)) {
        const cRes = curOp.responses[status];
        if (!cRes) {
          emitBreaking("RESPONSE_STATUS_REMOVED", `${opLoc} res:${status}`, `Response status '${status}' was removed.`);
          continue;
        }
        if (status.startsWith("2")) {
          for (const [mt, bSchema] of Object.entries(bRes.content)) {
            const cSchema = cRes.content[mt];
            if (!cSchema) {
              emitBreaking("RESPONSE_CONTENT_TYPE_REMOVED", `${opLoc} res:${status}:${mt}`, `Response media type '${mt}' removed from ${status}.`);
              continue;
            }
            const bt = schemaTypeString(bSchema);
            const ct = schemaTypeString(cSchema);
            if (isResponseTypeChanged(bt, ct)) {
              emitBreaking("RESPONSE_PROP_TYPE_CHANGED", `${opLoc} res:${status}:${mt}`, `Response root schema type changed from '${bt}' to '${ct}'.`);
            }
            if (bSchema.type === "array" && cSchema.type === "array" && bSchema.items && cSchema.items) {
              compareObjectSchemas(bSchema.items, cSchema.items, `${opLoc} res:${status}:${mt}[]`, "response", 0, emitBreaking, emitNonBreaking);
            } else {
              compareObjectSchemas(bSchema, cSchema, `${opLoc} res:${status}:${mt}`, "response", 0, emitBreaking, emitNonBreaking);
            }
          }
        }
      }
      for (const status of Object.keys(curOp.responses)) {
        if (!Object.prototype.hasOwnProperty.call(baseOp.responses, status)) {
          emitNonBreaking("RESPONSE_STATUS_ADDED", `${opLoc} res:${status}`, `New response status '${status}' added.`);
        }
      }
    }

    for (const method of curMethods.keys()) {
      if (!baseMethods.has(method)) {
        emitNonBreaking("METHOD_ADDED", `${method} ${pathKey}`, `New HTTP method ${method} added to '${pathKey}'.`);
      }
    }
  }

  for (const [pathKey] of curPaths.entries()) {
    if (!basePaths.has(pathKey)) {
      emitNonBreaking("ENDPOINT_ADDED", pathKey, `New endpoint '${pathKey}' added.`);
    }
  }

  const semverRecommendation =
    breakingChanges.length > 0 ? "major" : nonBreakingChanges.length > 0 ? "minor" : "patch";

  return {
    baselineVersion: baseline.apiVersion,
    currentVersion: current.apiVersion,
    hasBreakingChanges: breakingChanges.length > 0,
    semverRecommendation,
    breakingCount: breakingChanges.length,
    nonBreakingCount: nonBreakingChanges.length,
    truncated: breakingChanges.length > maxItems || nonBreakingChanges.length > maxItems,
    breakingChanges: breakingChanges.slice(0, maxItems),
    nonBreakingChanges: nonBreakingChanges.slice(0, maxItems),
    summary: `Diff ${baseline.apiVersion} -> ${current.apiVersion}: ${breakingChanges.length} breaking, ${nonBreakingChanges.length} non-breaking (recommended bump: ${semverRecommendation}).`,
  };
}
