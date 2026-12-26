/**
 * Zero-dependency JSON & OpenAPI-grade YAML subset parser + safe internal $ref resolver
 * + OpenAPI 3.0/3.1 & Swagger 2.0 normalizer.
 */

export const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "head", "options", "trace"];
const MAX_YAML_DEPTH = 64;
const MAX_ALIAS_EXPANSIONS = 200;
const MAX_REF_DEPTH = 12;
const MAX_REF_EXPANSIONS = 2000;

export class SpecParseError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SpecParseError";
    this.code = code;
  }
}

function unescapeDoubleQuoted(str) {
  let out = "";
  for (let i = 0; i < str.length; i++) {
    const ch = str[i];
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    const next = str[++i];
    if (next === "n") out += "\n";
    else if (next === "r") out += "\r";
    else if (next === "t") out += "\t";
    else if (next === "\\") out += "\\";
    else if (next === '"') out += '"';
    else if (next === "/") out += "/";
    else if (next === "b") out += "\b";
    else if (next === "f") out += "\f";
    else if (next === "0") out += "\0";
    else if (next === "u" && /^[0-9a-fA-F]{4}$/.test(str.slice(i + 1, i + 5))) {
      out += String.fromCharCode(parseInt(str.slice(i + 1, i + 5), 16));
      i += 4;
    } else {
      out += next ?? "";
    }
  }
  return out;
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inDouble) {
      if (ch === "\\") i++;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") {
        if (line[i + 1] === "'") i++;
        else inSingle = false;
      }
    } else {
      if (ch === '"') inDouble = true;
      else if (ch === "'") inSingle = true;
      else if (ch === "#" && (i === 0 || /\s/.test(line[i - 1]))) {
        return line.slice(0, i).trimEnd();
      }
    }
  }
  return line.trimEnd();
}

function splitTopLevel(input, delimiter) {
  const parts = [];
  let current = "";
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (inDouble) {
      current += ch;
      if (ch === "\\" && i + 1 < input.length) current += input[++i];
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inSingle) {
      current += ch;
      if (ch === "'") {
        if (input[i + 1] === "'") current += input[++i];
        else inSingle = false;
      }
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
    } else if (ch === "'") {
      inSingle = true;
      current += ch;
    } else if (ch === "{") {
      braceDepth++;
      current += ch;
    } else if (ch === "}") {
      braceDepth--;
      current += ch;
    } else if (ch === "[") {
      bracketDepth++;
      current += ch;
    } else if (ch === "]") {
      bracketDepth--;
      current += ch;
    } else if (ch === delimiter && braceDepth === 0 && bracketDepth === 0) {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim().length > 0 || parts.length > 0) parts.push(current);
  return parts;
}

function findMappingColon(text) {
  let inSingle = false;
  let inDouble = false;
  let braceDepth = 0;
  let bracketDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inDouble) {
      if (ch === "\\") i++;
      else if (ch === '"') inDouble = false;
    } else if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") i++;
        else inSingle = false;
      }
    } else {
      if (ch === '"') inDouble = true;
      else if (ch === "'") inSingle = true;
      else if (ch === "{") braceDepth++;
      else if (ch === "}") braceDepth--;
      else if (ch === "[") bracketDepth++;
      else if (ch === "]") bracketDepth--;
      else if (ch === ":" && braceDepth === 0 && bracketDepth === 0) {
        if (i === text.length - 1 || /\s/.test(text[i + 1])) {
          return i;
        }
      }
    }
  }
  return -1;
}

function safeClone(val, depth = 0) {
  if (depth > MAX_YAML_DEPTH) throw new SpecParseError("PARSE_ERROR", "YAML alias nesting too deep");
  if (val === null || typeof val !== "object") return val;
  if (Array.isArray(val)) return val.map((x) => safeClone(x, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(val)) out[k] = safeClone(v, depth + 1);
  return out;
}

function parseKey(rawKey) {
  const k = rawKey.trim();
  if (k.startsWith('"') && k.endsWith('"') && k.length >= 2) {
    return unescapeDoubleQuoted(k.slice(1, -1));
  }
  if (k.startsWith("'") && k.endsWith("'") && k.length >= 2) {
    return k.slice(1, -1).replace(/''/g, "'");
  }
  return k;
}

function parseScalar(raw, ctx, depth) {
  const s = raw.trim();
  if (s === "") return null;

  if (s.startsWith("&")) {
    const m = /^&([A-Za-z0-9_-]+)\s+([\s\S]+)$/.exec(s);
    if (m) {
      const val = parseScalar(m[2], ctx, depth);
      ctx.anchors.set(m[1], val);
      return val;
    }
  }

  if (s.startsWith("*")) {
    const name = s.slice(1).trim();
    if (!ctx.anchors.has(name)) {
      throw new SpecParseError("PARSE_ERROR", `Unknown YAML alias '*${name}'`);
    }
    ctx.aliasExpansions += 1;
    if (ctx.aliasExpansions > MAX_ALIAS_EXPANSIONS) {
      throw new SpecParseError("PARSE_ERROR", "Exceeded YAML alias expansion safety limit");
    }
    return safeClone(ctx.anchors.get(name));
  }

  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return unescapeDoubleQuoted(s.slice(1, -1));
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }

  if (s === "{}") return {};
  if (s === "[]") return [];

  if (s.startsWith("{") && s.endsWith("}")) {
    if (depth > MAX_YAML_DEPTH) throw new SpecParseError("PARSE_ERROR", "Flow mapping nesting too deep");
    const inner = s.slice(1, -1).trim();
    const obj = {};
    if (!inner) return obj;
    for (const part of splitTopLevel(inner, ",")) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const idx = findMappingColon(trimmed);
      if (idx === -1) throw new SpecParseError("PARSE_ERROR", `Invalid flow mapping entry: ${trimmed}`);
      const k = parseKey(trimmed.slice(0, idx));
      const v = parseScalar(trimmed.slice(idx + 1), ctx, depth + 1);
      obj[k] = v;
    }
    return obj;
  }

  if (s.startsWith("[") && s.endsWith("]")) {
    if (depth > MAX_YAML_DEPTH) throw new SpecParseError("PARSE_ERROR", "Flow sequence nesting too deep");
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitTopLevel(inner, ",")
      .map((p) => p.trim())
      .filter((p) => p.length > 0)
      .map((p) => parseScalar(p, ctx, depth + 1));
  }

  if (s === "null" || s === "Null" || s === "NULL" || s === "~") return null;
  if (s === "true" || s === "True" || s === "TRUE") return true;
  if (s === "false" || s === "False" || s === "FALSE") return false;
  if (/^-?(?:0|[1-9]\d*)$/.test(s)) {
    const n = Number(s);
    if (Number.isSafeInteger(n)) return n;
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)(?:[eE][+-]?\d+)?$/.test(s)) {
    const n = Number(s);
    if (Number.isFinite(n)) return n;
  }
  return s;
}

function getIndent(rawLine) {
  let count = 0;
  for (let i = 0; i < rawLine.length; i++) {
    if (rawLine[i] === " ") count++;
    else if (rawLine[i] === "\t") {
      throw new SpecParseError("PARSE_ERROR", "Tabs are not supported for YAML indentation");
    } else break;
  }
  return count;
}

export function parseYaml(input) {
  const normalized = String(input ?? "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const rawLines = normalized.split("\n");
  const ctx = { anchors: new Map(), aliasExpansions: 0, lines: rawLines, idx: 0 };

  function readBlockScalar(parentIndent, header) {
    const isLiteral = header.startsWith("|");
    const chomp = header.includes("-") ? "strip" : header.includes("+") ? "keep" : "clip";
    const collected = [];
    let blockIndent = null;
    while (ctx.idx < ctx.lines.length) {
      const raw = ctx.lines[ctx.idx];
      if (raw.trim() === "") {
        collected.push("");
        ctx.idx++;
        continue;
      }
      const indent = getIndent(raw);
      if (indent <= parentIndent) break;
      if (blockIndent === null) blockIndent = indent;
      collected.push(raw.slice(Math.min(blockIndent, raw.length)));
      ctx.idx++;
    }
    while (chomp !== "keep" && collected.length > 0 && collected[collected.length - 1] === "") {
      collected.pop();
    }
    let text;
    if (isLiteral) {
      text = collected.join("\n");
    } else {
      text = collected.reduce((acc, line, i) => {
        if (i === 0) return line;
        if (line === "" || collected[i - 1] === "") return `${acc}\n${line}`;
        return `${acc} ${line}`;
      }, "");
    }
    if (chomp === "strip") return text;
    return collected.length > 0 ? `${text}\n` : "";
  }

  function skipIgnored() {
    while (ctx.idx < ctx.lines.length) {
      const raw = ctx.lines[ctx.idx];
      const stripped = stripInlineComment(raw);
      const t = stripped.trim();
      if (t === "" || t === "---") {
        ctx.idx++;
        continue;
      }
      if (t === "...") {
        return false;
      }
      return true;
    }
    return false;
  }

  function parseBlock(minIndent, depth) {
    if (depth > MAX_YAML_DEPTH) {
      throw new SpecParseError("PARSE_ERROR", "YAML indentation nesting exceeds safe limit");
    }
    if (!skipIgnored()) return null;
    const raw = ctx.lines[ctx.idx];
    const indent = getIndent(raw);
    if (indent < minIndent) return null;
    const content = stripInlineComment(raw).trim();
    if (content === "-" || content.startsWith("- ")) {
      return parseSequence(indent, depth);
    }
    if (findMappingColon(content) !== -1) {
      return parseMapping(indent, depth);
    }
    ctx.idx++;
    if (isBlockScalarHeader(content)) return readBlockScalar(indent, content);
    return parseScalar(content, ctx, depth);
  }

  function isBlockScalarHeader(val) {
    return /^[|>][+-]?[1-9]?$/.test(val);
  }

  function extractAnchor(val) {
    const m = /^&([A-Za-z0-9_-]+)(?:\s+([\s\S]*))?$/.exec(val.trim());
    if (!m) return { anchor: null, rest: val.trim() };
    return { anchor: m[1], rest: (m[2] ?? "").trim() };
  }

  function parseMapping(expectedIndent, depth) {
    const obj = {};
    while (skipIgnored()) {
      const raw = ctx.lines[ctx.idx];
      const indent = getIndent(raw);
      if (indent < expectedIndent) break;
      if (indent > expectedIndent) {
        throw new SpecParseError("PARSE_ERROR", `Unexpected indentation on line ${ctx.idx + 1}`);
      }
      const content = stripInlineComment(raw).trim();
      if (content === "-" || content.startsWith("- ")) break;
      const colonIdx = findMappingColon(content);
      if (colonIdx === -1) {
        throw new SpecParseError("PARSE_ERROR", `Expected mapping key-value on line ${ctx.idx + 1}: ${content}`);
      }
      const key = parseKey(content.slice(0, colonIdx));
      const rawVal = content.slice(colonIdx + 1).trim();
      ctx.idx++;

      let val;
      if (rawVal === "") {
        val = parseChildOrNull(expectedIndent, depth + 1);
      } else {
        const { anchor, rest } = extractAnchor(rawVal);
        if (rest === "") {
          val = parseChildOrNull(expectedIndent, depth + 1);
        } else if (isBlockScalarHeader(rest)) {
          val = readBlockScalar(expectedIndent, rest);
        } else {
          val = parseScalar(rest, ctx, depth + 1);
        }
        if (anchor) ctx.anchors.set(anchor, val);
      }
      if (key === "<<") {
        if (val && typeof val === "object" && !Array.isArray(val)) {
          for (const [mk, mv] of Object.entries(val)) {
            if (!Object.prototype.hasOwnProperty.call(obj, mk)) obj[mk] = mv;
          }
        } else if (Array.isArray(val)) {
          for (const item of val) {
            if (item && typeof item === "object" && !Array.isArray(item)) {
              for (const [mk, mv] of Object.entries(item)) {
                if (!Object.prototype.hasOwnProperty.call(obj, mk)) obj[mk] = mv;
              }
            }
          }
        }
      } else {
        obj[key] = val;
      }
    }
    return obj;
  }

  function parseChildOrNull(parentIndent, depth) {
    if (!skipIgnored()) return null;
    const nextIndent = getIndent(ctx.lines[ctx.idx]);
    if (nextIndent > parentIndent) {
      return parseBlock(nextIndent, depth);
    }
    const nextTrim = stripInlineComment(ctx.lines[ctx.idx]).trim();
    if (nextIndent === parentIndent && (nextTrim === "-" || nextTrim.startsWith("- "))) {
      return parseSequence(nextIndent, depth);
    }
    return null;
  }

  function parseSequence(expectedIndent, depth) {
    const arr = [];
    while (skipIgnored()) {
      const raw = ctx.lines[ctx.idx];
      const indent = getIndent(raw);
      if (indent < expectedIndent) break;
      if (indent > expectedIndent) {
        throw new SpecParseError("PARSE_ERROR", `Unexpected sequence indentation on line ${ctx.idx + 1}`);
      }
      const content = stripInlineComment(raw).trim();
      if (content !== "-" && !content.startsWith("- ")) break;
      const afterDash = content === "-" ? "" : content.slice(2);
      const afterIndent = expectedIndent + 2;
      ctx.idx++;

      if (afterDash.trim() === "") {
        arr.push(parseChildOrNull(expectedIndent, depth + 1));
        continue;
      }

      const trimmedAfter = afterDash.trim();
      if (isBlockScalarHeader(trimmedAfter)) {
        arr.push(readBlockScalar(expectedIndent, trimmedAfter));
        continue;
      }

      const colonIdx = findMappingColon(trimmedAfter);
      if (colonIdx !== -1 && !trimmedAfter.startsWith("{") && !trimmedAfter.startsWith("[")) {
        const inlineObj = {};
        const key = parseKey(trimmedAfter.slice(0, colonIdx));
        const rawVal = trimmedAfter.slice(colonIdx + 1).trim();
        let val;
        if (rawVal === "") {
          val = parseChildOrNull(afterIndent - 1, depth + 1);
        } else {
          const { anchor, rest } = extractAnchor(rawVal);
          if (rest === "") val = parseChildOrNull(afterIndent - 1, depth + 1);
          else if (isBlockScalarHeader(rest)) val = readBlockScalar(afterIndent, rest);
          else val = parseScalar(rest, ctx, depth + 1);
          if (anchor) ctx.anchors.set(anchor, val);
        }
        inlineObj[key] = val;

        if (skipIgnored()) {
          const nextIndent = getIndent(ctx.lines[ctx.idx]);
          if (nextIndent >= afterIndent) {
            const extra = parseMapping(nextIndent, depth + 1);
            if (extra && typeof extra === "object") Object.assign(inlineObj, extra);
          }
        }
        arr.push(inlineObj);
        continue;
      }

      arr.push(parseScalar(trimmedAfter, ctx, depth + 1));
    }
    return arr;
  }

  return parseBlock(0, 0);
}

export function parseSpecText(text) {
  const raw = String(text ?? "").trim();
  if (!raw) throw new SpecParseError("EMPTY_SPEC", "Specification content is empty");
  if (raw.startsWith("{") || raw.startsWith("[")) {
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new SpecParseError("INVALID_SPEC", "OpenAPI/Swagger root document must be an object");
      }
      return { doc: parsed, format: "json" };
    } catch (err) {
      if (err instanceof SpecParseError) throw err;
      throw new SpecParseError("PARSE_ERROR", `Invalid JSON spec: ${err.message}`);
    }
  }
  const parsed = parseYaml(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new SpecParseError("INVALID_SPEC", "OpenAPI/Swagger root document must be an object");
  }
  return { doc: parsed, format: "yaml" };
}

function unescapeJsonPointer(token) {
  return token.replace(/~1/g, "/").replace(/~0/g, "~");
}

function lookupPointer(root, ref) {
  if (!ref.startsWith("#/")) return undefined;
  const parts = ref.slice(2).split("/").map(unescapeJsonPointer);
  let cur = root;
  for (const part of parts) {
    if (cur === null || typeof cur !== "object") return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

export function resolveInternalRefs(root) {
  let expansions = 0;

  function walk(node, depth, visiting) {
    if (node === null || typeof node !== "object" || depth > MAX_REF_DEPTH) return node;
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1, visiting));
    }
    if (typeof node.$ref === "string" && node.$ref.startsWith("#/")) {
      const ref = node.$ref;
      if (visiting.has(ref) || expansions >= MAX_REF_EXPANSIONS) {
        return { $ref: ref, _circular: visiting.has(ref) };
      }
      const target = lookupPointer(root, ref);
      if (target && typeof target === "object") {
        expansions += 1;
        const nextVisiting = new Set(visiting);
        nextVisiting.add(ref);
        const resolved = walk(target, depth + 1, nextVisiting);
        if (resolved && typeof resolved === "object" && !Array.isArray(resolved)) {
          const siblingKeys = Object.keys(node).filter((k) => k !== "$ref");
          if (siblingKeys.length > 0) {
            const merged = { ...resolved };
            for (const k of siblingKeys) merged[k] = walk(node[k], depth + 1, visiting);
            return merged;
          }
        }
        return resolved;
      }
    }
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      out[k] = walk(v, depth + 1, visiting);
    }
    return out;
  }

  return walk(root, 0, new Set());
}

function normalizeParameter(p) {
  if (!p || typeof p !== "object") return null;
  const schema = p.schema && typeof p.schema === "object"
    ? p.schema
    : {
        ...(p.type ? { type: p.type } : {}),
        ...(p.format ? { format: p.format } : {}),
        ...(p.items ? { items: p.items } : {}),
        ...(p.enum ? { enum: p.enum } : {}),
      };
  return {
    name: String(p.name ?? ""),
    in: String(p.in ?? ""),
    required: Boolean(p.required || p.in === "path"),
    declaredRequired: p.required,
    deprecated: Boolean(p.deprecated),
    description: typeof p.description === "string" ? p.description : "",
    schema,
  };
}

function normalizeRequestBody(op, isSwagger2) {
  if (!isSwagger2) {
    if (!op.requestBody || typeof op.requestBody !== "object") return null;
    const content = op.requestBody.content && typeof op.requestBody.content === "object"
      ? op.requestBody.content
      : {};
    const mediaTypes = {};
    for (const [mt, info] of Object.entries(content)) {
      mediaTypes[mt.toLowerCase()] = info?.schema && typeof info.schema === "object" ? info.schema : {};
    }
    return {
      required: Boolean(op.requestBody.required),
      content: mediaTypes,
    };
  }

  const params = Array.isArray(op.parameters) ? op.parameters : [];
  const bodyParam = params.find((p) => p && p.in === "body");
  if (bodyParam) {
    const consumes = Array.isArray(op.consumes) && op.consumes.length > 0 ? op.consumes : ["application/json"];
    const mediaTypes = {};
    for (const mt of consumes) {
      mediaTypes[String(mt).toLowerCase()] = bodyParam.schema && typeof bodyParam.schema === "object" ? bodyParam.schema : {};
    }
    return { required: Boolean(bodyParam.required), content: mediaTypes };
  }
  const formParams = params.filter((p) => p && p.in === "formData");
  if (formParams.length > 0) {
    const properties = {};
    const required = [];
    for (const fp of formParams) {
      properties[fp.name] = { ...(fp.type ? { type: fp.type } : {}), ...(fp.enum ? { enum: fp.enum } : {}) };
      if (fp.required) required.push(fp.name);
    }
    return {
      required: required.length > 0,
      content: { "application/x-www-form-urlencoded": { type: "object", properties, ...(required.length ? { required } : {}) } },
    };
  }
  return null;
}

function normalizeResponses(op, isSwagger2, globalProduces) {
  const out = {};
  if (!op.responses || typeof op.responses !== "object") return out;
  for (const [status, resObj] of Object.entries(op.responses)) {
    if (!resObj || typeof resObj !== "object") continue;
    const headers = resObj.headers && typeof resObj.headers === "object" ? Object.keys(resObj.headers) : [];
    const content = {};
    if (!isSwagger2) {
      if (resObj.content && typeof resObj.content === "object") {
        for (const [mt, info] of Object.entries(resObj.content)) {
          content[mt.toLowerCase()] = info?.schema && typeof info.schema === "object" ? info.schema : {};
        }
      }
    } else if (resObj.schema && typeof resObj.schema === "object") {
      const produces = Array.isArray(op.produces) && op.produces.length > 0
        ? op.produces
        : globalProduces.length > 0
          ? globalProduces
          : ["application/json"];
      for (const mt of produces) content[String(mt).toLowerCase()] = resObj.schema;
    }
    out[String(status)] = {
      description: typeof resObj.description === "string" ? resObj.description : "",
      headers,
      content,
    };
  }
  return out;
}

export function normalizeOpenApiSpec(rawDoc, { resolveRefs = true } = {}) {
  const openapiVer = typeof rawDoc?.openapi === "string" ? rawDoc.openapi.trim() : null;
  const swaggerVer = typeof rawDoc?.swagger === "string" ? rawDoc.swagger.trim() : null;
  if (!openapiVer && !swaggerVer) {
    throw new SpecParseError("NOT_OPENAPI", "Document is missing 'openapi' (3.x) or 'swagger' (2.0) version field");
  }
  const isSwagger2 = Boolean(swaggerVer && !openapiVer);
  if (isSwagger2 && !swaggerVer.startsWith("2.")) {
    throw new SpecParseError("UNSUPPORTED_VERSION", `Unsupported Swagger version: ${swaggerVer}`);
  }
  if (!isSwagger2 && !/^3\.[01]/.test(openapiVer)) {
    throw new SpecParseError("UNSUPPORTED_VERSION", `Unsupported OpenAPI version: ${openapiVer}`);
  }

  const doc = resolveRefs ? resolveInternalRefs(rawDoc) : rawDoc;
  const info = doc.info && typeof doc.info === "object" ? doc.info : {};

  let servers = [];
  if (!isSwagger2 && Array.isArray(doc.servers)) {
    servers = doc.servers
      .filter((s) => s && typeof s.url === "string")
      .map((s) => String(s.url));
  } else if (isSwagger2) {
    const schemes = Array.isArray(doc.schemes) && doc.schemes.length > 0 ? doc.schemes : [];
    const host = typeof doc.host === "string" ? doc.host : "";
    const basePath = typeof doc.basePath === "string" ? doc.basePath : "";
    for (const sc of schemes) {
      servers.push(`${sc}://${host || "example.com"}${basePath}`);
    }
  }

  const securitySchemes = isSwagger2
    ? (doc.securityDefinitions && typeof doc.securityDefinitions === "object" ? doc.securityDefinitions : {})
    : (doc.components?.securitySchemes && typeof doc.components.securitySchemes === "object"
        ? doc.components.securitySchemes
        : {});

  const globalSecurity = Array.isArray(doc.security) ? doc.security : null;
  const globalProduces = isSwagger2 && Array.isArray(doc.produces) ? doc.produces : [];
  const schemasObj = isSwagger2
    ? (rawDoc.definitions && typeof rawDoc.definitions === "object" ? rawDoc.definitions : {})
    : (rawDoc.components?.schemas && typeof rawDoc.components.schemas === "object"
        ? rawDoc.components.schemas
        : {});

  const paths = doc.paths && typeof doc.paths === "object" ? doc.paths : {};
  const operations = [];
  const endpointCount = Object.keys(paths).length;

  for (const [pathKey, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== "object") continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!op || typeof op !== "object") continue;
      const opParams = Array.isArray(op.parameters) ? op.parameters : [];
      const mergedMap = new Map();
      for (const p of [...sharedParams, ...opParams]) {
        const norm = normalizeParameter(p);
        if (!norm || !norm.name) continue;
        if (isSwagger2 && (norm.in === "body" || norm.in === "formData")) continue;
        mergedMap.set(`${norm.in}:${norm.name}`, norm);
      }

      const hasOpSecurity = Object.prototype.hasOwnProperty.call(op, "security") && Array.isArray(op.security);
      const effectiveSecurity = hasOpSecurity ? op.security : (globalSecurity ?? []);

      operations.push({
        path: pathKey,
        method: method.toUpperCase(),
        operationId: typeof op.operationId === "string" && op.operationId.trim() ? op.operationId.trim() : null,
        summary: typeof op.summary === "string" ? op.summary.trim() : "",
        description: typeof op.description === "string" ? op.description.trim() : "",
        deprecated: Boolean(op.deprecated),
        parameters: Array.from(mergedMap.values()),
        requestBody: normalizeRequestBody(op, isSwagger2),
        responses: normalizeResponses(op, isSwagger2, globalProduces),
        effectiveSecurity,
        explicitEmptySecurity: hasOpSecurity && op.security.length === 0,
      });
    }
  }

  return {
    specKind: isSwagger2 ? "swagger" : "openapi",
    specVersion: isSwagger2 ? `swagger ${swaggerVer}` : `openapi ${openapiVer}`,
    title: typeof info.title === "string" && info.title.trim() ? info.title.trim() : "Untitled API",
    apiVersion: typeof info.version === "string" && info.version.trim() ? info.version.trim() : "unknown",
    servers,
    securitySchemes,
    globalSecurity,
    schemasCount: Object.keys(schemasObj).length,
    endpointCount,
    operations,
  };
}
