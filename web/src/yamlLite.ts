// A minimal, hand-rolled YAML-lite reader/writer for internal/intent's
// Document shape, used by the take-over wizard (Takeover.tsx) to edit a
// handful of fields in a document it otherwise passes through untouched.
//
// PUT /takeover/intent takes a whole document, not a field-level patch (that
// is the Network screen's PatchNetwork route, which the wizard does not
// have — Task 10 gave it the whole-document form instead). The document
// intent.Defaults renders carries sections the wizard never shows (dns,
// protect, devices, rules, vpn, security…), so editing it by fully decoding
// into typed structs and re-encoding — the way a real YAML library would —
// risks silently dropping or reshaping fields the wizard does not model.
//
// Pulling in an npm YAML dependency was considered and rejected: none is
// declared in web/package.json (the "yaml" line visible in
// package-lock.json is a transitive dependency of a dev tool, not hoisted
// for import, and adding a real one is a package.json/lockfile change no
// task's file list includes yet). Instead, every node keeps its original
// identity: a mapping is a Map (insertion order preserved, so nothing this
// screen does not touch moves or disappears), a sequence is a plain array,
// and a scalar is a string, number, boolean or null. The reader accepts
// both the flow style Takeover.test.tsx's own fixtures use ({a: b, c:
// [1,2]}) and the block style Document.YAML() actually emits in production
// (indentation-based, "- key: value" list items, go.yaml.in/yaml/v3's own
// style — verified against a real `intent.Defaults(...).YAML()` dump, kept
// as web/src/testdata/defaults-hap-ax3.yaml and exercised by
// yamlLite.test.ts's round-trip table test). The writer always emits its
// own simple block style — the exact formatting need not round-trip, only
// the data, since the far end re-parses with go.yaml.in/yaml/v3.
//
// Known limits: no anchors/aliases, no literal/folded block scalars (| or
// >), no multi-document streams, and a flow value ({...} or [...]) must fit
// on one line — internal/intent's own encoder never emits any of those. A
// block *sequence* item that is a bare, unquoted word matching
// /^[A-Za-z_][\w-]*:( |$)/ is read as a one-field mapping rather than a
// literal string — this matches real YAML's own rule (an unquoted
// "foo: bar" list item is a mapping there too; a literal string with that
// shape must be quoted, exactly as any real YAML author already has to do,
// and internal/intent's own generated documents never need to). A *block
// mapping* value containing a literal ": " is not ambiguous and parses
// correctly (yamlLite.test.ts has a case for exactly this), because only
// the first ": " on the line is ever treated as the key/value separator.
export type Scalar = string | number | boolean | null;
export type YNode = Scalar | YNode[] | YMap;
export type YMap = Map<string, YNode>;

type Line = { indent: number; text: string };

function preprocess(yaml: string): Line[] {
  return yaml
    .split("\n")
    .map((l) => l.replace(/\s+$/, ""))
    .filter((l) => l.trim() !== "" && !l.trim().startsWith("#"))
    .map((l) => {
      const indent = l.length - l.replace(/^ */, "").length;
      return { indent, text: l.slice(indent) };
    });
}

function isDash(text: string): boolean {
  return text === "-" || text.startsWith("- ");
}

function looksLikeKeyValue(rest: string): boolean {
  return /^[A-Za-z_][\w-]*:( |$)/.test(rest);
}

// findKeyColon finds the colon that separates a block mapping line's key
// from its value: the first ":" followed by a space or end of line. Every
// key in internal/intent's schema is a simple bare word, so the *first*
// qualifying colon on the line is always the right one — a value
// containing its own ": " (see the "Known limits" note above) is never
// mistaken for a second key, because nothing after the first match is
// re-examined.
function findKeyColon(text: string): number {
  for (let i = 0; i < text.length; i++) {
    if (text[i] === ":" && (i === text.length - 1 || text[i + 1] === " ")) return i;
  }
  return -1;
}

function parseScalar(raw: string): Scalar {
  const t = raw.trim();
  if (t === "" || t === "null" || t === "~") return null;
  if (t === "true") return true;
  if (t === "false") return false;
  if (/^-?\d+$/.test(t)) return parseInt(t, 10);
  if (/^-?\d+\.\d+$/.test(t)) return parseFloat(t);
  if (t.length >= 2 && ((t[0] === '"' && t[t.length - 1] === '"') || (t[0] === "'" && t[t.length - 1] === "'"))) {
    return unquote(t);
  }
  return t;
}

// unquote unescapes an already-delimited token (t[0] and t[t.length - 1]
// are the same quote character, found by scanQuoted or by a whole
// mapping-line's value being exactly one quoted token). Double-quoted
// honours \" and \\ via JSON's own escaping rules — a strict superset of
// what internal/intent ever emits, since JSON is valid YAML flow syntax
// already; single-quoted honours YAML's own '' for an embedded quote.
function unquote(t: string): string {
  if (t[0] === '"') {
    try {
      return JSON.parse(t) as string;
    } catch {
      return t.slice(1, -1);
    }
  }
  return t.slice(1, -1).replaceAll("''", "'");
}

function unquoteBare(t: string): string {
  if (t.length >= 2 && ((t[0] === '"' && t[t.length - 1] === '"') || (t[0] === "'" && t[t.length - 1] === "'"))) {
    return unquote(t);
  }
  return t;
}

// scanQuoted finds the *true* closing quote starting at s[i] (a quote
// character), honouring escapes so an embedded delimiter never ends the
// scan early: \" and \\ inside a double-quoted value (any backslash simply
// protects the next character, matching JSON's own escaping, which is what
// unquote() then decodes with), '' inside a single-quoted one. Throws
// rather than returning a truncated, wrong scan if the string is never
// closed — the caller is expected to treat that as "this document does not
// parse", never to spin.
function scanQuoted(s: string, i: number): [string, number] {
  const q = s[i];
  let j = i + 1;
  while (j < s.length) {
    if (q === '"' && s[j] === "\\" && j + 1 < s.length) {
      j += 2;
      continue;
    }
    if (q === "'" && s[j] === "'" && s[j + 1] === "'") {
      j += 2;
      continue;
    }
    if (s[j] === q) break;
    j++;
  }
  if (j >= s.length) throw new Error(`yamlLite: unterminated ${q === '"' ? "double" : "single"}-quoted string`);
  return [unquote(s.slice(i, j + 1)), j + 1];
}

// parseFlow reads a JSON-ish flow value ({...}, [...], a quoted string, or a
// bare scalar) starting at s[i], returning the value and the index just
// past it. Both the {...} and [...] loops are bounded: a document missing
// its closing delimiter throws instead of spinning forever re-reading the
// same exhausted position.
function parseFlow(s: string, i: number): [YNode, number] {
  while (s[i] === " ") i++;
  if (s[i] === "{") {
    i++;
    const m: YMap = new Map();
    for (;;) {
      while (s[i] === " " || s[i] === ",") i++;
      if (i >= s.length) throw new Error("yamlLite: unterminated {");
      if (s[i] === "}") {
        i++;
        break;
      }
      const start = i;
      while (i < s.length && s[i] !== ":") i++;
      if (i >= s.length) throw new Error("yamlLite: unterminated {");
      const key = unquoteBare(s.slice(start, i).trim());
      i++; // skip ':'
      while (s[i] === " ") i++;
      const [val, ni] = parseFlow(s, i);
      m.set(key, val);
      i = ni;
      while (s[i] === " ") i++;
      if (s[i] === ",") i++;
    }
    return [m, i];
  }
  if (s[i] === "[") {
    i++;
    const arr: YNode[] = [];
    for (;;) {
      while (s[i] === " " || s[i] === ",") i++;
      if (i >= s.length) throw new Error("yamlLite: unterminated [");
      if (s[i] === "]") {
        i++;
        break;
      }
      const [val, ni] = parseFlow(s, i);
      arr.push(val);
      i = ni;
      while (s[i] === " ") i++;
      if (s[i] === ",") i++;
    }
    return [arr, i];
  }
  if (s[i] === '"' || s[i] === "'") {
    return scanQuoted(s, i);
  }
  const start = i;
  while (i < s.length && s[i] !== "," && s[i] !== "}" && s[i] !== "]") i++;
  return [parseScalar(s.slice(start, i)), i];
}

function parseBlockMapping(lines: Line[], start: number, indent: number): [YMap, number] {
  const m: YMap = new Map();
  let i = start;
  while (i < lines.length && lines[i].indent === indent && !isDash(lines[i].text)) {
    const text = lines[i].text;
    const ci = findKeyColon(text);
    if (ci < 0) {
      i++;
      continue;
    }
    const key = text.slice(0, ci).trim();
    const rest = text.slice(ci + 1).trim();
    i++;
    if (rest === "") {
      if (i < lines.length && lines[i].indent > indent) {
        const childIndent = lines[i].indent;
        if (isDash(lines[i].text)) {
          const [seq, ni] = parseBlockSequence(lines, i, childIndent);
          m.set(key, seq);
          i = ni;
        } else {
          const [child, ni] = parseBlockMapping(lines, i, childIndent);
          m.set(key, child);
          i = ni;
        }
      } else {
        m.set(key, null);
      }
      continue;
    }
    if (rest[0] === "{" || rest[0] === "[" || rest[0] === '"' || rest[0] === "'") {
      m.set(key, parseFlow(rest, 0)[0]);
      continue;
    }
    m.set(key, parseScalar(rest));
  }
  return [m, i];
}

function parseBlockSequence(lines: Line[], start: number, indent: number): [YNode[], number] {
  const arr: YNode[] = [];
  let i = start;
  while (i < lines.length && lines[i].indent === indent && isDash(lines[i].text)) {
    const text = lines[i].text;
    const rest = text === "-" ? "" : text.slice(2);
    i++;
    if (rest === "") {
      if (i < lines.length && lines[i].indent > indent) {
        const childIndent = lines[i].indent;
        if (isDash(lines[i].text)) {
          const [seq, ni] = parseBlockSequence(lines, i, childIndent);
          arr.push(seq);
          i = ni;
        } else {
          const [child, ni] = parseBlockMapping(lines, i, childIndent);
          arr.push(child);
          i = ni;
        }
      } else {
        arr.push(null);
      }
      continue;
    }
    if (rest[0] === "{" || rest[0] === "[" || rest[0] === '"' || rest[0] === "'") {
      arr.push(parseFlow(rest, 0)[0]);
      continue;
    }
    if (looksLikeKeyValue(rest)) {
      // Production's own style (go.yaml.in/yaml/v3, block sequences of
      // mappings): the first field rides the dash line itself, e.g.
      // "- key: home", and the rest of that mapping follows on later lines
      // indented to align with where "key" started. Re-inject the dash
      // line's remainder as if it were an ordinary mapping line at that
      // virtual indent, then let parseBlockMapping read the rest of the
      // real lines that actually follow it.
      const virtualIndent = indent + 2;
      const synthetic: Line[] = [{ indent: virtualIndent, text: rest }, ...lines.slice(i)];
      const [m, consumed] = parseBlockMapping(synthetic, 0, virtualIndent);
      arr.push(m);
      i += consumed - 1;
      continue;
    }
    arr.push(parseScalar(rest));
  }
  return [arr, i];
}

export function parseYamlDocument(text: string): YMap {
  const lines = preprocess(text);
  if (lines.length === 0) return new Map();
  return parseBlockMapping(lines, 0, lines[0].indent)[0];
}

export function isMap(v: YNode | undefined): v is YMap {
  return v instanceof Map;
}
export function isArr(v: YNode | undefined): v is YNode[] {
  return Array.isArray(v);
}

function yamlScalar(v: Scalar): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return String(v);
  return JSON.stringify(v);
}

export function stringifyYaml(node: YMap, indent = 0): string {
  const pad = " ".repeat(indent);
  const lines: string[] = [];
  for (const [k, v] of node) {
    if (isMap(v)) {
      lines.push(v.size === 0 ? `${pad}${k}: {}` : `${pad}${k}:\n${stringifyYaml(v, indent + 2)}`);
    } else if (isArr(v)) {
      lines.push(v.length === 0 ? `${pad}${k}: []` : `${pad}${k}:\n${stringifySeq(v, indent + 2)}`);
    } else {
      lines.push(`${pad}${k}: ${yamlScalar(v)}`);
    }
  }
  return lines.join("\n");
}

function stringifySeq(arr: YNode[], indent: number): string {
  const pad = " ".repeat(indent);
  return arr
    .map((item) => {
      if (isMap(item)) return item.size === 0 ? `${pad}- {}` : `${pad}-\n${stringifyYaml(item, indent + 2)}`;
      if (isArr(item)) return item.length === 0 ? `${pad}- []` : `${pad}-\n${stringifySeq(item, indent + 2)}`;
      return `${pad}- ${yamlScalar(item)}`;
    })
    .join("\n");
}

export function findByKey(list: YNode | undefined, key: string): YMap | undefined {
  if (!isArr(list)) return undefined;
  for (const item of list) {
    if (isMap(item) && item.get("key") === key) return item;
  }
  return undefined;
}

export function asStr(v: YNode | undefined): string {
  return typeof v === "string" ? v : "";
}
