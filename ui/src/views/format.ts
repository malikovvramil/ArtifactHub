// Re-indents JSON and XML by moving characters around. Nothing is parsed into a
// document or run, and every value keeps its own characters (long numbers too).
// The text comes from evidence, so both walks are linear and the indent is capped.

export type Kind = "JSON" | "XML";

export function formatKind(text: string): Kind | null {
  const start = text.slice(0, 2000).trimStart();
  if (/^\{\s*["}]/.test(start) || /^\[\s*([[{\]"\d-]|true|false|null)/.test(start)) return "JSON";
  if (/^<(!doctype\s+html|html|head|body)\b/i.test(start)) return null;
  return /^<[?!A-Za-z_]/.test(start) ? "XML" : null;
}

const indent = (depth: number) => "  ".repeat(Math.min(Math.max(depth, 0), 24));

const valid = (text: string) => {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
};

/** null: not JSON (nor one JSON value per line). A cut-off file can not be checked. */
function json(text: string, truncated: boolean): string | null {
  if (!truncated && !valid(text) && !text.split("\n").every((line) => !line.trim() || valid(line))) return null;
  const tokens = text.match(/"[^"\\]*(?:\\.[^"\\]*)*"?|[{}[\]:,]|[^\s"{}[\]:,]+/g) ?? [];
  const out: string[] = [];
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (depth === 0 && i > 0 && !",:}]".includes(token)) out.push("\n");
    if (token === "{" || token === "[") {
      const close = token === "{" ? "}" : "]";
      if (tokens[i + 1] === close) {
        out.push(token, close);
        i++;
      } else out.push(token, "\n", indent(++depth));
    } else if (token === "}" || token === "]") out.push("\n", indent(--depth), token);
    else if (token === ",") out.push(",\n", indent(depth));
    else if (token === ":") out.push(": ");
    else out.push(token);
  }
  return out.join("");
}

/** Where the markup that starts at `at` ends. */
function markupEnd(text: string, at: number): number {
  const closer = text.startsWith("<!--", at) ? "-->" : text.startsWith("<![CDATA[", at) ? "]]>" : text.startsWith("<?", at) ? "?>" : "";
  if (closer) {
    const found = text.indexOf(closer, at + 2);
    return found < 0 ? text.length : found + closer.length;
  }
  let quote = "";
  for (let i = at + 1; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (c === ">") return i + 1;
    else if (c === "<") return i;
  }
  return text.length;
}

function xml(text: string): string {
  const parts: string[] = [];
  for (let at = 0; at < text.length; ) {
    let end = text[at] === "<" ? markupEnd(text, at) : text.indexOf("<", at);
    if (end < 0) end = text.length;
    parts.push(text.slice(at, end));
    at = end;
  }
  const isMarkup = (p: string) => p.startsWith("<");
  const isClose = (p?: string) => !!p && p.startsWith("</");
  const isOpen = (p: string) => /^<[^/!?]/.test(p) && p.endsWith(">") && !p.endsWith("/>");
  const out: string[] = [];
  let depth = 0;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (!isMarkup(part)) {
      if (part.trim()) out.push(indent(depth) + part.trim());
    } else if (isClose(part)) out.push(indent(--depth) + part);
    else if (isOpen(part) && isClose(parts[i + 1])) out.push(indent(depth) + part + parts[++i]);
    else if (isOpen(part) && i + 1 < parts.length && !isMarkup(parts[i + 1]) && isClose(parts[i + 2])) {
      // An element holding only text stays on one line, with that text untouched.
      out.push(indent(depth) + part + parts[++i] + parts[++i]);
    } else {
      out.push(indent(depth) + part);
      if (isOpen(part)) depth++;
    }
    depth = Math.max(depth, 0);
  }
  return out.join("\n");
}

export const format = (text: string, kind: Kind, truncated: boolean) => (kind === "JSON" ? json(text, truncated) : xml(text));
