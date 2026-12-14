// Compiles the Markdown of an Astro content collection entry into a
// `webpagex.blocks.v1` body. It handles the subset that maps one to one onto
// core blocks and refuses everything else with a line number, so nothing is
// silently dropped or turned into HTML:
//
//   ## to ###### headings      -> core/heading (level 2-6; the title is frontmatter)
//   paragraphs                 -> core/paragraph
//   - / * / + and 1. lists     -> core/list, nested by indentation
//   > quotes                   -> core/quote
//   ``` fenced code            -> core/code
//   --- / *** / ___            -> core/separator
//   **bold** *italic* _italic_ ~~struck~~ `code` [text](https://...) and
//   trailing-backslash or two-space hard breaks inside text.
//
// Images, HTML, tables, reference links and relative links are refused for now.

export class MarkdownError extends Error {
  constructor(line, message) {
    super(`line ${line}: ${message}`);
    this.name = "MarkdownError";
    this.line = line;
  }
}

const LIMITS = Object.freeze({ blocks: 256, inlineNodes: 128, listItems: 64, listChildren: 32, depth: 8, textValue: 4096, codeChars: 65536 });

// ---------------------------------------------------------------------------
// Frontmatter: a small YAML subset (scalars, quoted strings, flow lists).

function parseScalar(raw, line) {
  const value = raw.trim();
  if (value === "") return "";
  if (value.startsWith("[")) {
    if (!value.endsWith("]")) throw new MarkdownError(line, "unterminated list in frontmatter");
    const inner = value.slice(1, -1).trim();
    return inner === "" ? [] : inner.split(",").map(item => parseScalar(item, line));
  }
  if ((value.startsWith('"') && value.endsWith('"') && value.length >= 2)) {
    try {
      return JSON.parse(value);
    } catch {
      throw new MarkdownError(line, "invalid double-quoted string in frontmatter");
    }
  }
  if (value.startsWith("'") && value.endsWith("'") && value.length >= 2) return value.slice(1, -1).replaceAll("''", "'");
  if (value === "true") return true;
  if (value === "false") return false;
  if (/^-?\d+$/.test(value)) return Number(value);
  return value;
}

/** Splits `---` frontmatter from the body. Returns { data, body, bodyStartLine }. */
export function splitFrontmatter(source) {
  const text = source.replace(/^﻿/, "").replace(/\r\n?/g, "\n");
  if (!text.startsWith("---\n")) return { data: {}, body: text, bodyStartLine: 1 };
  const end = text.indexOf("\n---", 3);
  if (end === -1 || (text[end + 4] !== "\n" && text[end + 4] !== undefined)) throw new MarkdownError(1, "frontmatter is not closed with ---");
  const data = Object.create(null);
  const lines = text.slice(4, end + 1).split("\n");
  lines.forEach((raw, index) => {
    const line = index + 2;
    if (raw.trim() === "" || raw.trimStart().startsWith("#")) return;
    const match = /^([A-Za-z][A-Za-z0-9_]*):(.*)$/.exec(raw);
    if (!match) throw new MarkdownError(line, "frontmatter lines must be `key: value`");
    if (Object.hasOwn(data, match[1])) throw new MarkdownError(line, `frontmatter key ${match[1]} appears twice`);
    data[match[1]] = parseScalar(match[2], line);
  });
  const bodyStart = end + 4 + (text[end + 4] === "\n" ? 1 : 0);
  return { data: { ...data }, body: text.slice(bodyStart), bodyStartLine: text.slice(0, bodyStart).split("\n").length };
}

// ---------------------------------------------------------------------------
// Inline content

const SAFE_URI = /^https?:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?::[1-9][0-9]{0,4})?\/[^\s?#]*(?:\?[^\s#]+)?$/;

function normalizeHref(href, line) {
  let url;
  try {
    url = new URL(href);
  } catch {
    throw new MarkdownError(line, `link target ${JSON.stringify(href)} must be an absolute http(s) URL`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new MarkdownError(line, `link target ${JSON.stringify(href)} must be http(s)`);
  if (url.username || url.password) throw new MarkdownError(line, "link targets must not contain credentials");
  url.hash = "";
  const normalized = url.href;
  if (normalized.length > 2048 || !/^[\x21-\x7e]+$/.test(normalized) || !SAFE_URI.test(normalized)) {
    throw new MarkdownError(line, `link target ${JSON.stringify(href)} is not a public http(s) URL`);
  }
  return normalized;
}

const MARKS = [
  ["**", "bold"],
  ["__", "bold"],
  ["~~", "strikethrough"],
  ["*", "italic"],
  ["_", "italic"],
];

/**
 * Finds where an emphasis run opened with `token` closes. A run of the same
 * character closes it only when its length fits: `*` closes on a single `*`
 * (or the last of `***`), `**` on a double (or the last two of `***`).
 */
function findClose(source, from, token) {
  const ch = token[0];
  let j = from;
  while (j < source.length) {
    if (source[j] === "\\") {
      j += 2;
      continue;
    }
    if (source[j] === "`") {
      const fence = /^`+/.exec(source.slice(j))[0];
      const end = source.indexOf(fence, j + fence.length);
      j = end === -1 ? j + fence.length : end + fence.length;
      continue;
    }
    if (source[j] !== ch) {
      j += 1;
      continue;
    }
    let run = 1;
    while (source[j + run] === ch) run += 1;
    if (run === token.length) return j;
    if (run === 3) return j + 3 - token.length;
    j += run;
  }
  return -1;
}

/** Parses one paragraph's text (lines joined with \n) into inline nodes. */
export function parseInline(text, line) {
  const nodes = [];
  const push = (value, marks) => {
    if (value === "") return;
    const previous = nodes.at(-1);
    const same = previous?.type === "text" && ["bold", "italic", "strikethrough", "code"].every(mark => Boolean(previous[mark]) === Boolean(marks[mark]));
    if (same && previous.value.length + value.length <= LIMITS.textValue) previous.value += value;
    else {
      for (let start = 0; start < value.length; start += LIMITS.textValue) {
        const node = { type: "text", value: value.slice(start, start + LIMITS.textValue) };
        for (const mark of ["bold", "italic", "strikethrough", "code"]) if (marks[mark]) node[mark] = true;
        nodes.push(node);
      }
    }
  };

  const walk = (source, marks) => {
    let buffer = "";
    let i = 0;
    const flush = () => {
      push(buffer, marks);
      buffer = "";
    };
    while (i < source.length) {
      const rest = source.slice(i);
      if (rest.startsWith("\\\n") || /^ {2,}\n/.test(rest)) {
        flush();
        nodes.push({ type: "hard-break" });
        i += rest.startsWith("\\") ? 2 : /^ +\n/.exec(rest)[0].length;
        continue;
      }
      if (source[i] === "\n") {
        buffer += " ";
        i += 1;
        continue;
      }
      if (source[i] === "\\" && i + 1 < source.length && /[!-/:-@[-`{-~]/.test(source[i + 1])) {
        buffer += source[i + 1];
        i += 2;
        continue;
      }
      if (rest.startsWith("![")) throw new MarkdownError(line, "images are not supported yet");
      if (source[i] === "<" && /^<\/?[A-Za-z!]/.test(rest)) throw new MarkdownError(line, "inline HTML is not supported");
      if (source[i] === "`") {
        const fence = /^`+/.exec(rest)[0];
        const close = source.indexOf(fence, i + fence.length);
        if (close === -1) throw new MarkdownError(line, "unclosed inline code");
        flush();
        let code = source.slice(i + fence.length, close).replaceAll("\n", " ");
        if (code.startsWith(" ") && code.endsWith(" ") && code.trim() !== "") code = code.slice(1, -1);
        push(code, { ...marks, code: true });
        i = close + fence.length;
        continue;
      }
      if (source[i] === "[") {
        const link = /^\[([^\]\n]*(?:\n[^\]\n]*)*)\]\(([^()\s]+)(?:\s+"([^"]*)")?\)/.exec(rest);
        if (!link) throw new MarkdownError(line, "only inline links of the form [text](https://...) are supported");
        if (marks.code) throw new MarkdownError(line, "links inside code are not supported");
        flush();
        const label = link[1].replace(/\s*\n\s*/g, " ").trim();
        if (label === "") throw new MarkdownError(line, "links need text");
        const node = { type: "link", href: normalizeHref(link[2], line), text: label.slice(0, 2048) };
        if (link[3]) node.title = link[3].slice(0, 300);
        nodes.push(node);
        i += link[0].length;
        continue;
      }
      const mark = MARKS.find(([token]) => rest.startsWith(token));
      if (mark) {
        const [token, name] = mark;
        const close = findClose(source, i + token.length, token);
        const inner = close === -1 ? "" : source.slice(i + token.length, close);
        const wordInside = token.startsWith("_") && /\w/.test(source[i - 1] ?? "");
        if (close !== -1 && inner.trim() !== "" && !/^\s/.test(inner) && !/\s$/.test(inner) && !wordInside) {
          flush();
          walk(inner, { ...marks, [name]: true });
          i = close + token.length;
          continue;
        }
      }
      buffer += source[i];
      i += 1;
    }
    flush();
  };

  walk(text, {});
  while (nodes.at(-1)?.type === "hard-break") nodes.pop();
  while (nodes[0]?.type === "hard-break") nodes.shift();
  if (nodes.length === 0) throw new MarkdownError(line, "empty text");
  if (nodes.length > LIMITS.inlineNodes) throw new MarkdownError(line, `more than ${LIMITS.inlineNodes} inline pieces in one block`);
  const first = nodes[0];
  if (first.type === "text") first.value = first.value.replace(/^\s+/, "");
  const last = nodes.at(-1);
  if (last.type === "text") last.value = last.value.replace(/\s+$/, "");
  return nodes.filter(node => node.type !== "text" || node.value !== "");
}

// ---------------------------------------------------------------------------
// Blocks

const HEADING = /^(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$/;
const FENCE = /^(`{3,}|~{3,})[ \t]*([^\s`]*)[ \t]*$/;
const RULE = /^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$/;
const ITEM = /^( *)([-*+]|\d{1,9}[.)])[ \t]+(.*)$/;

function isBlank(text) {
  return text.trim() === "";
}

function startsBlock(text) {
  return HEADING.test(text) || FENCE.test(text) || RULE.test(text) || ITEM.test(text) || text.startsWith(">") || /^\s*</.test(text) || /^\s*\|/.test(text);
}

/** Parses list lines starting at `index` into a core/list block. */
function parseList(lines, index, firstLine) {
  const top = ITEM.exec(lines[index]);
  const ordered = /\d/.test(top[2]);
  const baseIndent = top[1].length;
  const entries = [];
  let i = index;
  while (i < lines.length) {
    const text = lines[i];
    if (isBlank(text)) {
      // A blank line ends the list unless the next line continues it.
      const next = lines[i + 1];
      const nextItem = next === undefined ? null : ITEM.exec(next);
      if (nextItem && nextItem[1].length >= baseIndent && /\d/.test(nextItem[2]) === ordered) {
        i += 1;
        continue;
      }
      break;
    }
    const item = ITEM.exec(text);
    if (item && item[1].length >= baseIndent) {
      if (item[1].length === baseIndent && /\d/.test(item[2]) !== ordered) break;
      entries.push({ indent: item[1].length, ordered: /\d/.test(item[2]), number: Number.parseInt(item[2], 10), text: item[3], line: firstLine + i });
      i += 1;
      continue;
    }
    if (entries.length > 0 && /^\s+\S/.test(text) && !startsBlock(text.trimStart())) {
      entries.at(-1).text += `\n${text.trim()}`;
      i += 1;
      continue;
    }
    if (entries.length > 0 && !startsBlock(text)) {
      entries.at(-1).text += `\n${text.trim()}`;
      i += 1;
      continue;
    }
    break;
  }

  const build = (start, indent, depth) => {
    if (depth > LIMITS.depth) throw new MarkdownError(entries[start].line, "lists nest too deeply");
    const items = [];
    let k = start;
    while (k < entries.length && entries[k].indent >= indent) {
      const entry = entries[k];
      if (entry.indent > indent) throw new MarkdownError(entry.line, "a nested list item needs a parent item");
      const item = { content: parseInline(entry.text, entry.line) };
      k += 1;
      if (k < entries.length && entries[k].indent > indent) {
        const nested = build(k, entries[k].indent, depth + 1);
        if (nested.items.length > LIMITS.listChildren) throw new MarkdownError(entries[k].line, `more than ${LIMITS.listChildren} nested items`);
        item.children = nested.items;
        k = nested.next;
      }
      items.push(item);
    }
    if (items.length > LIMITS.listItems) throw new MarkdownError(entries[start].line, `more than ${LIMITS.listItems} items in one list`);
    return { items, next: k };
  };

  const { items } = build(0, baseIndent, 1);
  const block = { type: "core/list", version: 1, ordered, items };
  if (ordered && entries[0].number !== 1) {
    if (entries[0].number < 1 || entries[0].number > 10000) throw new MarkdownError(entries[0].line, "an ordered list must start between 1 and 10000");
    block.start = entries[0].number;
  }
  return { block, next: i };
}

/**
 * Compiles Markdown (without frontmatter) to a webpagex.blocks.v1 body.
 * `firstLine` is the source line number of the first body line, for errors.
 */
export function compileMarkdown(markdown, { firstLine = 1 } = {}) {
  const lines = markdown.replace(/\r\n?/g, "\n").split("\n");
  const blocks = [];
  let i = 0;
  while (i < lines.length) {
    const text = lines[i];
    const line = firstLine + i;
    if (isBlank(text)) {
      i += 1;
      continue;
    }
    if (/^\s*</.test(text)) throw new MarkdownError(line, "HTML blocks are not supported");
    if (/^\s*\|/.test(text)) throw new MarkdownError(line, "tables are not supported yet");
    if (/^\s*\[[^\]]+\]:\s/.test(text)) throw new MarkdownError(line, "reference-style link definitions are not supported");
    if (/^ {4,}\S/.test(text) || text.startsWith("\t")) throw new MarkdownError(line, "indented code is not supported; use a ``` fence");
    const fence = FENCE.exec(text);
    if (!fence && /^(?:`{3,}|~{3,})/.test(text)) throw new MarkdownError(line, "a code fence may name one language and nothing else");
    if (fence) {
      const close = lines.findIndex((candidate, index) => index > i && candidate.trim().startsWith(fence[1][0].repeat(fence[1].length)) && /^[`~]+$/.test(candidate.trim()));
      if (close === -1) throw new MarkdownError(line, "unclosed code fence");
      const code = lines.slice(i + 1, close).join("\n");
      if (code.length > LIMITS.codeChars) throw new MarkdownError(line, `code blocks are limited to ${LIMITS.codeChars} characters`);
      const block = { type: "core/code", version: 1, code };
      if (fence[2] !== "") {
        const language = fence[2].toLowerCase();
        if (!/^[a-z0-9]+(?:[-+.#][a-z0-9]+)*$/.test(language) || language.length > 48) throw new MarkdownError(line, `unsupported code language ${JSON.stringify(fence[2])}`);
        block.language = language;
      }
      blocks.push(block);
      i = close + 1;
      continue;
    }
    if (RULE.test(text)) {
      blocks.push({ type: "core/separator", version: 1 });
      i += 1;
      continue;
    }
    const heading = HEADING.exec(text);
    if (heading) {
      if (heading[1].length === 1) throw new MarkdownError(line, "use the title frontmatter instead of a level-1 heading");
      blocks.push({ type: "core/heading", version: 1, level: heading[1].length, content: parseInline(heading[2], line) });
      i += 1;
      continue;
    }
    if (ITEM.test(text)) {
      if (ITEM.exec(text)[1].length > 3) throw new MarkdownError(line, "a list must start at the left margin");
      const { block, next } = parseList(lines, i, firstLine);
      blocks.push(block);
      i = next;
      continue;
    }
    if (text.startsWith(">")) {
      const quoted = [];
      while (i < lines.length && lines[i].startsWith(">")) {
        quoted.push(lines[i].replace(/^> ?/, ""));
        i += 1;
      }
      if (quoted.some(q => q.startsWith(">") || startsBlock(q))) throw new MarkdownError(line, "quotes may hold only text");
      const parts = quoted.join("\n").split(/\n\s*\n/);
      const block = { type: "core/quote", version: 1, content: parseInline(parts[0], line) };
      if (parts.length === 2 && /^(?:--|—)\s*/.test(parts[1])) block.citation = parseInline(parts[1].replace(/^(?:--|—)\s*/, ""), line);
      else if (parts.length > 1) throw new MarkdownError(line, "a quote may hold one paragraph and an optional `-- citation`");
      blocks.push(block);
      continue;
    }
    const paragraph = [];
    while (i < lines.length && !isBlank(lines[i]) && (paragraph.length === 0 || !startsBlock(lines[i]))) {
      if (/^(=+|-+)\s*$/.test(lines[i]) && paragraph.length > 0) throw new MarkdownError(firstLine + i, "setext headings are not supported; use ##");
      paragraph.push(lines[i]);
      i += 1;
    }
    blocks.push({ type: "core/paragraph", version: 1, content: parseInline(paragraph.join("\n"), line) });
  }
  if (blocks.length > LIMITS.blocks) throw new MarkdownError(firstLine, `more than ${LIMITS.blocks} blocks`);
  return { format: "webpagex.blocks.v1", blocks };
}
