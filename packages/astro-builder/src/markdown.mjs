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
//   **bold** *italic* _italic_ ~~struck~~ `code` [plain text](https://...),
//   common HTML entities, and trailing-backslash or two-space hard breaks.
//
// Images, HTML, tables, reference links, relative links, link fragments and
// blocks nested in list items are refused for now.

export class MarkdownError extends Error {
  constructor(line, message) {
    super(`line ${line}: ${message}`);
    this.name = "MarkdownError";
    this.line = line;
  }
}

const LIMITS = Object.freeze({ blocks: 256, inlineNodes: 128, listItems: 64, listChildren: 32, depth: 8, textValue: 4096, codeChars: 65536, inlineChars: 65536 });

// ---------------------------------------------------------------------------
// Frontmatter: a small YAML subset (scalars, quoted strings, flow lists).

/** Index of the quote that closes the string opening at value[0], or -1. */
function closingQuote(value) {
  const quote = value[0];
  for (let i = 1; i < value.length; i += 1) {
    if (quote === '"' && value[i] === "\\") i += 1;
    else if (value[i] === quote) {
      if (quote === "'" && value[i + 1] === "'") i += 1;
      else return i;
    }
  }
  return -1;
}

function afterValue(rest, line) {
  const trimmed = rest.trim();
  if (trimmed !== "" && !trimmed.startsWith("#")) throw new MarkdownError(line, `unexpected ${JSON.stringify(trimmed)} after a frontmatter value`);
}

function parseQuoted(value, line) {
  const end = closingQuote(value);
  if (end === -1) throw new MarkdownError(line, "unterminated quoted string in frontmatter");
  afterValue(value.slice(end + 1), line);
  if (value[0] === "'") return value.slice(1, end).replaceAll("''", "'");
  let parsed;
  try {
    parsed = JSON.parse(value.slice(0, end + 1));
  } catch {
    throw new MarkdownError(line, "invalid double-quoted string in frontmatter");
  }
  // "\uD800" alone is valid JSON but not text: the Site refuses it.
  if (!parsed.isWellFormed()) throw new MarkdownError(line, "a \\u escape in frontmatter leaves half of a surrogate pair");
  return parsed;
}

function parsePlain(value, line) {
  const plain = value.replace(/(?:^|\s+)#.*$/, "").trim();
  // YAML would read these as a block scalar, an anchor, an alias, a tag, a
  // flow map or a reserved indicator, not as the text they look like.
  if (/^[|>&*!%@`{]/.test(plain)) throw new MarkdownError(line, `frontmatter value ${JSON.stringify(plain.slice(0, 40))} needs quotes; block scalars, anchors, tags and maps are not supported`);
  if (plain === "true") return true;
  if (plain === "false") return false;
  if (/^-?\d+$/.test(plain)) return Number(plain);
  return plain;
}

function parseScalar(raw, line) {
  const value = raw.trim();
  if (value.startsWith('"') || value.startsWith("'")) return parseQuoted(value, line);
  if (value.startsWith("[")) {
    const items = [];
    let i = 1;
    let current = "";
    for (;;) {
      if (i >= value.length) throw new MarkdownError(line, "unterminated list in frontmatter");
      const ch = value[i];
      if (ch === '"' || ch === "'") {
        const end = closingQuote(value.slice(i));
        if (end === -1) throw new MarkdownError(line, "unterminated quoted string in frontmatter");
        current += value.slice(i, i + end + 1);
        i += end + 1;
      } else if (ch === "," || ch === "]") {
        const item = current.trim();
        if (/(?:^|\s)#/.test(item) && !item.startsWith('"') && !item.startsWith("'")) throw new MarkdownError(line, "a # comment inside a frontmatter list is not supported; put it after the closing ]");
        if (item !== "") items.push(item.startsWith('"') || item.startsWith("'") ? parseQuoted(item, line) : parsePlain(item, line));
        else if (ch === "," || items.length > 0) throw new MarkdownError(line, "empty item in a frontmatter list");
        current = "";
        i += 1;
        if (ch === "]") break;
      } else {
        current += ch;
        i += 1;
      }
    }
    afterValue(value.slice(i), line);
    return items;
  }
  return parsePlain(value, line);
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
  // new URL drops an empty user part ("https://@host/"), so look at the authority itself.
  if (url.username || url.password || /^[A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*@/.test(href)) throw new MarkdownError(line, "link targets must not contain credentials");
  if (url.hash !== "" || href.endsWith("#")) throw new MarkdownError(line, `link target ${JSON.stringify(href)} has a #fragment, which WebpageX links cannot hold`);
  const normalized = url.href;
  if (normalized.length > 2048 || !/^[\x21-\x7e]+$/.test(normalized) || !SAFE_URI.test(normalized)) {
    throw new MarkdownError(line, `link target ${JSON.stringify(href)} is not a public http(s) URL`);
  }
  return normalized;
}

const ENTITIES = Object.freeze({
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: "\u00a0", ndash: "\u2013", mdash: "\u2014",
  hellip: "\u2026", lsquo: "\u2018", rsquo: "\u2019", ldquo: "\u201c", rdquo: "\u201d", laquo: "\u00ab",
  raquo: "\u00bb", copy: "\u00a9", reg: "\u00ae", trade: "\u2122", middot: "\u00b7", times: "\u00d7",
  deg: "\u00b0", euro: "\u20ac", pound: "\u00a3", yen: "\u00a5", sect: "\u00a7", para: "\u00b6", shy: "\u00ad",
});

function decodeEntity(match, line) {
  if (match[3] !== undefined) {
    if (!Object.hasOwn(ENTITIES, match[3])) throw new MarkdownError(line, `the HTML entity &${match[3]}; is not supported; type the character itself`);
    return ENTITIES[match[3]];
  }
  const code = match[1] !== undefined ? Number.parseInt(match[1], 10) : Number.parseInt(match[2], 16);
  if (code === 0 || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) throw new MarkdownError(line, `${match[0]} is not a character`);
  return String.fromCodePoint(code);
}

/** A link's text: plain text only, since a link node carries no formatting. */
function plainLabel(raw, line) {
  const label = raw.replace(/\s*\n\s*/g, " ").trim();
  if (label === "") throw new MarkdownError(line, "links need text");
  const nodes = parseInline(label, line);
  if (nodes.some(node => node.type !== "text" || node.bold || node.italic || node.strikethrough || node.code)) {
    throw new MarkdownError(line, "link text must be plain; formatting and links inside it are not supported");
  }
  return nodes.map(node => node.value).join("");
}

const MARKS = [
  ["**", "bold"],
  ["__", "bold"],
  ["~~", "strikethrough"],
  ["*", "italic"],
  ["_", "italic"],
];

/** The length of the run of `ch` that starts at `at`, counting no further than `max`. */
function runLength(source, at, ch, max = Infinity) {
  let run = 0;
  while (run < max && source[at + run] === ch) run += 1;
  return run;
}

/** Where the run of `token`'s character at `at` (of length `run`) closes `token`, or -1. */
function closesAt(at, run, token) {
  if (run === token.length) return at;
  if (run === 3) return at + 3 - token.length;
  return -1;
}

/**
 * Finds where an emphasis run opened with `token` closes. A run of the same
 * character closes it only when its length fits: `*` closes on a single `*`
 * (or the last of `***`), `**` on a double (or the last two of `***`).
 * Backslash escapes and code spans are skipped.
 *
 * `memo` keeps each walk linear on text full of delimiters, whether they never
 * close or close only where the caller cannot use the close. Between `from`
 * and the next backslash or backtick there are only plain characters and
 * delimiter runs, so a scan from any later start before the run where the scan
 * from `from` stopped finds the same answer, except through the run the later
 * start opens in; and from a backslash or backtick on, a scan always reads the
 * text the same way, so its answer is kept by that position.
 */
function findClose(source, from, token, memo) {
  const ch = token[0];
  const known = memo.stretch.get(token);
  if (known && from >= known.from && from < known.to) {
    if (source[from] === ch) {
      // closesAt only tells runs of 1, 2, 3 and more apart, so a long run is not read to its end.
      const close = closesAt(from, runLength(source, from, ch, 4), token);
      if (close !== -1) return close;
    }
    return known.answer;
  }
  let j = from;
  // Plain stretch up to the first backslash or backtick.
  while (j < source.length && source[j] !== "\\" && source[j] !== "`") {
    if (source[j] !== ch) {
      j += 1;
      continue;
    }
    const run = runLength(source, j, ch);
    const close = closesAt(j, run, token);
    if (close !== -1) {
      memo.stretch.set(token, { from, to: j, answer: close });
      return close;
    }
    j += run;
  }
  const answer = scanFrom(source, j, token, memo);
  memo.stretch.set(token, { from, to: j, answer });
  return answer;
}

/** findClose from a backslash, a backtick or the end of the text, remembered by position. */
function scanFrom(source, start, token, memo) {
  let known = memo.fromSpecial.get(token);
  if (!known) {
    known = new Map();
    memo.fromSpecial.set(token, known);
  }
  if (known.has(start)) return known.get(start);
  const ch = token[0];
  const visited = [];
  let j = start;
  let answer = -1;
  while (j < source.length) {
    if (source[j] === "\\" || source[j] === "`") {
      if (known.has(j)) {
        answer = known.get(j);
        break;
      }
      visited.push(j);
    }
    if (source[j] === "\\") {
      j += 2;
      continue;
    }
    if (source[j] === "`") {
      const fence = runLength(source, j, "`");
      const end = source.indexOf("`".repeat(fence), j + fence);
      j = end === -1 ? j + fence : end + fence;
      continue;
    }
    if (source[j] !== ch) {
      j += 1;
      continue;
    }
    const run = runLength(source, j, ch);
    answer = closesAt(j, run, token);
    if (answer !== -1) break;
    j += run;
  }
  for (const position of visited) known.set(position, answer);
  known.set(start, answer);
  return answer;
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
      let start = 0;
      while (start < value.length) {
        // Cut at the limit, but never between the two halves of a surrogate pair.
        let end = Math.min(start + LIMITS.textValue, value.length);
        if (end < value.length && /[\uD800-\uDBFF]/.test(value[end - 1])) end -= 1;
        const node = { type: "text", value: value.slice(start, end) };
        for (const mark of ["bold", "italic", "strikethrough", "code"]) if (marks[mark]) node[mark] = true;
        nodes.push(node);
        start = end;
      }
    }
  };

  if (text.length > LIMITS.inlineChars) throw new MarkdownError(line, `one block's text is limited to ${LIMITS.inlineChars} characters`);

  const walk = (source, marks) => {
    const memo = { stretch: new Map(), fromSpecial: new Map() };
    let closeBracket = -2;
    // The text read since the last node, kept as its pieces up to the last
    // character that is not a space or tab, and the spaces and tabs after it,
    // so a soft break can drop those without reading the whole text again.
    let pieces = [];
    let trailing = "";
    const add = text => {
      let end = text.length;
      while (end > 0 && (text[end - 1] === " " || text[end - 1] === "\t")) end -= 1;
      if (end === 0) {
        trailing += text;
        return;
      }
      pieces.push(trailing, text.slice(0, end));
      trailing = text.slice(end);
    };
    let i = 0;
    const flush = () => {
      push(pieces.join("") + trailing, marks);
      pieces = [];
      trailing = "";
    };
    while (i < source.length) {
      if (source[i] === " ") {
        // A run of spaces is either a hard break (two or more before a line
        // end) or text, so it is read once, as a whole.
        let end = i;
        while (source[end] === " ") end += 1;
        if (end - i >= 2 && source[end] === "\n") {
          flush();
          nodes.push({ type: "hard-break" });
          i = end + 1;
          while (source[i] === " " || source[i] === "\t") i += 1;
        } else {
          add(source.slice(i, end));
          i = end;
        }
        continue;
      }
      const rest = source.slice(i);
      if (rest.startsWith("\\\n")) {
        flush();
        nodes.push({ type: "hard-break" });
        i += 2;
        while (source[i] === " " || source[i] === "\t") i += 1;
        continue;
      }
      if (source[i] === "\n") {
        // A soft line break: the spaces around it are not part of the text.
        trailing = " ";
        i += 1;
        while (source[i] === " " || source[i] === "\t") i += 1;
        continue;
      }
      if (source[i] === "\\" && i + 1 < source.length && /[!-/:-@[-`{-~]/.test(source[i + 1])) {
        add(source[i + 1]);
        i += 2;
        continue;
      }
      if (source[i] === "&") {
        const entity = /^&(?:#(\d{1,7})|#[xX]([0-9a-fA-F]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));/.exec(rest);
        if (entity) {
          add(decodeEntity(entity, line));
          i += entity[0].length;
          continue;
        }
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
        // The first "]" from here, found once per walk and moved on only once
        // passed, so text full of "[" without a "]" is read once.
        if (closeBracket !== -1 && closeBracket < i) closeBracket = source.indexOf("]", i);
        const bracket = closeBracket === -1 ? null : [source.slice(i, closeBracket + 1), source.slice(i + 1, closeBracket)];
        const after = bracket === null ? "" : rest.slice(bracket[0].length);
        if (bracket !== null && after.startsWith("(")) {
          const link = /^\[([^\]]*)\]\(([^()\s]+)(?:\s+"([^"\n]*)")?\)/.exec(rest);
          if (!link) throw new MarkdownError(line, "only inline links of the form [text](https://...) are supported; write parentheses in a URL as %28 and %29");
          if (Object.values(marks).some(Boolean)) throw new MarkdownError(line, "links inside bold, italic or struck-through text are not supported");
          flush();
          const label = plainLabel(link[1], line);
          if (label.length > 2048) throw new MarkdownError(line, "link text is limited to 2048 characters");
          const node = { type: "link", href: normalizeHref(link[2], line), text: label };
          if (link[3] !== undefined) {
            if (link[3].length < 1 || link[3].length > 300) throw new MarkdownError(line, "link titles must be 1 to 300 characters");
            node.title = link[3];
          }
          nodes.push(node);
          i += link[0].length;
          continue;
        }
        if (bracket !== null && (after.startsWith("[") || /^\[\^/.test(rest))) {
          throw new MarkdownError(line, "reference-style links and footnotes are not supported");
        }
      }
      const mark = MARKS.find(([token]) => rest.startsWith(token));
      if (mark) {
        const [token, name] = mark;
        const start = i + token.length;
        const close = findClose(source, start, token, memo);
        const wordInside = token.startsWith("_") && /\w/.test(source[i - 1] ?? "");
        // The text inside must not start or end with white space. Only its two
        // ends are looked at, so a close that is refused costs nothing more.
        if (close > start && !/\s/.test(source[start]) && !/\s/.test(source[close - 1]) && !wordInside) {
          flush();
          walk(source.slice(start, close), { ...marks, [name]: true });
          i = close + token.length;
          continue;
        }
      }
      add(source[i]);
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
  const kept = nodes.filter(node => node.type !== "text" || node.value !== "");
  if (kept.length === 0 || kept.every(node => node.type === "hard-break")) throw new MarkdownError(line, "empty text");
  return kept;
}

// ---------------------------------------------------------------------------
// Blocks

const HEADING = /^(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$/;
const FENCE = /^(`{3,}|~{3,})[ \t]*([^\s`]*)[ \t]*$/;
const RULE = /^ {0,3}(?:(?:-[ \t]*){3,}|(?:\*[ \t]*){3,}|(?:_[ \t]*){3,})$/;
const TABLE_DELIMITER = /^ {0,3}\|?[ \t]*:?-+:?[ \t]*(?:\|[ \t]*:?-+:?[ \t]*)+\|?[ \t]*$/;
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
      // A blank line ends the list unless the next line is another item.
      const next = lines[i + 1];
      const nextItem = next === undefined ? null : ITEM.exec(next);
      if (nextItem && (nextItem[1].length > baseIndent || (nextItem[1].length === baseIndent && /\d/.test(nextItem[2]) === ordered))) {
        i += 1;
        continue;
      }
      if (next !== undefined && /^\s+\S/.test(next)) {
        throw new MarkdownError(firstLine + i + 1, "a list item holds one paragraph of text; a second paragraph or a block inside an item is not supported");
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
    if (startsBlock(text.trimStart())) {
      if (/^\s/.test(text)) throw new MarkdownError(firstLine + i, "headings, code, quotes and other blocks inside a list item are not supported");
      break;
    }
    // A continuation line of the last item's text.
    entries.at(-1).text += `\n${text.trim()}`;
    i += 1;
  }

  const build = (start, indent, depth) => {
    if (depth > LIMITS.depth) throw new MarkdownError(entries[start].line, "lists nest too deeply");
    const items = [];
    let k = start;
    while (k < entries.length && entries[k].indent >= indent) {
      const entry = entries[k];
      if (entry.indent > indent) throw new MarkdownError(entry.line, "a nested list item needs a parent item");
      if (entry.ordered !== ordered) throw new MarkdownError(entry.line, "a nested list must be the same kind, numbered or bulleted, as the list it is in");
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
      // Closed by a run of the same character, at least as long, indented at
      // most three spaces and followed by nothing but spaces.
      const closing = new RegExp(`^ {0,3}${fence[1][0] === "`" ? "`" : "~"}{${fence[1].length},}[ \\t]*$`);
      const close = lines.findIndex((candidate, index) => index > i && closing.test(candidate));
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
    if (/^ {0,3}>/.test(text)) {
      const quoted = [];
      while (i < lines.length && /^ {0,3}>/.test(lines[i])) {
        quoted.push(lines[i].replace(/^ {0,3}> ?/, ""));
        i += 1;
      }
      if (i < lines.length && !isBlank(lines[i])) throw new MarkdownError(firstLine + i, "every line of a quote must start with >; leave a blank line after it");
      const startsParagraph = index => index === 0 || isBlank(quoted[index - 1]);
      if (quoted.some((q, index) => startsBlock(q.trimStart()) || (startsParagraph(index) && /^(?: {4,}|\t)\S/.test(q)))) {
        throw new MarkdownError(line, "quotes may hold only text");
      }
      const parts = quoted.join("\n").split(/\n\s*\n/);
      const block = { type: "core/quote", version: 1, content: parseInline(parts[0], line) };
      if (parts.length === 2 && /^(?:--|—)\s*/.test(parts[1])) block.citation = parseInline(parts[1].replace(/^(?:--|—)\s*/, ""), line);
      else if (parts.length > 1) throw new MarkdownError(line, "a quote may hold one paragraph and an optional `-- citation`");
      blocks.push(block);
      continue;
    }
    if (/^ {1,3}\S/.test(text) && !ITEM.test(text) && startsBlock(text.trimStart())) {
      throw new MarkdownError(line, "remove the spaces before this heading, fence, quote, rule or table");
    }
    const paragraph = [];
    while (i < lines.length && !isBlank(lines[i])) {
      if (paragraph.length > 0) {
        if (/^ {0,3}(?:=+|-+)[ \t]*$/.test(lines[i])) throw new MarkdownError(firstLine + i, "a line of = or - under text is a setext heading, which is not supported; use ## for a heading, or leave a blank line before --- for a separator");
        if (TABLE_DELIMITER.test(lines[i])) throw new MarkdownError(firstLine + i, "tables are not supported yet");
        // Only a list that starts at 1 may interrupt a paragraph, so a wrapped
        // line such as "2024. Then we moved." stays text.
        const item = ITEM.exec(lines[i]);
        const numberedFromOther = item !== null && /\d/.test(item[2]) && Number.parseInt(item[2], 10) !== 1;
        if (startsBlock(lines[i]) && !numberedFromOther) break;
        // A heading, fence or quote indented one to three spaces would end the
        // paragraph and start its block, so refuse it as at the top level.
        if (!numberedFromOther && /^ {1,3}\S/.test(lines[i]) && startsBlock(lines[i].trimStart())) {
          throw new MarkdownError(firstLine + i, "remove the spaces before this heading, fence, quote, rule or table");
        }
      }
      paragraph.push(lines[i]);
      i += 1;
    }
    blocks.push({ type: "core/paragraph", version: 1, content: parseInline(paragraph.join("\n"), line) });
  }
  if (blocks.length > LIMITS.blocks) throw new MarkdownError(firstLine, `more than ${LIMITS.blocks} blocks`);
  return { format: "webpagex.blocks.v1", blocks };
}
