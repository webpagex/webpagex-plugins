import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { compileMarkdown, MarkdownError, parseInline, splitFrontmatter } from "../src/markdown.mjs";
import { buildPost, digestOf } from "../src/post.mjs";

const text = (value, marks = {}) => ({ type: "text", value, ...marks });
const blocks = markdown => compileMarkdown(markdown).blocks;

describe("frontmatter", () => {
  test("reads scalars, quoted strings and flow lists", () => {
    const { data, body, bodyStartLine } = splitFrontmatter("---\ntitle: \"A: b\"\nslug: 'it''s'\ndraft: true\ncount: 3\ntags: [x, \"y z\"]\n# comment\n---\nBody\n");
    assert.deepEqual(data, { title: "A: b", slug: "it's", draft: true, count: 3, tags: ["x", "y z"] });
    assert.equal(body, "Body\n");
    assert.equal(bodyStartLine, 9);
  });

  test("drops trailing comments and keeps commas inside quoted list items", () => {
    const { data } = splitFrontmatter("---\ntitle: \"Hi\" # note\ntags: [\"a, b\", c] # x\nslug: a#b\nn: 3 # count\n---\n");
    assert.deepEqual(data, { title: "Hi", tags: ["a, b", "c"], slug: "a#b", n: 3 });
  });

  test("handles CRLF and a byte order mark", () => {
    const { data, body } = splitFrontmatter("\uFEFF---\r\ntitle: A\r\n---\r\nBody\r\n");
    assert.deepEqual(data, { title: "A" });
    assert.equal(body, "Body\n");
  });

  test("a file without frontmatter is all body", () => {
    assert.deepEqual(splitFrontmatter("Just text\n"), { data: {}, body: "Just text\n", bodyStartLine: 1 });
  });

  for (const [name, source, expected] of [
    ["unclosed", "---\ntitle: A\n", /not closed/],
    ["a duplicate key", "---\ntitle: A\ntitle: B\n---\n", /line 3: frontmatter key title appears twice/],
    ["a nested map", "---\nseo:\n  title: A\n---\n", /line 3: frontmatter lines must be/],
    ["a bad quoted string", "---\ntitle: \"\\x\"\n---\n", /invalid double-quoted string/],
    ["text after a quoted string", "---\ntitle: \"a\" b\n---\n", /unexpected "b" after a frontmatter value/],
    ["an empty list item", "---\ntags: [a,,b]\n---\n", /empty item/],
  ]) {
    test(`refuses ${name}`, () => assert.throws(() => splitFrontmatter(source), expected));
  }
});

describe("inline", () => {
  const cases = [
    ["plain", "Hello", [text("Hello")]],
    ["bold and italic", "a **b** *c* _d_ __e__", [text("a "), text("b", { bold: true }), text(" "), text("c", { italic: true }), text(" "), text("d", { italic: true }), text(" "), text("e", { bold: true })]],
    ["nested marks", "**bold *both***", [text("bold ", { bold: true }), text("both", { bold: true, italic: true })]],
    ["bold inside italic", "*it **b** c*", [text("it ", { italic: true }), text("b", { bold: true, italic: true }), text(" c", { italic: true })]],
    ["triple stars", "***x***", [text("x", { bold: true, italic: true })]],
    ["a star inside code does not close", "*a `*` b*", [text("a ", { italic: true }), text("*", { italic: true, code: true }), text(" b", { italic: true })]],
    ["strikethrough", "~~gone~~", [text("gone", { strikethrough: true })]],
    ["code keeps markup literal", "`a *b* [c](d)`", [text("a *b* [c](d)", { code: true })]],
    ["double backtick code", "``a ` b``", [text("a ` b", { code: true })]],
    ["escapes", "\\*not\\* \\[x\\]", [text("*not* [x]")]],
    ["underscores inside words", "snake_case_name", [text("snake_case_name")]],
    ["lone stars", "2 * 3 * 4", [text("2 * 3 * 4")]],
    ["a link with a title", "[go](https://example.com/a?b=1 \"Title\")", [{ type: "link", href: "https://example.com/a?b=1", text: "go", title: "Title" }]],
    ["escapes in link text", "[a\\*b](https://example.com/)", [{ type: "link", href: "https://example.com/", text: "a*b" }]],
    ["brackets that are not links", "arr[0] and [sic] (later)", [text("arr[0] and [sic] (later)")]],
    ["entities", "&amp; &mdash; &#169; &#x1F600;", [text("& \u2014 \u00a9 \u{1F600}")]],
    ["a bare host gets a path", "[go](https://Example.COM)", [{ type: "link", href: "https://example.com/", text: "go" }]],
    ["soft breaks become spaces", "one\ntwo", [text("one two")]],
    ["hard breaks", "one\\\ntwo  \nthree", [text("one"), { type: "hard-break" }, text("two"), { type: "hard-break" }, text("three")]],
  ];
  for (const [name, source, expected] of cases) {
    test(name, () => assert.deepEqual(parseInline(source, 1), expected));
  }

  test("long text is split at the schema's 4096-character limit", () => {
    const nodes = parseInline("x".repeat(5000), 1);
    assert.deepEqual(nodes.map(node => node.value.length), [4096, 904]);
  });

  test("a split never falls inside a surrogate pair", () => {
    const nodes = parseInline(`${"a".repeat(4095)}\u{1F600}b`, 1);
    assert.deepEqual(nodes.map(node => node.value.length), [4095, 3]);
    assert.ok(nodes.every(node => node.value.isWellFormed()));
  });

  test("hard breaks at the edges are dropped", () => {
    assert.deepEqual(parseInline("a\\\n", 1), [text("a")]);
  });

  for (const [name, source, expected] of [
    ["an image", "![a](https://e.example/a.png)", /images are not supported yet/],
    ["inline HTML", "a <b>c</b>", /inline HTML/],
    ["a reference link", "[a][b]", /reference-style links and footnotes/],
    ["a footnote", "see[^1]", /reference-style links and footnotes/],
    ["a link fragment", "[a](https://example.com/x#part)", /#fragment/],
    ["formatting in link text", "[**a**](https://example.com/)", /link text must be plain/],
    ["a link inside bold", "**[a](https://example.com/)**", /links inside bold/],
    ["long link text", `[${"x".repeat(2049)}](https://example.com/)`, /link text is limited to 2048/],
    ["a long link title", `[a](https://example.com/ "${"t".repeat(301)}")`, /link titles must be 1 to 300/],
    ["an unknown entity", "&bogus;", /&bogus; is not supported/],
    ["a non-character entity", "&#xD800;", /is not a character/],
    ["a NUL entity", "&#0;", /is not a character/],
    ["code as link text", "[`npm`](https://example.com/)", /link text must be plain/],
    ["an empty fragment", "[a](https://example.com/x#)", /#fragment/],
    ["a relative link", "[a](/x)", /absolute http\(s\) URL/],
    ["a mailto link", "[a](mailto:x@example.com)", /must be http\(s\)/],
    ["credentials in a link", "[a](https://u:p@example.com/)", /credentials/],
    ["an IP-literal with odd characters", "[a](https://exa_mple.com/)", /not a public http\(s\) URL/],
    ["unclosed code", "`a", /unclosed inline code/],
    ["too many pieces", Array.from({ length: 70 }, () => "**a** b").join(" "), /more than 128 inline pieces/],
  ]) {
    test(`refuses ${name}`, () => assert.throws(() => parseInline(source, 7), error => error instanceof MarkdownError && error.line === 7 && expected.test(error.message)));
  }
});

describe("blocks", () => {
  test("headings, paragraphs, separators and code", () => {
    assert.deepEqual(blocks("## Two\n\nText here.\n\n---\n\n```JS\nlet a = 1;\n\nlet b;\n```\n\n###### Six ##\n\n```\nplain\n```"), [
      { type: "core/heading", version: 1, level: 2, content: [text("Two")] },
      { type: "core/paragraph", version: 1, content: [text("Text here.")] },
      { type: "core/separator", version: 1 },
      { type: "core/code", version: 1, code: "let a = 1;\n\nlet b;", language: "js" },
      { type: "core/heading", version: 1, level: 6, content: [text("Six")] },
      { type: "core/code", version: 1, code: "plain" },
    ]);
  });

  test("lists nest by indentation and keep their start number", () => {
    assert.deepEqual(blocks("- a\n- b\n  - b1\n    continued\n  - b2\n- c\n\n5. five\n6. six"), [
      {
        type: "core/list", version: 1, ordered: false, items: [
          { content: [text("a")] },
          { content: [text("b")], children: [{ content: [text("b1 continued")] }, { content: [text("b2")] }] },
          { content: [text("c")] },
        ],
      },
      { type: "core/list", version: 1, ordered: true, items: [{ content: [text("five")] }, { content: [text("six")] }], start: 5 },
    ]);
  });

  test("a wrapped line that starts with a number stays in its paragraph", () => {
    assert.deepEqual(blocks("It happened in\n2024. Then we moved."), [{ type: "core/paragraph", version: 1, content: [text("It happened in 2024. Then we moved.")] }]);
    assert.equal(blocks("Steps:\n1. one\n2. two")[1].type, "core/list");
  });

  test("a loose list stays one list", () => {
    assert.equal(blocks("- a\n\n- b\n\n- c").length, 1);
  });

  test("quotes take an optional citation", () => {
    assert.deepEqual(blocks("> Be *brief*.\n>\n> -- Someone\n\n> Alone"), [
      { type: "core/quote", version: 1, content: [text("Be "), text("brief", { italic: true }), text(".")], citation: [text("Someone")] },
      { type: "core/quote", version: 1, content: [text("Alone")] },
    ]);
  });

  test("line numbers count from the first body line", () => {
    assert.throws(() => compileMarkdown("ok\n\n# no", { firstLine: 10 }), /line 12: use the title frontmatter/);
  });

  for (const [name, source, expected] of [
    ["an HTML block", "<section>\n</section>", /HTML blocks/],
    ["a table", "| a | b |\n|---|---|", /tables are not supported yet/],
    ["a reference definition", "[a]: https://example.com/", /reference-style/],
    ["indented code", "    code", /indented code/],
    ["an unclosed fence", "```\ncode", /unclosed code fence/],
    ["a setext heading", "Title\n=====", /setext heading/],
    ["a setext h2", "Title\n---", /setext heading/],
    ["a table without outer pipes", "a | b\n--|--", /tables are not supported yet/],
    ["a lazy quote line", "> a\nlazy", /every line of a quote must start with >/],
    ["a second paragraph in a list item", "- a\n\n  more", /holds one paragraph of text/],
    ["a fence inside a list item", "- a\n  ```\n  x\n  ```", /blocks inside a list item/],
    ["a quote inside a list item", "- a\n  > q", /blocks inside a list item/],
    ["a heading inside a list item", "- a\n  ## h", /blocks inside a list item/],
    ["a numbered list inside a bulleted one", "- a\n  1. b", /same kind/],
    ["an indented heading", "  ## h", /remove the spaces/],
    ["a nested quote", "> > deep", /quotes may hold only text/],
    ["a quote with a list", "> - item", /quotes may hold only text/],
    ["a quote with two paragraphs", "> a\n>\n> b", /one paragraph and an optional/],
    ["an odd code language", "```c sharp\nx\n```", /one language and nothing else/],
    ["a too-deep list", Array.from({ length: 9 }, (_, depth) => `${"  ".repeat(depth)}- x`).join("\n"), /nest too deeply/],
    ["too many list items", Array.from({ length: 65 }, () => "- x").join("\n"), /more than 64 items/],
    ["too many blocks", Array.from({ length: 257 }, () => "x").join("\n\n"), /more than 256 blocks/],
    ["an ordered list that starts too high", "10001. x", /start between 1 and 10000/],
  ]) {
    test(`refuses ${name}`, () => assert.throws(() => compileMarkdown(source), expected));
  }
});

describe("post", () => {
  const source = "---\ntitle: Hello\ngeneration: ai_assisted\ndescription: Short\ncategoryIds: [019b0000-0000-7000-8000-000000000c01]\npubDate: 2026-01-01\n---\nBody text.\n";

  test("builds a whole post-content/v1 document", () => {
    const post = buildPost("blog/Hello.md", source, { locale: "en-GB", tagIds: ["019b0000-0000-7000-8000-000000000d01"] });
    assert.deepEqual(post.content, {
      postType: { key: "article", schemaVersion: 1 },
      locale: "en-GB",
      slug: "blog-hello",
      title: "Hello",
      generation: "ai_assisted",
      body: { format: "webpagex.blocks.v1", blocks: [{ type: "core/paragraph", version: 1, content: [text("Body text.")] }] },
      sources: [],
      claims: [],
      media: [],
      excerpt: "Short",
    });
    assert.deepEqual(post.categoryIds, ["019b0000-0000-7000-8000-000000000c01"]);
    assert.deepEqual(post.tagIds, ["019b0000-0000-7000-8000-000000000d01"]);
    assert.deepEqual(post.ignored, ["pubDate"]);
    assert.equal(post.draft, false);
  });

  test("the title is trimmed", () => {
    assert.equal(buildPost("a.md", source.replace("title: Hello", "title: '  Hello  '"), { locale: "en" }).content.title, "Hello");
  });

  test("the digest follows the content and nothing else", () => {
    const a = buildPost("a.md", source, { locale: "en" });
    assert.equal(buildPost("a.md", source.replace("pubDate: 2026-01-01", "pubDate: 2027-01-01"), { locale: "en" }).digest, a.digest);
    assert.notEqual(buildPost("a.md", source.replace("Body text.", "Body text!"), { locale: "en" }).digest, a.digest);
    assert.notEqual(buildPost("a.md", source, { locale: "de" }).digest, a.digest);
    assert.equal(digestOf({ b: 1, a: [2, { d: 3, c: 4 }] }), digestOf({ a: [2, { c: 4, d: 3 }], b: 1 }));
  });

  test("short posts and pages follow their type's narrower rules", () => {
    const short = "---\ntitle: Note\ngeneration: human\npostType: short-post\n---\n";
    assert.equal(buildPost("s.md", `${short}One.\n\nTwo.\n`, { locale: "en", categoryIds: ["019b0000-0000-7000-8000-000000000c01"] }).categoryIds.length, 0);
    assert.throws(() => buildPost("s.md", `${short}## Heading\n`, { locale: "en" }), /a short-post holds only paragraphs, not core\/heading/);
    assert.throws(() => buildPost("s.md", `${short}${Array.from({ length: 9 }, () => "x").join("\n\n")}\n`, { locale: "en" }), /at most 8 blocks/);
    assert.throws(() => buildPost("s.md", short.replace("Note", "x".repeat(121)), { locale: "en" }), /short-post title is limited to 120/);
    assert.throws(() => buildPost("s.md", short.replace("short-post\n", `short-post\ndescription: ${"x".repeat(201)}\n`) + "One.", { locale: "en" }), /short-post excerpt is limited to 200/);
    assert.throws(() => buildPost("p.md", "---\ntitle: P\ngeneration: human\npostType: page\ntagIds: [019b0000-0000-7000-8000-000000000d01]\n---\nx\n", { locale: "en" }), /a page has no categories or tags/);
  });

  for (const [name, change, expected] of [
    ["an unknown generation", s => s.replace("ai_assisted", "robot"), /generation: one of human, ai_assisted, ai_generated, unknown/],
    ["a long title", s => s.replace("title: Hello", `title: ${"x".repeat(201)}`), /title of 1 to 200/],
    ["a long excerpt", s => s.replace("description: Short", `description: ${"x".repeat(501)}`), /excerpt is limited to 500/],
    ["no locale", s => s, /a locale such as en/],
    ["a bad locale", s => s.replace("---\nBody", "locale: english\n---\nBody"), /a locale such as en/],
    ["a duplicate category", s => s.replace("c01]", "c01, 019b0000-0000-7000-8000-000000000c01]"), /lists an id twice/],
    ["a non-boolean draft", s => s.replace("---\nBody", "draft: yes\n---\nBody"), /draft must be true or false/],
  ]) {
    test(`refuses ${name}`, () => assert.throws(() => buildPost("a.md", change(source), name === "no locale" || name === "a bad locale" ? {} : { locale: "en" }), expected));
  }
});

describe("review round 3", () => {
  test("a lone surrogate escape in a double-quoted frontmatter string is refused; a whole pair is kept", () => {
    assert.throws(() => splitFrontmatter('---\ntitle: "\\uD800"\n---\n'), /line 2: .*half of a surrogate pair/);
    assert.throws(() => splitFrontmatter('---\ntitle: "a\\uDC00b"\n---\n'), /half of a surrogate pair/);
    assert.equal(splitFrontmatter('---\ntitle: "\\uD83D\\uDE00"\n---\n').data.title, "\u{1F600}");
  });

  test("a fence closes only on a run of its own character, at least as long, indented at most three spaces", () => {
    assert.deepEqual(blocks("```js\na\n~~~\nb\n```\n"), [{ type: "core/code", version: 1, code: "a\n~~~\nb", language: "js" }]);
    assert.deepEqual(blocks("````\na\n```\nb\n````\n"), [{ type: "core/code", version: 1, code: "a\n```\nb" }]);
    assert.deepEqual(blocks("```\na\n    ```\nb\n   ```  \n"), [{ type: "core/code", version: 1, code: "a\n    ```\nb" }]);
    assert.deepEqual(blocks("~~~\na\n```~\n~~~~\n"), [{ type: "core/code", version: 1, code: "a\n```~" }]);
    assert.throws(() => blocks("```\na\n``` x\n"), /unclosed code fence/);
  });

  for (const [name, source] of [
    ["a heading indented inside a quote", ">  ## Heading\n"],
    ["a nested quote indented inside a quote", ">  > nested\n"],
    ["a fence indented inside a quote", ">  ```js\n> x\n>  ```\n"],
    ["indented code inside a quote", ">     code\n"],
    ["a list inside a quote", "> - item\n"],
  ]) {
    test(`refuses ${name}`, () => assert.throws(() => blocks(source), /quotes may hold only text/));
  }

  test("a deeply indented line inside a quote paragraph stays text, as Markdown reads it", () => {
    assert.deepEqual(blocks("> first\n>     second\n"), [{ type: "core/quote", version: 1, content: [text("first second")] }]);
  });

  for (const [name, source] of [
    ["a heading", "First line\n  ## Indented heading\n"],
    ["a fence", "First line\n ```\nx\n```\n"],
    ["a quote", "First line\n   > quoted\n"],
  ]) {
    test(`refuses ${name} indented one to three spaces under a paragraph line`, () => {
      assert.throws(() => blocks(source), /line 2: remove the spaces before this heading, fence, quote, rule or table/);
    });
  }

  test("a line indented four spaces under a paragraph line stays text", () => {
    assert.deepEqual(blocks("First line\n    ## not a heading\n"), [{ type: "core/paragraph", version: 1, content: [text("First line ## not a heading")] }]);
  });

  test("emphasis that never closes, or closes only where it cannot be used, costs linear time, and a block's text has a size limit", () => {
    const started = Date.now();
    assert.equal(parseInline("**** a ".repeat(5000), 1).map(node => node.value).join("").length, 34999);
    parseInline("**a ".repeat(8000), 1);
    parseInline("\\* _ ".repeat(6000), 1);
    // One long run, long runs of spaces, "[" with no "]", and soft breaks after long text.
    for (const ch of ["*", "_", "~"]) parseInline(ch.repeat(65536), 1);
    assert.equal(parseInline(`x${" ".repeat(65000)}y`, 1).map(node => node.value).join("").length, 65002);
    parseInline("[a ".repeat(21845), 1);
    parseInline("a \n".repeat(21845), 1);
    parseInline("*\n".repeat(32768), 1);
    // Each run's close is the last pair, and every one of them is refused but the last.
    for (const [unit, tail] of [["**** a ", "**end**"], ["____ a ", "__end__"], ["**** a \\* ", "**end**"]]) {
      const nodes = parseInline(unit.repeat(Math.floor(63000 / unit.length)) + tail, 1);
      assert.ok(nodes.some(node => node.bold && node.value === "end"));
    }
    assert.ok(Date.now() - started < 2000, `took ${Date.now() - started} ms`);
    assert.throws(() => parseInline("a".repeat(65537), 1), /limited to 65536 characters/);
  });

  for (const [name, value] of [["a block scalar", "|"], ["a folded scalar", ">"], ["an anchor", "&a x"], ["an alias", "*a"], ["a tag", "!x y"], ["a flow map", "{a: 1}"], ["a reserved indicator", "@x"]]) {
    test(`refuses ${name} as a frontmatter value`, () => assert.throws(() => splitFrontmatter(`---\nexcerpt: ${value}\n---\n`), /needs quotes/));
  }

  test("a quoted value that starts with an indicator is fine", () => {
    assert.equal(splitFrontmatter('---\nexcerpt: "> quoted"\n---\n').data.excerpt, "> quoted");
  });

  test("refuses a # comment inside a frontmatter list", () => {
    assert.throws(() => splitFrontmatter("---\ntags: [a # note, b]\n---\n"), /# comment inside a frontmatter list/);
    assert.deepEqual(splitFrontmatter("---\ntags: [a#b, \"c # d\"]\n---\n").data.tags, ["a#b", "c # d"]);
  });

  test("refuses a link whose authority has an empty user part", () => {
    assert.throws(() => parseInline("[x](https://@example.com/)", 1), /must not contain credentials/);
  });

  test("a quote that holds only spaces is empty text", () => {
    assert.throws(() => blocks(">   \n"), /empty text/);
  });

  test("a post may set excerpt or description, not both", () => {
    assert.throws(() => buildPost("a.md", "---\ntitle: A\ngeneration: human\nexcerpt: x\ndescription: y\n---\nText\n", { locale: "en" }), /set excerpt or description, not both/);
    assert.equal(buildPost("a.md", "---\ntitle: A\ngeneration: human\ndescription: y\n---\nText\n", { locale: "en" }).content.excerpt, "y");
  });

  test("a wrapped line that starts with a year stays text, even indented", () => {
    assert.deepEqual(blocks("We moved in\n 2024. Then it rained.\n"), [{ type: "core/paragraph", version: 1, content: [text("We moved in 2024. Then it rained.")] }]);
  });

  test("spaces around a soft line break, and after a hard break, are dropped", () => {
    assert.deepEqual(parseInline("a  \t\n   b", 1), [text("a b")]);
    assert.deepEqual(parseInline("a \nb", 1), [text("a b")]);
    assert.deepEqual(parseInline("a  \n   b", 1), [text("a"), { type: "hard-break" }, text("b")]);
    assert.deepEqual(parseInline("a\\\n  b", 1), [text("a"), { type: "hard-break" }, text("b")]);
  });

  for (const [source, expected] of [
    // A run of three closes a double at its last two characters.
    ["**a***b", [text("a*", { bold: true }), text("b")]],
    ["*a**b*", [text("a**b", { italic: true })]],
    ["_a__\\_b_", [text("a___b", { italic: true })]],
    ["***a***", [text("a", { bold: true, italic: true })]],
    ["**a *b* c**", [text("a ", { bold: true }), text("b", { bold: true, italic: true }), text(" c", { bold: true })]],
    ["*a `*` b*", [text("a ", { italic: true }), text("*", { italic: true, code: true }), text(" b", { italic: true })]],
    ["**** a **x**", [text("**** a "), text("x", { bold: true })]],
  ]) {
    test(`emphasis: ${JSON.stringify(source)}`, () => assert.deepEqual(parseInline(source, 1), expected));
  }
});
