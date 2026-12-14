# wpx-astro

Sends the Markdown entries of an Astro content collection to a WebpageX Site
as Posts, through the Site's MCP endpoint. You keep writing in your Astro
project; WebpageX keeps the drafts, revisions, publishing policy and approvals.

This is the first slice of the Astro Builder (ADR-0059). It pushes and
publishes. Reading Posts back (`pull`) and an Astro content loader come next.

## Setup

Create an Agent Application Password for the Site in WebpageX, with the
authoring Tools allowed, and put a config file at the root of the Astro
project:

```json
{
  "endpoint": "https://your-site.example/mcp",
  "siteId": "019b...",
  "locale": "en",
  "contentDir": "src/content/posts"
}
```

| Key | Meaning |
| --- | --- |
| `endpoint` | the Site's MCP URL. It must be https; plain http is accepted only for localhost. It may not hold a user name, a password or a `#fragment`. |
| `siteId` | the Site's id. The Application Password is bound to this Site. |
| `locale` | default locale for entries that do not set one. |
| `contentDir` | the collection's folder, inside the project. Default `src/content/posts`. |
| `postType` | default post type: `article` (default), `page` or `short-post`. |
| `categoryIds`, `tagIds` | default category and tag ids for articles. |

Give the password in `WPX_AGENT_APPLICATION_PASSWORD`, or in a file named
with `--password-file` that only you can read (`chmod 600`). It is never
printed or written anywhere.

## Entries

Every `.md` file under `contentDir` is an entry; names starting with `_` or
`.` are skipped. An entry must be UTF-8 and at most 1 MiB. Frontmatter:

```markdown
---
title: Hello, world
generation: human
description: A one-line summary
slug: hello-world
draft: false
---
The body, in Markdown.
```

- `title` and `generation` are required. `generation` says how the text was
  written: `human`, `ai_assisted`, `ai_generated` or `unknown`. WebpageX
  records it with every revision, so the builder will not guess it.
- `slug` defaults to the file's path, such as `blog/first.md` to `blog-first`.
- `excerpt` (or Astro's usual `description`, but not both), `locale`,
  `postType`, `categoryIds`, `tagIds` and `draft` are optional.
- Frontmatter is a small part of YAML: one `key: value` per line, with plain,
  single- or double-quoted text, numbers, `true`/`false` and one-line
  `[a, b]` lists. Quote a value that starts with `|`, `>`, `&`, `*`, `!`, `%`,
  `@`, `` ` `` or `{`, and put comments after a list's closing `]`.
- Any other key, such as `pubDate` or `heroImage`, is not sent, and `check`
  lists it.

The body may use paragraphs, `##` to `######` headings, lists (nested by
indentation, one paragraph per item), quotes with an optional `-- citation`
line, fenced code with a language, `---` separators, bold, italic,
strikethrough, inline code, absolute http(s) links with plain text, common
HTML entities such as `&amp;`, and hard line breaks. Anything WebpageX's
blocks cannot hold is refused with its line number instead of being dropped or
changed, including:

- images (they arrive in the next slice), HTML, and tables;
- reference links, footnotes, relative links, links with a `#fragment` or with
  parentheses in the URL;
- formatting inside link text (such as ``[`npm`](...)``), and links inside
  bold or italic text;
- headings, code, quotes or a second paragraph inside a list item, and a
  bulleted list nested in a numbered one (or the other way round);
- code fences with anything after the language, such as `title="..."`;
- `Title` underlined with `---` or `===` (use `##`), and HTML entities other
  than the common ones;
- a heading, fence or quote indented one to three spaces under a paragraph
  line, and anything but text inside a quote;
- more than 65536 characters of text in one block.

Spaces around a line break inside a paragraph are dropped, as Markdown
renders them. Entries pushed by an earlier version with such spaces are saved
once more on the next `push`.

A `short-post` holds up to 8 paragraphs and has a shorter title and excerpt;
pages and short posts have no categories or tags.

## Commands

The package is not on npm yet. From a checkout of this repository, run
`node packages/astro-builder/bin/wpx-astro.mjs` in your Astro project, or link
it with `npm link` to get the `wpx-astro` command.

```sh
wpx-astro check            # compile every entry; sends nothing
wpx-astro push             # create or update one draft Post per entry
wpx-astro publish a.md     # ask the Site to publish these entries (paths from
                           # the content directory or the current directory)
wpx-astro publish --all    # ... or every entry not marked draft: true
```

`push` creates a draft for a new entry and saves a changed one as a new
version. An entry whose content has not changed since the last push is not
sent at all.

`publish` sends the entry's current content and asks the Site to publish it.
The Site's own policy decides: the answer is published, waiting for a
person's approval in the Site, or denied with its reasons. The builder only
reports that answer. It cannot approve anything. `publish --all` skips an
entry that is waiting for approval until its content changes; name the file to
ask for approval again, for example after a request was rejected.

| Exit code | Meaning |
| --- | --- |
| 0 | done |
| 1 | a Post failed or publishing was denied; the rest of the run went on |
| 2 | usage, config or content problem; nothing was sent |
| 3 | the Application Password was not accepted, or the Site is not active |
| 4 | the Site's quota is reached |
| 5 | the Site is under a legal hold |
| 6 | a Post was changed in the Site since the last push |

## State

The builder remembers which Post each entry became, and the version it last
saw, in `.wpx-astro/state.json`. Commit it if more than one person or machine
pushes the project; otherwise add it to `.gitignore`. Renaming an entry's file
makes it a new Post.

Before each call that changes the Site, the builder writes the whole request
and its idempotency key into the state. If the run stops before the Site
answers, the next run of `push` or `publish` first sends that same request
again with the same key, so the Site replays its answer instead of acting
twice, and only then sends anything new for the entry. This holds even if you
edited the entry in between. A refused password or an inactive Site leaves the
request waiting for the next run. Only one run at a time can use a project:
a second one is refused while `.wpx-astro/lock` belongs to a running process,
and a lock left by a stopped run on the same machine is taken over. Two runs
that find the same stale lock cannot both take it, and a run removes the lock
only while it is still its own. If a run is refused and none is running,
delete the files the message names.

`.wpx-astro` is made readable only by you, and the builder does not follow a
symbolic link in place of `.wpx-astro`, `state.json`, the lock or the
password file: it stops and asks you to remove the link.

When a Post was edited in the Site after your last push, the next push or
publish of that entry stops with exit code 6 rather than overwrite the edit.
Until `pull` exists, copy the Site's change into your Markdown, set that
entry's `version` in the state to the version the Site shows, and push again.
If a Post was deleted in the Site, remove its entry from the state to create it
again.

## Development

```sh
npm test
```

The tests run the CLI against an in-process fake of the Site's MCP endpoint
(`test/fake-mcp-server.mjs`), written from the documented contract.
`test/fake-contract.test.mjs` checks the fake's answers against the shapes in
core's output schemas, so change both if those schemas change. The package has
no dependencies.

Licensed under the Apache License, Version 2.0. See `LICENSE`.
