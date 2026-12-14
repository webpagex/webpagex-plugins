// Turns one Markdown entry of an Astro content collection into the input a
// WebpageX post Tool takes: a whole post-content/v1 document plus the
// taxonomy, locale, slug and post type, and a digest of all of it.

import { createHash } from "node:crypto";
import { compileMarkdown, MarkdownError, splitFrontmatter } from "./markdown.mjs";

export const POST_TYPES = Object.freeze(["article", "page", "short-post"]);
export const GENERATIONS = Object.freeze(["human", "ai_assisted", "ai_generated", "unknown"]);

/** Frontmatter keys this builder reads. Any other key is reported and not sent. */
export const KNOWN_KEYS = Object.freeze(["title", "slug", "postType", "locale", "generation", "excerpt", "description", "categoryIds", "tagIds", "draft"]);

// What each post type accepts beyond the shared schema (its field profile in core).
const TYPE_RULES = Object.freeze({
  article: { taxonomies: true },
  page: { taxonomies: false },
  "short-post": { taxonomies: false, titleMax: 120, excerptMax: 200, maxBlocks: 8, blockTypes: ["core/paragraph"] },
});

const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const LOCALE = /^[a-z]{2,3}(?:-[A-Z][a-z]{3})?(?:-(?:[A-Z]{2}|[0-9]{3}))?(?:-[A-Za-z0-9]{5,8})*$/;
const UUIDV7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export class PostError extends Error {
  constructor(file, message) {
    super(`${file}: ${message}`);
    this.name = "PostError";
    this.file = file;
  }
}

/** JSON with object keys sorted, so equal values always hash the same. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

export function digestOf(value) {
  return createHash("sha256").update(canonicalJson(value)).digest("base64url");
}

function uuidList(file, name, value) {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > 100) throw new PostError(file, `${name} must be a list of at most 100 ids`);
  for (const id of value) if (typeof id !== "string" || !UUIDV7.test(id)) throw new PostError(file, `${name} holds ${JSON.stringify(id)}, which is not a WebpageX id`);
  if (new Set(value).size !== value.length) throw new PostError(file, `${name} lists an id twice`);
  return [...value];
}

function defaultSlug(relativePath) {
  return relativePath.replace(/\.md$/, "").split("/").join("-").toLowerCase();
}

/**
 * @param {string} relativePath  the entry's path inside the content directory, with / separators
 * @param {string} source        the file's text
 * @param {{ locale?: string, postType?: string, categoryIds?: string[], tagIds?: string[] }} defaults
 */
export function buildPost(relativePath, source, defaults = {}) {
  let parsed;
  let body;
  try {
    parsed = splitFrontmatter(source);
    body = compileMarkdown(parsed.body, { firstLine: parsed.bodyStartLine });
  } catch (error) {
    if (error instanceof MarkdownError) throw new PostError(relativePath, error.message);
    throw error;
  }
  const data = parsed.data;
  const ignored = Object.keys(data).filter(key => !KNOWN_KEYS.includes(key)).sort();

  const title = typeof data.title === "string" ? data.title.trim() : "";
  if (title === "" || title.length > 200) throw new PostError(relativePath, "frontmatter needs a title of 1 to 200 characters");

  if (!GENERATIONS.includes(data.generation)) {
    throw new PostError(relativePath, `frontmatter needs generation: one of ${GENERATIONS.join(", ")} (say how the text was written)`);
  }

  const postType = data.postType ?? defaults.postType ?? "article";
  if (!POST_TYPES.includes(postType)) throw new PostError(relativePath, `postType must be one of ${POST_TYPES.join(", ")}`);

  const locale = data.locale ?? defaults.locale;
  if (typeof locale !== "string" || !LOCALE.test(locale) || locale.length > 35) {
    throw new PostError(relativePath, "a locale such as en or zh-Hans-CN is needed, in frontmatter or in the config");
  }

  const slug = data.slug ?? defaultSlug(relativePath);
  if (typeof slug !== "string" || !SLUG.test(slug) || slug.length > 160) {
    throw new PostError(relativePath, `slug ${JSON.stringify(slug)} must be lowercase letters, digits and single hyphens (set slug: in frontmatter)`);
  }

  if (data.excerpt !== undefined && data.description !== undefined) throw new PostError(relativePath, "set excerpt or description, not both");
  const excerptSource = data.excerpt ?? data.description;
  let excerpt;
  if (excerptSource !== undefined) {
    if (typeof excerptSource !== "string") throw new PostError(relativePath, "excerpt must be text");
    excerpt = excerptSource.trim();
    if (excerpt.length > 500) throw new PostError(relativePath, "excerpt is limited to 500 characters");
    if (excerpt === "") excerpt = undefined;
  }

  if (data.draft !== undefined && typeof data.draft !== "boolean") throw new PostError(relativePath, "draft must be true or false");

  const rules = TYPE_RULES[postType];
  if (rules.titleMax !== undefined && title.length > rules.titleMax) throw new PostError(relativePath, `a ${postType} title is limited to ${rules.titleMax} characters`);
  if (rules.excerptMax !== undefined && excerpt !== undefined && excerpt.length > rules.excerptMax) throw new PostError(relativePath, `a ${postType} excerpt is limited to ${rules.excerptMax} characters`);
  if (rules.maxBlocks !== undefined && body.blocks.length > rules.maxBlocks) throw new PostError(relativePath, `a ${postType} holds at most ${rules.maxBlocks} blocks`);
  const outside = rules.blockTypes === undefined ? undefined : body.blocks.find(block => !rules.blockTypes.includes(block.type));
  if (outside !== undefined) throw new PostError(relativePath, `a ${postType} holds only paragraphs, not ${outside.type}`);
  const categoryIds = uuidList(relativePath, "categoryIds", data.categoryIds);
  const tagIds = uuidList(relativePath, "tagIds", data.tagIds);
  if (!rules.taxonomies && ((categoryIds?.length ?? 0) > 0 || (tagIds?.length ?? 0) > 0)) {
    throw new PostError(relativePath, `a ${postType} has no categories or tags`);
  }

  const content = {
    postType: { key: postType, schemaVersion: 1 },
    locale,
    slug,
    title,
    generation: data.generation,
    body,
    sources: [],
    claims: [],
    media: [],
  };
  if (excerpt !== undefined) content.excerpt = excerpt;

  const post = {
    file: relativePath,
    postType,
    locale,
    slug,
    content,
    // Config-wide categories and tags apply to the types that have them.
    categoryIds: categoryIds ?? (rules.taxonomies ? defaults.categoryIds : undefined) ?? [],
    tagIds: tagIds ?? (rules.taxonomies ? defaults.tagIds : undefined) ?? [],
    draft: data.draft === true,
    ignored,
  };
  post.digest = digestOf({ postType, locale, slug, content, categoryIds: post.categoryIds, tagIds: post.tagIds });
  return post;
}
