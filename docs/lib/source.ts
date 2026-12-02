import { loader } from "fumadocs-core/source"
import { llms } from "fumadocs-core/source/llms"
import { metaSchema, pageSchema } from "fumadocs-core/source/schema"
import { defineDocs } from "fumadocs-mdx/macro"

import { i18n } from "@/lib/i18n"
import { siteUrl } from "@/lib/shared"

const docs = defineDocs({
  dir: "content/docs",
  docs: {
    schema: pageSchema,
    postprocess: { includeProcessedMarkdown: true },
  },
  meta: { schema: metaSchema },
})

export const source = loader({
  i18n,
  baseUrl: "/docs",
  source: docs.toFumadocsSource(),
})

export const agentText = llms(source, {
  renderUrl: (node) => `${siteUrl}${node.url}`,
  async renderPage(page) {
    const body = await page.data.getText("processed")
    return `# ${page.data.title} (${page.url})\n\n${body}`
  },
})

/** Whether a page has its own file in `lang`, not the default-language fallback. */
export function isTranslated(slugs: string[] | undefined, lang: string) {
  if (lang === i18n.defaultLanguage) return true
  const page = source.getPage(slugs, lang)
  const fallback = source.getPage(slugs, i18n.defaultLanguage)
  return page !== undefined && page.data !== fallback?.data
}
