import { loader } from "fumadocs-core/source"
import { llms } from "fumadocs-core/source/llms"
import { metaSchema, pageSchema } from "fumadocs-core/source/schema"
import { defineDocs } from "fumadocs-mdx/macro"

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
