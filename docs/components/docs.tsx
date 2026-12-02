import { DocsLayout } from "fumadocs-ui/layouts/docs"
import {
  DocsBody,
  DocsDescription,
  DocsPage,
  DocsTitle,
} from "fumadocs-ui/layouts/docs/page"
import { createRelativeLink } from "fumadocs-ui/mdx"
import type { Metadata } from "next"
import { notFound } from "next/navigation"
import type { ReactNode } from "react"

import { LanguageCallout } from "@/components/language-callout"
import { getMDXComponents } from "@/components/mdx"
import { Provider } from "@/components/provider"
import { i18n, isTranslation, type Lang } from "@/lib/i18n"
import { baseOptions } from "@/lib/layout.shared"
import { isTranslated, source } from "@/lib/source"

// Shared by the route tree of each language: app/docs, app/ko/docs.

export function DocsShell({ lang, children }: { lang: Lang; children: ReactNode }) {
  return (
    <div lang={lang} className="contents">
      <Provider lang={lang}>
        <DocsLayout tree={source.getPageTree(lang)} {...baseOptions(lang)}>
          {children}
        </DocsLayout>
      </Provider>
    </div>
  )
}

export function DocsContent({ lang, slug }: { lang: Lang; slug?: string[] }) {
  const page = source.getPage(slug, lang)
  if (!page) notFound()

  const MDX = page.data.body
  const translations =
    lang === i18n.defaultLanguage
      ? i18n.languages.filter(isTranslation).filter((l) => isTranslated(slug, l))
      : []

  return (
    <DocsPage toc={page.data.toc} full={page.data.full}>
      {translations.map((l) => (
        <LanguageCallout key={l} lang={l} href={source.getPage(slug, l)!.url} />
      ))}
      <DocsTitle>{page.data.title}</DocsTitle>
      <DocsDescription>{page.data.description}</DocsDescription>
      <DocsBody>
        <MDX components={getMDXComponents({ a: createRelativeLink(source, page) })} />
      </DocsBody>
    </DocsPage>
  )
}

export function docsParams(lang: Lang) {
  return source.getPages(lang).map((page) => ({ slug: page.slugs }))
}

export function docsMetadata(lang: Lang, slug?: string[]): Metadata {
  const page = source.getPage(slug, lang)
  if (!page) notFound()

  return {
    title: page.data.title,
    description: page.data.description,
    // An untranslated page shows the English text; keep it out of search results.
    robots: isTranslated(slug, lang) ? undefined : { index: false },
    alternates: {
      languages: Object.fromEntries(
        i18n.languages
          .filter((l) => isTranslated(slug, l))
          .map((l) => [l, source.getPage(slug, l)!.url]),
      ),
    },
  }
}
