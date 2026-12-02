import { defineI18n } from "fumadocs-core/i18n"

// English pages are content/docs/<page>.mdx at /docs/<page>. A Korean
// translation is <page>.ko.mdx (and meta.ko.json) at /ko/docs/<page>. A page
// with no translation falls back to English there, marked noindex.
//
// Static export can't run middleware, so the locale prefix is never rewritten:
// /docs and /ko/docs are separate route trees (app/docs, app/ko/docs).
export const defaultLanguage = "en"

export const i18n = defineI18n({
  languages: [defaultLanguage, "ko"],
  defaultLanguage,
  hideLocale: "default-locale",
})

export type Lang = (typeof i18n.languages)[number]

/** A language other than the default: one pages are translated into. */
export type Translation = Exclude<Lang, typeof defaultLanguage>

export function isTranslation(lang: Lang): lang is Translation {
  return lang !== defaultLanguage
}
