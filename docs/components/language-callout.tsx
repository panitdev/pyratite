import { Callout } from "fumadocs-ui/components/callout"

import { i18n, isTranslation, type Translation } from "@/lib/i18n"

// What a callout says, in its own language. Adding a language to `i18n`
// requires an entry here.
const notices: Record<Translation, { text: string; link: string }> = {
  ko: { text: "이 문서는 한국어로도 볼 수 있습니다.", link: "한국어로 전환하기" },
}

// A head script sets `data-prefers-lang` on <html> to the first configured
// language the browser prefers, when that isn't the default. Each callout is
// in the page's HTML but hidden; the style below shows the one matching that
// attribute, so callouts need no JavaScript of their own and don't shift the
// page once it loads.
const languages = JSON.stringify(i18n.languages)

export const PREFERRED_LANGUAGE_SCRIPT = `(() => {
  const languages = ${languages};
  for (const tag of navigator.languages) {
    const lang = tag.toLowerCase().split("-")[0];
    if (!languages.includes(lang)) continue;
    if (lang !== ${JSON.stringify(i18n.defaultLanguage)}) document.documentElement.dataset.prefersLang = lang;
    return;
  }
})();`

export const PREFERRED_LANGUAGE_STYLE = i18n.languages
  .filter(isTranslation)
  .map((lang) => `html[data-prefers-lang="${lang}"] [data-language-callout="${lang}"] { display: flex; }`)
  .join("\n")

/** Offers a default-language page's translation, to readers who prefer its language. */
export function LanguageCallout({ lang, href }: { lang: Translation; href: string }) {
  const notice = notices[lang]
  return (
    <Callout lang={lang} data-language-callout={lang} className="hidden break-keep">
      {notice.text}{" "}
      <a href={href} className="font-medium underline underline-offset-4">
        {notice.link}
      </a>
    </Callout>
  )
}
