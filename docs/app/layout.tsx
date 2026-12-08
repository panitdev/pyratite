import type { Metadata } from "next"

import { PREFERRED_LANGUAGE_SCRIPT, PREFERRED_LANGUAGE_STYLE } from "@/components/language-callout"
import { appName, siteUrl } from "@/lib/shared"

import "./global.css"

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: appName, template: `%s | ${appName}` },
  description:
    "Pyratite is an authentication engine you embed in your Rust app or run as a standalone SSO server.",
}

// Each route tree adds its own Provider, which carries its language.
export default function Layout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: PREFERRED_LANGUAGE_SCRIPT }} />
        <style dangerouslySetInnerHTML={{ __html: PREFERRED_LANGUAGE_STYLE }} />
      </head>
      <body className="flex min-h-screen flex-col font-sans antialiased">{children}</body>
    </html>
  )
}
