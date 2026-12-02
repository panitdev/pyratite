import type { Metadata } from "next"

import { Provider } from "@/components/provider"
import { appName, siteUrl } from "@/lib/shared"

import "./global.css"

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: { default: appName, template: `%s | ${appName}` },
  description:
    "Surge is an authentication engine you embed in your Rust app or run as a standalone SSO server.",
}

export default function Layout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen flex-col font-sans antialiased">
        <Provider>{children}</Provider>
      </body>
    </html>
  )
}
