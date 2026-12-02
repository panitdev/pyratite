import { DocsShell } from "@/components/docs"

export default function Layout({ children }: LayoutProps<"/docs">) {
  return <DocsShell lang="en">{children}</DocsShell>
}
