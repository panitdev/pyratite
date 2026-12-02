import { DocsShell } from "@/components/docs"

export default function Layout({ children }: LayoutProps<"/ko/docs">) {
  return <DocsShell lang="ko">{children}</DocsShell>
}
