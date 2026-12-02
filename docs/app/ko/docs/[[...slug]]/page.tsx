import type { Metadata } from "next"

import { DocsContent, docsMetadata, docsParams } from "@/components/docs"

export default async function Page(props: PageProps<"/ko/docs/[[...slug]]">) {
  const { slug } = await props.params
  return <DocsContent lang="ko" slug={slug} />
}

export function generateStaticParams() {
  return docsParams("ko")
}

export async function generateMetadata(props: PageProps<"/ko/docs/[[...slug]]">): Promise<Metadata> {
  const { slug } = await props.params
  return docsMetadata("ko", slug)
}
