import type { Metadata } from "next"

import { DocsContent, docsMetadata, docsParams } from "@/components/docs"

export default async function Page(props: PageProps<"/docs/[[...slug]]">) {
  const { slug } = await props.params
  return <DocsContent lang="en" slug={slug} />
}

export function generateStaticParams() {
  return docsParams("en")
}

export async function generateMetadata(props: PageProps<"/docs/[[...slug]]">): Promise<Metadata> {
  const { slug } = await props.params
  return docsMetadata("en", slug)
}
