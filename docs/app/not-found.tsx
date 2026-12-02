import { HomeLayout } from "fumadocs-ui/layouts/home"
import Link from "next/link"

import { Provider } from "@/components/provider"
import { baseOptions } from "@/lib/layout.shared"

export default function NotFound() {
  return (
    <Provider lang="en">
    <HomeLayout {...baseOptions()}>
      <main className="flex flex-1 flex-col items-center justify-center gap-3 px-4 text-center">
        <h1 className="text-2xl font-semibold">Page not found</h1>
        <p className="text-fd-muted-foreground">
          The docs were reorganized, so older links no longer resolve.
        </p>
        <Link href="/docs" className="text-sm font-medium underline">
          Go to the docs
        </Link>
      </main>
    </HomeLayout>
    </Provider>
  )
}
