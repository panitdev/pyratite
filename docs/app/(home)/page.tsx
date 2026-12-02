import Link from "next/link"

export default function HomePage() {
  return (
    <main className="flex flex-1 flex-col items-center justify-center gap-4 px-4 text-center">
      <h1 className="text-3xl font-semibold">Surge</h1>
      <p className="max-w-xl text-fd-muted-foreground">
        Login flows, sessions, and service-to-service auth for your Rust app,
        embedded in-process or run centrally as SSO.
      </p>
      <div className="flex gap-3">
        <Link
          href="/docs"
          className="rounded-md bg-fd-primary px-4 py-2 text-sm font-medium text-fd-primary-foreground"
        >
          Introduction
        </Link>
        <Link
          href="/docs/quickstart"
          className="rounded-md border px-4 py-2 text-sm font-medium"
        >
          Quickstart
        </Link>
      </div>
    </main>
  )
}
