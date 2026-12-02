import { agentText } from "@/lib/source"

export const revalidate = false

export function GET() {
  return new Response(agentText.index("en"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  })
}
