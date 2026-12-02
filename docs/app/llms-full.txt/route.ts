import { agentText } from "@/lib/source"

export const revalidate = false

export async function GET() {
  return new Response(await agentText.full("en"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  })
}
