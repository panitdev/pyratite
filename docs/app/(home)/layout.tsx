import { HomeLayout } from "fumadocs-ui/layouts/home"

import { Provider } from "@/components/provider"
import { baseOptions } from "@/lib/layout.shared"

export default function Layout({ children }: LayoutProps<"/">) {
  return (
    <Provider lang="en">
      <HomeLayout {...baseOptions()}>{children}</HomeLayout>
    </Provider>
  )
}
