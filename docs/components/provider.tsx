'use client';
import SearchDialog from '@/components/search';
import type { Lang } from '@/lib/i18n';
import { i18nUI } from '@/lib/i18n-ui';
import { RootProvider } from 'fumadocs-ui/provider/next';
import { type ReactNode } from 'react';

export function Provider({ lang, children }: { lang: Lang; children: ReactNode }) {
  return (
    <RootProvider i18n={i18nUI.provider(lang)} search={{ SearchDialog }}>
      {children}
    </RootProvider>
  );
}
