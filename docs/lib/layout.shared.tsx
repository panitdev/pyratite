import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';

import { i18n, type Lang } from './i18n';
import { appName, gitConfig } from './shared';

export function baseOptions(lang: Lang = 'en'): BaseLayoutProps {
  return {
    nav: {
      title: appName,
      url: lang === 'en' ? '/' : `/${lang}/docs`,
    },
    i18n,
    githubUrl: `https://github.com/${gitConfig.user}/${gitConfig.repo}`,
  };
}
