import { source } from '@/lib/source';
import { createFromSource } from 'fumadocs-core/search/server';

export const revalidate = false;

// The default multilingual tokenizer indexes every configured language.
export const { staticGET: GET } = createFromSource(source);
