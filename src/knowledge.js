import { readFileSync } from 'node:fs';

const base = new URL('../knowledge/', import.meta.url);
export const index = JSON.parse(readFileSync(new URL('index.json', base), 'utf8'));
const sourcesById = new Map(index.sources.map(source => [source.id, source]));
const words = value => String(value).toLowerCase().match(/[a-z0-9]+/g) ?? [];
export const sourcesFor = ids => [...new Set(ids)].map(id => sourcesById.get(id));

export function guide(topic) {
  const item = index.guides.find(entry => entry.id === topic);
  if (!item) throw new Error('Unknown guide. Use pqc_search to list guide IDs.');
  return {
    id: item.id,
    title: item.title,
    reviewed: index.reviewed,
    body: readFileSync(new URL(item.id + '.md', base), 'utf8'),
    sources: sourcesFor(item.sources)
  };
}

export function search(query = '') {
  const terms = [...new Set(words(query).filter(term => term.length > 1))];
  const matches = index.guides.map(({ id, title, keywords, sources }) => {
    const tokens = new Set(words([title, keywords].join(' ')));
    return { id, title, score: terms.filter(term => tokens.has(term)).length, sources: sourcesFor(sources) };
  });
  return {
    reviewed: index.reviewed,
    guides: matches.filter(item => !terms.length || item.score).sort((a, b) => b.score - a.score)
  };
}
