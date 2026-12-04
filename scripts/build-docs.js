import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { Marked } from 'marked';
import { index } from '../src/knowledge.js';

const root = new URL('../', import.meta.url);
const read = path => readFile(new URL(path, root), 'utf8');
const pkg = JSON.parse(await read('package.json'));
const base = pkg.homepage;
const repo = pkg.repository.url.replace(/^git\+|\.git$/g, '');
const raw = repo.replace('github.com', 'raw.githubusercontent.com') + '/main/';
const project = 'Post-Quantum Audit MCP';
const description = 'Audit post-quantum readiness with a local MCP server and CLI for cryptographic inventories, CycloneDX CBOMs, TLS observations and source-backed migration guidance.';
const descriptions = {
  briefing: 'Find dated post-quantum standards, government transition milestones and industry announcements with links to the original publications.',
  cloudflare: 'Review post-quantum key exchange for Cloudflare visitor and origin connections, Logpush verification and product rollout guidance.',
  stack: 'Check post-quantum compatibility across TLS and SSH implementations, language runtimes and managed cloud services.',
  primitives: 'Plan migration by cryptographic role, from key establishment and signatures to symmetric encryption, hashes and password storage.',
  audit: 'Build a cryptographic inventory, prioritize migration by data lifetime and validate deployment evidence before rollout.'
};
const pages = [
  { file: 'index.html', url: base, source: 'README.md', title: project, description },
  ...index.guides.map(({ id, title }) => ({
    file: id + '.html', url: base + id + '.html', source: 'knowledge/' + id + '.md',
    title, description: descriptions[id]
  }))
];

async function discover(flags) {
  const client = new Client({ name: 'documentation-build', version: pkg.version });
  try {
    await client.connect(new StdioClientTransport({
      command: process.execPath, args: ['src/cli.js', 'serve', ...flags], cwd: fileURLToPath(root)
    }));
    const { tools } = await client.listTools();
    const { resources } = await client.listResources();
    const { prompts } = await client.listPrompts();
    return { tools, resources, prompts };
  } finally {
    await client.close();
  }
}

const defaults = await discover([]);
const expanded = await discover(['--allow-tls']);
const enabled = new Set(defaults.tools.map(tool => tool.name));
const catalog = {
  name: pkg.name, version: pkg.version, repository: repo, documentation: base,
  transport: 'stdio', command: 'node', args: ['src/cli.js', 'serve'],
  tools: expanded.tools.map(tool => ({ ...tool, requiredFlags: enabled.has(tool.name) ? [] : ['--allow-tls'] })),
  resources: defaults.resources, prompts: defaults.prompts
};

const escape = text => text.replaceAll('&', '&amp;').replaceAll('"', '&quot;')
  .replaceAll('<', '&lt;').replaceAll('>', '&gt;');

function publishedLink(target) {
  if (/^(?:[a-z]+:|#)/i.test(target)) return target;
  const guide = pages.find(page => page.source === target);
  if (guide) return guide.url;
  if (target.startsWith('docs/')) return target.slice(5);
  const view = target.endsWith('/skills') ? '/tree/main/' : '/blob/main/';
  return repo + view + target;
}

function renderMarkdown(source) {
  const markdown = new Marked({ renderer: {
    heading({ tokens, depth, text }) {
      const id = text.toLowerCase().replace(/[^\p{L}\p{N}\s-]/gu, '').trim().replace(/\s+/g, '-');
      return `<h${depth} id="${id}">${this.parser.parseInline(tokens)}</h${depth}>\n`;
    }
  } });
  return markdown.parse(source).replace(/(href|src)="([^"]+)"/g,
    (_, attr, target) => `${attr}="${publishedLink(target)}"`);
}

function renderPage(page, body) {
  const home = page === pages[0];
  const title = home ? project + ' | Cryptographic inventory and migration tools' : page.title + ' | ' + project;
  const schema = {
    '@context': 'https://schema.org', '@type': home ? 'SoftwareSourceCode' : 'TechArticle',
    name: page.title, description: page.description, url: page.url,
    author: { '@type': 'Person', name: pkg.author.name, url: 'https://github.com/matthews-wong' },
    ...(home ? { codeRepository: repo, programmingLanguage: 'JavaScript', license: repo + '/blob/main/LICENSE' } :
      { headline: page.title, isPartOf: { '@type': 'WebSite', name: project, url: base } })
  };
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escape(title)}</title>
<meta name="description" content="${escape(page.description)}">
<link rel="canonical" href="${page.url}">
<link rel="alternate" type="text/markdown" href="${raw + page.source}">
<link rel="describedby" type="text/plain" href="llms.txt">
<link rel="sitemap" type="application/xml" href="sitemap.xml">
<link rel="stylesheet" href="style.css">
<meta property="og:type" content="${home ? 'website' : 'article'}">
<meta property="og:title" content="${escape(title)}">
<meta property="og:description" content="${escape(page.description)}">
<meta property="og:url" content="${page.url}">
<meta property="og:image" content="${base}assets/post-quantum-cover.jpg">
<meta name="twitter:card" content="summary_large_image">
<script type="application/ld+json">${JSON.stringify(schema).replaceAll('<', '\\u003c')}</script>
</head>
<body>
<nav aria-label="Documentation"><a href="${base}">Post-Quantum Audit MCP</a><a href="${base}#research-and-references">Guides</a><a href="mcp-catalog.json">Tool catalog</a><a href="${repo}">GitHub</a></nav>
<main>
${body}
</main>
<footer>${home ? '' : `<span>Research reviewed <time datetime="${index.reviewed}">${index.reviewed}</time></span>`}<a href="${raw + page.source}">Read Markdown</a><a href="llms.txt">AI documentation index</a><a href="${repo}/blob/main/CITATION.cff">Cite this project</a></footer>
</body>
</html>
`;
}

const outputs = new Map();
for (const page of pages) {
  if (!page.description) throw new Error('Missing page description for ' + page.file);
  outputs.set(page.file, renderPage(page, renderMarkdown(await read(page.source))));
}
outputs.set('mcp-catalog.json', JSON.stringify(catalog, null, 2) + '\n');
outputs.set('sitemap.xml', `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${pages.map(page => '  <url><loc>' + page.url + '</loc></url>').join('\n')}
</urlset>
`);
outputs.set('llms.txt', `# ${project}

> ${description}

Run the Git checkout with Node.js 22 or newer, or build the local Docker image with Docker Compose. MCP clients launch a local stdio process. The default server exposes ${defaults.tools.length} tools, ${defaults.resources.length} resources and ${defaults.prompts.length} prompt. Starting it with --allow-tls exposes ${expanded.tools.length} tools in total.

## Start here

- [README](${raw}README.md): Installation, MCP client configuration, example commands and audit coverage.
- [MCP catalog](${base}mcp-catalog.json): Tool input schemas, required flags, resource URIs and prompt arguments.
- [Primary source index](${raw}knowledge/index.json): Publisher links and guide bibliography. Research reviewed ${index.reviewed}.
- [Software citation](${raw}CITATION.cff): Project authorship and citation metadata.

## Guides

${pages.slice(1).map(page => `- [${page.title}](${raw + page.source}): ${page.description}`).join('\n')}

## Examples

- [CycloneDX cryptography inventory](${raw}examples/crypto-bom.json): Synthetic CBOM for the inventory review tool.
- [Deployment inventory](${raw}examples/inventory.json): Evidence format for the assessment and audit tools.
`);

for (const [name, contents] of outputs) {
  const path = 'docs/' + name;
  if (process.argv.includes('--check')) {
    if (await read(path) !== contents) throw new Error(path + ' is stale. Run npm run docs:build.');
  } else {
    await writeFile(new URL(path, root), contents);
  }
}
