import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

// Blog posts and reports are written by an LLM from attacker-supplied data, so
// their Markdown must never carry raw HTML or script URLs: raw HTML nodes are
// turned into plain text (escaped on output) and javascript:/vbscript:/data:
// links are neutralised.
function remarkNoRawHtml() {
  const unsafeUrl = /^\s*(javascript|vbscript|data):/i;
  const walk = (node) => {
    if (node.type === 'html') node.type = 'text';
    if ((node.type === 'link' || node.type === 'definition') && unsafeUrl.test(node.url || '')) {
      node.url = '#';
    }
    if (node.children) node.children.forEach(walk);
  };
  return walk;
}

export default defineConfig({
  output: 'static',
  site: 'https://honey-ai.dev',
  markdown: {
    remarkPlugins: [remarkNoRawHtml],
  },
  // Always emit scripts as files under /_astro: small ones would otherwise be
  // inlined, and the CSP (vercel.json) does not allow inline scripts.
  vite: {
    build: { assetsInlineLimit: 0 },
  },
  integrations: [
    sitemap({
      filter: (page) =>
        !page.includes('/admin') &&
        !page.includes('/api/'),
    }),
  ],
});
