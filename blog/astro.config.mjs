import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { unified } from '@astrojs/markdown-remark';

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
  // Astro 7 defaults to 'jsx', which drops whitespace between inline elements.
  // Keep the pre-7 behaviour so the rendered pages do not change.
  compressHTML: true,
  // Astro 7 renders Markdown with Sätteri by default; stay on the unified
  // (remark/rehype) pipeline so the sanitising plugin above keeps running.
  markdown: {
    processor: unified({ remarkPlugins: [remarkNoRawHtml] }),
  },
  // Always emit scripts as files under /_astro: small ones would otherwise be
  // inlined, and the CSP (vercel.json) does not allow inline scripts.
  vite: {
    build: {
      assetsInlineLimit: 0,
      // Vite 8 minifies CSS for Safari 16.4+ by default (e.g. `@media (width<=720px)`),
      // which older browsers ignore. Keep the browser floor the blog had before.
      cssTarget: ['chrome87', 'edge88', 'firefox78', 'safari14'],
    },
  },
  integrations: [
    sitemap({
      filter: (page) =>
        !page.includes('/admin') &&
        !page.includes('/api/'),
    }),
  ],
});
