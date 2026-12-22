import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { unified } from '@astrojs/markdown-remark';

// Blog posts and reports are written by an LLM from attacker-supplied data, so
// their Markdown must never carry raw HTML or script URLs: raw HTML nodes are
// turned into plain text (escaped on output) and javascript:/vbscript:/data:
// links are neutralised. Images (inline and by reference) become plain text
// (alt + URL), so a post can never load anything remote or break the build.
function remarkNoRawHtml() {
  const unsafeUrl = /^\s*(javascript|vbscript|data):/i;
  const defs = {};
  const collect = (node) => {
    if (node.type === 'definition') defs[String(node.identifier).toLowerCase()] = node.url || '';
    if (node.children) node.children.forEach(collect);
  };
  const walk = (node) => {
    if (node.type === 'html') node.type = 'text';
    if (node.type === 'image' || node.type === 'imageReference') {
      const url = node.type === 'image' ? node.url : defs[String(node.identifier).toLowerCase()] || '';
      const alt = node.alt || '';
      Object.keys(node).forEach((k) => { if (k !== 'position') delete node[k]; });
      node.type = 'text';
      node.value = url ? `${alt} (${url})` : alt;
    }
    if ((node.type === 'link' || node.type === 'definition') && unsafeUrl.test(node.url || '')) {
      node.url = '#';
    }
    if (node.children) node.children.forEach(walk);
  };
  return (tree) => { collect(tree); walk(tree); };
}

// Links to other sites in generated posts must not pass ranking or opener access.
function rehypeExternalRel() {
  const walk = (node) => {
    let ext = false;
    if (node.type === 'element' && node.tagName === 'a') {
      try { ext = new URL(String(node.properties?.href || ''), 'https://honey-ai.dev/').origin !== 'https://honey-ai.dev'; } catch {}
    }
    if (ext) {
      node.properties.rel = ['nofollow', 'noopener', 'noreferrer'];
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
    processor: unified({ remarkPlugins: [remarkNoRawHtml], rehypePlugins: [rehypeExternalRel] }),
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
        !page.includes('/api/') &&
        !/\/(cpanel|login|phpmyadmin|wp-admin)\/$/.test(page), // decoys
    }),
  ],
});
