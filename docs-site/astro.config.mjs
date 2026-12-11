import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://botrange.dev',
  integrations: [
    starlight({
      title: 'BotRange',
      description: 'Open-source, evidence-first bot-defense testing harness.',
      favicon: '/favicon.svg',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/WebDecoy/botrange',
        },
      ],
      sidebar: [
        { slug: 'index', label: 'Overview' },
        {
          label: 'Guides',
          items: [{ autogenerate: { directory: 'guides' } }],
        },
        {
          label: 'Reference',
          items: [{ autogenerate: { directory: 'reference' } }],
        },
        {
          label: 'Project',
          collapsed: true,
          items: [{ autogenerate: { directory: 'project', collapsed: true } }],
        },
      ],
      customCss: ['./src/styles/custom.css'],
    }),
  ],
});
