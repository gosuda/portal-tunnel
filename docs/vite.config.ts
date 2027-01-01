import adapter from '@sveltejs/adapter-static';
import tailwindcss from '@tailwindcss/vite';
import { mdsvex, type NodeView, type ParsePlugin } from 'mdsvex';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

const configuredBase = process.env.BASE_PATH || '';
const base = (
	configuredBase === '' ? '' : configuredBase.startsWith('/') ? configuredBase : `/${configuredBase}`
) as '' | `/${string}`;

function legacyHeadingId(text: string) {
	return text
		.toLowerCase()
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/(^-|-$)/g, '');
}

const legacyHeadingAliases: ParsePlugin = {
	name: 'legacy-heading-aliases',
	document(root, ctx) {
		// Reserve all canonical IDs before adding aliases, including later headings.
		const seen = new Set<string>();
		const headings: NodeView[] = [];
		function collect(parent: NodeView) {
			for (let node = parent.first_child; node; node = node.next) {
				if (node.type === 'heading' || node.type === 'html') {
					const id = node.attrs.id ?? node.attrs.attributes?.id;
					if (typeof id === 'string') seen.add(id);
					if (node.depth === 2 || node.depth === 3) headings.push(node);
				}
				if (node.first_child) collect(node);
			}
		}
		collect(root);
		for (const heading of headings) {
			const id = legacyHeadingId(ctx.text(heading));
			if (!id || seen.has(id)) continue;
			seen.add(id);
			heading.prepend('html', { tag: 'span', attributes: { id } });
		}
	}
};

function withTrailingSlash(url: string) {
	const end = url.search(/[?#]/);
	const path = end === -1 ? url : url.slice(0, end);
	const rest = end === -1 ? '' : url.slice(end);
	if (path === '/' || path.endsWith('/')) return url;
	if (path.slice(path.lastIndexOf('/') + 1).includes('.')) return url;
	return path + '/' + rest;
}

export default defineConfig({
	plugins: [
		tailwindcss(),
		mdsvex({
			extensions: ['.md'],
			heading_ids: true,
			smart_punctuation: true,
			parse_plugins: [legacyHeadingAliases],
			links: { base },
			rewrite: (url) => /^\/(?!\/)/.test(url) ? withTrailingSlash(url) : undefined
		}),
		sveltekit({
			extensions: ['.svelte', '.md'],
			adapter: adapter({
				pages: 'build',
				assets: 'build',
				strict: true
			}),
			paths: {
				base,
				relative: false
			},
			prerender: {
				handleMissingId: 'fail'
			}
		})
	]
});
