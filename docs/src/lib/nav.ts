import { resolve } from '$app/paths';
import type { RouteId } from '$app/types';

export type NavHref = Exclude<RouteId, `${string}[${string}`>;

export interface NavItem {
	title: string;
	href: NavHref;
}

export interface NavSection {
	title: string;
	badge?: string;
	defaultOpen?: boolean;
	items: NavItem[];
}

export interface FlatNavItem extends NavItem {
	section: string;
}

// resolve is overload-generic for one concrete route at a time and rejects a union
// even when every member is valid. Navigation values are already constrained by
// NavHref, so this boundary performs the single widening needed to call it.
export function resolveNavHref(href: NavHref): string {
	return resolve(href as '/');
}

export function resolveGeneratedPath(path: string): string {
	return resolveNavHref(path as NavHref);
}

export function flattenNavigation(): FlatNavItem[] {
	return navigation.flatMap((s) => s.items.map((item) => ({ ...item, section: s.title })));
}

export function getPrevNext(pathname: string): { prev: FlatNavItem | null; next: FlatNavItem | null } {
	const items = flattenNavigation();
	const index = items.findIndex((item) => {
		const target = resolveNavHref(item.href);
		return pathname === `${target}/` || pathname === target;
	});
	if (index === -1) return { prev: null, next: null };
	return {
		prev: index > 0 ? items[index - 1] : null,
		next: index < items.length - 1 ? items[index + 1] : null
	};
}

export const guidesNavigation: NavSection[] = [
	{
		title: 'Quick Start',
		defaultOpen: true,
		items: [
			{ title: 'What is Portal?', href: '/what-is-portal' },
			{ title: 'Feature Inventory', href: '/features' },
			{ title: 'Prerequisites', href: '/prerequisites' },
			{ title: 'Getting Started', href: '/getting-started' }
		]
	},
	{
		title: 'Core Concepts',
		items: [
			{ title: 'Overview', href: '/concepts' },
			{ title: 'Architecture', href: '/architecture' },
			{ title: 'Security Model', href: '/security-model' },
			{ title: 'Keyless TLS Explained', href: '/keyless-tls' }
		]
	},
	{
		title: 'Guides',
		items: [
			{ title: 'Self-Hosting', href: '/self-hosting' },
			{ title: 'Portal Agent', href: '/portal-agent' },
			{ title: 'Portal Desktop', href: '/portal-desktop' },
			{ title: 'TCP/UDP Tunneling', href: '/tcp-udp-tunneling' },
			{ title: 'Game Server Hosting', href: '/game-server-hosting' },
			{ title: 'Webhook and Discord Endpoints', href: '/webhook-endpoints' },
			{ title: 'AI Agent Web UIs', href: '/agent-backends' },
			{ title: 'Browser VS Code', href: '/vscode-web' },
			{ title: 'Wallet and ENS', href: '/wallet-and-ens' },
			{ title: 'Application Authentication', href: '/siwe-authentication' },
			{ title: 'Deployment', href: '/deployment' },
			{ title: 'Kubernetes', href: '/kubernetes' },
			{ title: 'Unprivileged Sandboxes', href: '/unprivileged-sandboxes' },
			{ title: 'Relay Replacement', href: '/relay-replacement' },
			{ title: 'Configuration', href: '/configuration' }
		]
	}
];

export const referencesNavigation: NavSection[] = [
	{
		title: 'Reference',
		defaultOpen: true,
		items: [
			{ title: 'CLI Reference', href: '/cli-reference' },
			{ title: 'API Reference', href: '/api-reference' },
			{ title: 'SDK API', href: '/api-reference/sdk' },
			{ title: 'Admin and Policy API', href: '/api-reference/admin' }
		]
	}
];

export const navigation: NavSection[] = [...guidesNavigation, ...referencesNavigation];

export function isReferencePage(pathname: string): boolean {
	const normalized = pathname.length > 1 ? pathname.replace(/\/$/, '') : pathname;
	return referencesNavigation.some((section) =>
		section.items.some((item) => resolveNavHref(item.href) === normalized)
	);
}
