import { normalizeExposeName } from './expose-name';
import type { ShareInput } from './share-link';

export type TunnelCommandOS = 'unix' | 'windows';

export function formatToken(value: string, os: TunnelCommandOS): string {
	if (/^[A-Za-z0-9:/.=_-]+$/.test(value)) return value;
	return os === 'windows'
		? `'${value.replace(/['\u2018-\u201b]/g, '$&$&')}'`
		: "'" + value.replace(/'/g, `'"'"'`) + "'";
}

export function buildTunnelCommand(
	share: ShareInput,
	name: string,
	os: TunnelCommandOS
): { install: string; run: string } {
	const target = share.kind === 'file' ? share.path : share.target || '3000';
	const normalizedName = normalizeExposeName(name);
	const flagArgs: string[] = [];
	if (normalizedName !== '') {
		flagArgs.push(`--name ${formatToken(normalizedName, os)}`);
	}
	let runParts: string[];
	if (share.kind === 'file') {
		const serveArg = target.startsWith('-')
			? `--serve=${formatToken(target, os)}`
			: `--serve ${formatToken(target, os)}`;
		runParts = [serveArg, ...flagArgs];
	} else if (target.startsWith('-')) {
		runParts = [...flagArgs, '--', formatToken(target, os)];
	} else {
		runParts = [formatToken(target, os), ...flagArgs];
	}
	const run = 'portal expose ' + runParts.join(' ');
	const release = 'https://github.com/gosuda/portal-tunnel/releases/latest/download';
	const install = os === 'windows'
		? `$ProgressPreference = 'SilentlyContinue';\nirm ${release}/install.ps1 | iex;`
		: `curl -fsSL ${release}/install.sh | bash && export PATH="$HOME/.local/bin:$HOME/bin:$PATH"`;
	return { install, run };
}
