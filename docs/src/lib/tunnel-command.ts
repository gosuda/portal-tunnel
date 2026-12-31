import { normalizeExposeName } from './expose-name';
import { formatToken, type TunnelCommandOS } from '../../../shared/tunnel/shell';
import type { ShareInput } from './share-link';

export { formatToken };
export type { TunnelCommandOS };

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
			? formatToken(`--serve=${target}`, os)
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
		? `$ProgressPreference = 'SilentlyContinue';\nif (-not (Get-Command portal -ErrorAction SilentlyContinue)) { irm ${release}/install.ps1 | iex };`
		: `curl -fsSL ${release}/install.sh | bash && export PATH="$HOME/.local/bin:$HOME/bin:$PATH"`;
	return { install, run };
}
