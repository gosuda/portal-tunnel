import { describe, expect, it } from 'bun:test';

import vectors from '../../../shared/tunnel/vectors.json';
import { normalizeExposeName } from './expose-name';
import { classifyShareInput } from './share-link';
import { buildTunnelCommand, formatToken } from './tunnel-command';

describe('docs tunnel command helpers', () => {
	it('matches shared exposeName vectors', () => {
		for (const row of vectors.exposeName) {
			expect(normalizeExposeName(row.input)).toBe(row.expected);
		}
	});

	it('matches shared shareInput vectors', () => {
		for (const row of vectors.shareInput) {
			expect(classifyShareInput(row.input)).toEqual({
				kind: row.kind as 'url' | 'file' | 'port',
				target: row.target,
				path: row.path
			});
		}
	});

	it('matches shared shellToken vectors', () => {
		for (const row of vectors.shellToken) {
			expect(formatToken(row.value, 'unix')).toBe(row.unix);
			expect(formatToken(row.value, 'windows')).toBe(row.windows);
		}
	});

	it('guards option-like targets behind --', () => {
		const cmd = buildTunnelCommand(classifyShareInput('--serve=.'), 'my-app', 'unix');
		expect(cmd.run).toBe('portal expose --name my-app -- --serve=.');
	});

	it('quotes an option-like serve path as one shell token', () => {
		const cmd = buildTunnelCommand({ kind: 'file', target: '', path: '-my site' }, 'my-app', 'unix');
		expect(cmd.run).toBe("portal expose '--serve=-my site' --name my-app");
	});

	it('skips the elevated Windows installer when portal is already on PATH', () => {
		const cmd = buildTunnelCommand({ kind: 'port', target: '3000', path: '' }, 'my-app', 'windows');
		expect(cmd.install).toBe(
			"$ProgressPreference = 'SilentlyContinue';\nif (-not (Get-Command portal -ErrorAction SilentlyContinue)) { irm https://github.com/gosuda/portal-tunnel/releases/latest/download/install.ps1 | iex };"
		);
	});
});
