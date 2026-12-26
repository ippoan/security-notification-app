import { describe, it, expect, beforeAll, vi } from 'vitest';
import { summarizeRules, renderRuleLines } from '../src/classify';
import { testEnv, setupTestEnvironment, createTestEndpoint } from './helpers/test-helpers';

const NETWORKS = 'Block scanner hosting networks (BESTDC / TECHOFF / TechTies / TC DATACENTER)';
const PATHS = 'Block scanner paths (.env/.git/.aws/.php) before workers';

describe('rule counts', () => {
	it('always lists own rules, and merges the same rule across zones', () => {
		const s = summarizeRules([
			{ rule: PATHS, count: 3 },
			{ rule: `${PATHS}; .php exempt on pma-nginx (phpMyAdmin)`, count: 2 },
			{ rule: 'Wordpress - File Inclusion', count: 1 },
			{ rule: 'ASP.NET - Code Injection', count: 4 },
		]);
		expect(renderRuleLines(s)).toEqual([
			'スキャン業者の網: 0',
			'探られるパス (.env/.git など): 5',
			'海外からの閲覧: 0',
			'80/443 以外のポート: 0',
			'Cloudflare の標準ルール: 5 — ASP.NET - Code Injection (4), Wordpress - File Inclusion (1)',
		]);
	});

	it('caps the other rules but keeps their total', () => {
		const rows = Array.from({ length: 12 }, (_, i) => ({ rule: `rule ${i}`, count: 12 - i }));
		const last = renderRuleLines(summarizeRules(rows)).at(-1)!;
		expect(last).toContain('標準ルール: 78 — rule 0 (12)');
		expect(last).toContain('rule 9 (3), ほか 2 種類');
		expect(renderRuleLines(summarizeRules([])).at(-1)).toBe('Cloudflare の標準ルール: 0');
	});
});

describe('rule counts in the daily report', () => {
	beforeAll(() => setupTestEnvironment());

	it('counts host rows and geo rows of every zone by rule', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('rule-counts'));
		await stub.addEndpoint(createTestEndpoint({ id: 'rwh', type: 'webhook', url: 'https://hook.example/rwh' }));
		await stub.addEndpoint(createTestEndpoint({ id: 'rsl', type: 'slack', url: 'https://hook.example/rsl' }));
		const calls: { url: string; body: any }[] = [];
		const row = (description: string | undefined, sampleInterval: number) => ({
			clientRequestHTTPHost: 'a.ippoan.org', clientCountryName: 'NL', description, sampleInterval,
		});
		(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
			calls.push({ url, body: init?.body ? JSON.parse(init.body as string) : undefined });
			return new Response(JSON.stringify({ data: { viewer: { zones: [
				{
					firewallEventsAdaptive: [{ rayName: 'r1', datetime: '2026-12-25T00:00:00Z', action: 'block' }],
					hostRows: [row(undefined, 1)],
					hostingRows: [row(NETWORKS, 10)],
					geoRows: [row('Block non-JP access to human-facing sites', 7)],
				},
				{ hostingRows: [row(NETWORKS, 5)] },
			] } } }), { status: 200 });
		});

		await stub.checkAndNotifySecurityEvents(true);

		const query = calls.find((c) => c.url.includes('graphql'))!.body.query as string;
		expect(query).toMatch(/hostRows:[^)]*\) \{[^}]*description/);
		const wh = calls.find((c) => c.url.endsWith('/rwh'))!.body;
		expect(wh.rules.own.map((r: any) => r.count)).toEqual([15, 0, 7, 0]);
		expect(wh.rules.others).toEqual([{ name: 'Unknown', count: 1 }]);
		const sl = JSON.stringify(calls.find((c) => c.url.endsWith('/rsl'))!.body.blocks);
		expect(sl).toContain('スキャン業者の網: 15');
	});
});
