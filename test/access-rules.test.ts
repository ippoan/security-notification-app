import { describe, it, expect, beforeAll, vi } from 'vitest';
import {
	accessRulesFromApps,
	classifyHost,
	findAccessRule,
	DEFAULT_CLASSIFY_CONFIG,
	type AccessApp,
} from '../src/classify';
import { testEnv, setupTestEnvironment, createTestEndpoint } from './helpers/test-helpers';

const everyone = [{ everyone: {} }];
const allow = [{ decision: 'allow', include: [{ email: { email: 'me@example.com' } }] }];

const APPS: AccessApp[] = [
	{ type: 'self_hosted', domain: 'ohishi2.mtamaramu.com', self_hosted_domains: ['ohishi2.mtamaramu.com'], policies: [{ decision: 'allow', include: everyone }] },
	{ type: 'self_hosted', domain: '*-staging.ippoan.org', policies: allow },
	{ type: 'self_hosted', domain: 'auth-staging.ippoan.org', policies: [{ decision: 'bypass', include: everyone }] },
	{ type: 'self_hosted', domain: 'alc.ippoan.org/', policies: [{ decision: 'bypass', include: everyone }] },
	{ type: 'self_hosted', domain: 'all-paths.ippoan.org/*', policies: allow },
	{ type: 'self_hosted', domain: 'tc-ohishi.mtamaramu.com/api/broadcast', policies: allow },
	// 特定の IP だけ素通しにする app は保護済み
	{ type: 'self_hosted', domain: 'office.mtamaramu.com', policies: [{ decision: 'bypass', include: [{ ip: { ip: '192.0.2.1/32' } }] }] },
	{ type: 'self_hosted', domain: 'no-include.mtamaramu.com', policies: [{ decision: 'bypass' }] },
	{ type: 'self_hosted', domain: 'no-policy.mtamaramu.com' },
	{ type: 'self_hosted' },
	{ type: 'warp', domain: 'team.cloudflareaccess.com/warp', policies: allow },
];

describe('CF Access の app から分類する', () => {
	const cfg = { ...DEFAULT_CLASSIFY_CONFIG, access: accessRulesFromApps(APPS) };

	it.each([
		['ohishi2.mtamaramu.com', 'gated'],
		['OHISHI2.mtamaramu.com:8080', 'gated'],
		['dtako-staging.ippoan.org', 'gated'],
		['all-paths.ippoan.org', 'gated'],
		['office.mtamaramu.com', 'gated'],
		['no-include.mtamaramu.com', 'gated'],
		['no-policy.mtamaramu.com', 'gated'],
		// `*` は 1 段分だけ (Access の実際の効き方)
		['alarm.notify-staging.ippoan.org', 'access-candidate'],
		// 手書きの gated (`*-dev.ippoan.org`) は、Access の一覧があるときは見ない
		['foo-dev.ippoan.org', 'access-candidate'],
		// 全員を素通しにする app は公開。wildcard より具体的な host が勝つ
		['auth-staging.ippoan.org', 'public'],
		['alc.ippoan.org', 'public'],
		// path だけの app は host を守らない
		['tc-ohishi.mtamaramu.com', 'public'],
		['scanner.evil.example', 'unknown'],
	])('%s → %s', (host, expected) => {
		expect(classifyHost(host, cfg)).toBe(expected);
	});

	it('具体的な host が後ろに在っても wildcard より優先する', () => {
		const rules = [
			{ pattern: '*.ippoan.org', open: false },
			{ pattern: '*-staging.ippoan.org', open: false },
			{ pattern: 'auth-staging.ippoan.org', open: true },
		];
		expect(findAccessRule('auth-staging.ippoan.org', rules)?.open).toBe(true);
		expect(findAccessRule('x-staging.ippoan.org', rules)?.pattern).toBe('*-staging.ippoan.org');
		expect(findAccessRule('example.com', rules)).toBeUndefined();
	});

	it('一覧が無いときは手書きの gated を見る (ポート番号は外す)', () => {
		expect(classifyHost('foo-dev.ippoan.org:8443')).toBe('gated');
		expect(classifyHost('ichibanboshi.ippoan.org:8080')).toBe('public');
	});
});

describe('日次通知で CF Access の一覧を引く', () => {
	beforeAll(() => setupTestEnvironment());

	const graphql = {
		data: { viewer: { zones: [{
			firewallEventsAdaptive: [{
				rayName: 'r1', datetime: '2026-12-24T20:00:00Z', action: 'block', clientIP: '192.0.2.1', clientCountryName: 'US',
				clientRequestHTTPMethodName: 'GET', clientRequestHTTPHost: 'ohishi2.mtamaramu.com', clientRequestPath: '/',
				userAgent: 'UA', ruleId: 'r', description: 'd',
			}],
			hostRows: [{ clientRequestHTTPHost: 'ohishi2.mtamaramu.com', sampleInterval: 1 }],
			count_block: [{ count: 1 }],
		}] } },
	};

	async function run(name: string, access: (page: string) => Response) {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName(name));
		await stub.addEndpoint(createTestEndpoint({ id: 'wh', type: 'webhook', url: 'https://hook.example/wh' }));
		await stub.addEndpoint(createTestEndpoint({ id: 'sl', type: 'slack', url: 'https://hook.example/sl' }));
		const pages: string[] = [];
		const sent: Record<string, any> = {};
		(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
			if (url.includes('/access/apps')) {
				const page = new URL(url).searchParams.get('page')!;
				pages.push(page);
				return access(page);
			}
			if (url.includes('api.cloudflare.com')) return Response.json(graphql);
			sent[url] = JSON.parse(init!.body as string);
			return new Response('OK');
		});
		await stub.checkAndNotifySecurityEvents(true);
		return { pages, wh: sent['https://hook.example/wh'], sl: JSON.stringify(sent['https://hook.example/sl']) };
	}

	const count = (wh: any, category: string) => wh.classification.categories.find((c: any) => c.category === category).count;

	it('全ページを引いて、付いている host を済みにする', async () => {
		const { pages, wh, sl } = await run('access-live', (page) =>
			Response.json({ result: page === '2' ? [APPS[0]] : [APPS[1]], result_info: { total_pages: 2 } }));
		expect(pages).toEqual(['1', '2']);
		expect(wh.classification.source).toBe('access-api');
		expect(count(wh, 'gated')).toBe(1);
		expect(sl).not.toContain('一覧を取れなかった');
	});

	it('ページ数が無い応答は 1 ページとして扱う', async () => {
		const { pages, wh } = await run('access-nopage', () => Response.json({ result: [APPS[0]] }));
		expect(pages).toEqual(['1']);
		expect(count(wh, 'gated')).toBe(1);
	});

	it.each([
		['権限が無い', () => Response.json({ success: false, errors: [{ code: 10000 }] }, { status: 403 })],
		['JSON でない', () => new Response('bad gateway', { status: 502 })],
	])('一覧を取れなくても通知は送り、その旨を書く (%s)', async (name, response) => {
		const { wh, sl } = await run(`access-fail-${name}`, response);
		expect(wh.count).toBe(1);
		expect(wh.classification.source).toBe('patterns');
		expect(count(wh, 'public')).toBe(1);
		expect(sl).toContain('一覧を取れなかった');
	});
});
