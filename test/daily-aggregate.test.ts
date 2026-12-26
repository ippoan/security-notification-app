import { describe, it, expect, beforeAll, vi } from 'vitest';
import { testEnv, setupTestEnvironment, createTestEndpoint } from './helpers/test-helpers';

// 日次通知の件数は明細 (limit 付き) でなく、集計クエリの count から出す。
// 12/9 以降、明細が 100 件 x 2 zone で頭打ちになり毎回「200 events」になっていた。

function detail(ray: string, datetime: string, host: string) {
	return {
		rayName: ray, datetime, action: 'block', clientIP: '1.1.1.1', clientCountryName: 'US',
		clientRequestHTTPMethodName: 'GET', clientRequestHTTPHost: host, clientRequestPath: '/',
		userAgent: 'UA', ruleId: 'r', description: 'd',
	};
}

function captureCalls(apiBody: unknown) {
	const calls: { url: string; body: any }[] = [];
	(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
		calls.push({ url, body: init?.body ? JSON.parse(init.body as string) : undefined });
		if (url.includes('api.cloudflare.com')) {
			return new Response(JSON.stringify(apiBody), { status: 200 });
		}
		return new Response('OK', { status: 200 });
	});
	return calls;
}

describe('daily totals come from the aggregate query', () => {
	beforeAll(() => setupTestEnvironment());

	it('uses ByTimeGroups counts and weighted host rows, not the detail length', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-aggregate'));
		await stub.addEndpoint(createTestEndpoint({ id: 'wh', type: 'webhook', url: 'https://hook.example/wh' }));
		await stub.addEndpoint(createTestEndpoint({ id: 'sl', type: 'slack', url: 'https://hook.example/slack' }));

		const calls = captureCalls({
			data: { viewer: { zones: [
				{
					firewallEventsAdaptive: [detail('older', '2026-12-14T20:00:00Z', 'alc.ippoan.org')],
					hostRows: [
						{ clientRequestHTTPHost: 'alc.ippoan.org', sampleInterval: 3 },
						{ clientRequestHTTPHost: 'alc.ippoan.org', sampleInterval: 2 },
					],
					count_block: [{ count: 5 }],
					count_challenge: [],
				},
				{
					firewallEventsAdaptive: [detail('newer', '2026-12-14T20:50:00Z', 'scanner.evil.ru')],
					// sampleInterval が無い行は 1 として数える
					hostRows: [{ clientRequestHTTPHost: 'scanner.evil.ru' }],
					count_block: [{ count: 0 }],
					count_jschallenge: [{ count: 1 }],
				},
			] } },
		});

		await stub.checkAndNotifySecurityEvents(true);

		const api = calls.find((c) => c.url.includes('api.cloudflare.com'))!;
		expect(api.body.query).toContain('firewallEventsAdaptiveByTimeGroups');
		expect(api.body.query).toContain('count_block');
		expect(api.body.query).toContain('limit: 10000');

		const wh = calls.find((c) => c.url === 'https://hook.example/wh')!.body;
		expect(wh.count).toBe(6);
		expect(wh.byAction).toEqual({ block: 5, jschallenge: 1 });
		expect(wh.classification.actionable).toBe(1);
		expect(wh.classification.hostRowsTruncated).toBe(false);
		// 集計の対象期間 = 24h
		expect(Date.parse(wh.range.end) - Date.parse(wh.range.start)).toBe(24 * 60 * 60 * 1000);
		// 明細は zone をまたいで新しい順
		expect(wh.events.map((e: any) => e.id)).toEqual(['newer', 'older']);

		const sl = calls.find((c) => c.url === 'https://hook.example/slack')!.body;
		expect(sl.text).toBe('🚨 遮断 6 件');
		expect(JSON.stringify(sl.blocks)).toContain('BLOCK: 5, JSCHALLENGE: 1');
		expect(JSON.stringify(sl.blocks)).toContain('and 4 more events');
	});

	it('flags truncated host rows and tolerates zones without aggregate fields', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-aggregate-trunc'));
		await stub.addEndpoint(createTestEndpoint({ id: 'wh2', type: 'webhook', url: 'https://hook.example/wh2' }));

		const hostRows = Array.from({ length: 10000 }, () => ({ clientRequestHTTPHost: 'alc.ippoan.org', sampleInterval: 1 }));
		const calls = captureCalls({
			data: { viewer: { zones: [
				{ firewallEventsAdaptive: [detail('t1', '2026-12-14T20:00:00Z', 'alc.ippoan.org')], hostRows, count_block: [{ count: 12000 }] },
				{ firewallEventsAdaptive: [] },
			] } },
		});

		await stub.checkAndNotifySecurityEvents(true);

		const wh = calls.find((c) => c.url === 'https://hook.example/wh2')!.body;
		expect(wh.count).toBe(12000);
		expect(wh.classification.hostRowsTruncated).toBe(true);
	});

	it('separates non-JP geo blocks from the other events', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-geo'));
		await stub.addEndpoint(createTestEndpoint({ id: 'gwh', type: 'webhook', url: 'https://hook.example/gwh' }));
		await stub.addEndpoint(createTestEndpoint({ id: 'gsl', type: 'slack', url: 'https://hook.example/gsl' }));
		const geoRule = 'Block non-JP access to human-facing sites';
		const calls = captureCalls({
			data: { viewer: { zones: [{
				firewallEventsAdaptive: [detail('scan', '2026-12-14T20:00:00Z', 'alc.ippoan.org')],
				geoEvents: [{ ...detail('geo', '2026-12-14T20:10:00Z', 'leave.ippoan.org'), description: geoRule }],
				hostRows: [{ clientRequestHTTPHost: 'alc.ippoan.org', sampleInterval: 1 }],
				geoRows: [
					{ clientRequestHTTPHost: 'leave.ippoan.org', clientCountryName: 'US', sampleInterval: 2 },
					{ clientRequestHTTPHost: 'trouble.ippoan.org', clientCountryName: 'DE' },
				],
				count_block: [{ count: 4 }],
				count_geo: [{ count: 3 }],
			}] } },
		});

		await stub.checkAndNotifySecurityEvents(true);

		const query = calls.find((c) => c.url.includes('api.cloudflare.com'))!.body.query;
		expect(query).toContain('AND: [{ description_notlike: "Block non-JP%" }, { description_notlike: "Block scanner hosting networks%" }]');
		expect(query).toContain('description_like: "Block non-JP%"');
		// 総数の集計は別枠を除かない
		expect(query).toMatch(/count_block: [^{]*\{[^}]*action: "block" \}/);

		const wh = calls.find((c) => c.url === 'https://hook.example/gwh')!.body;
		expect(wh.count).toBe(4);
		expect(wh.byAction).toEqual({ block: 4 });
		expect(wh.geoBlocked).toEqual({
			total: 3,
			countries: [{ name: 'US', count: 2 }, { name: 'DE', count: 1 }],
			hosts: [{ name: 'leave.ippoan.org', count: 2 }, { name: 'trouble.ippoan.org', count: 1 }],
		});

		const sl = calls.find((c) => c.url === 'https://hook.example/gsl')!.body;
		expect(sl.text).toBe('🚨 遮断 4 件 (探られるパスなど 1 / 海外 3)');
		const blocks = JSON.stringify(sl.blocks);
		expect(blocks).toContain('国別: US (2), DE (1)');
		// 海外拒否の明細は、ほかのイベントの明細に混ぜない
		expect(blocks).not.toContain(geoRule);
	});

	it('separates scanner hosting networks from the other events', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-hosting'));
		await stub.addEndpoint(createTestEndpoint({ id: 'hwh', type: 'webhook', url: 'https://hook.example/hwh' }));
		await stub.addEndpoint(createTestEndpoint({ id: 'hsl', type: 'slack', url: 'https://hook.example/hsl' }));
		const hostingRule = 'Block scanner hosting networks (13 ASNs)';
		const calls = captureCalls({
			data: { viewer: { zones: [{
				firewallEventsAdaptive: [detail('scan', '2026-12-14T20:00:00Z', 'alc.ippoan.org')],
				hostingEvents: [{ ...detail('net', '2026-12-14T20:10:00Z', 'stash.mtamaramu.com'), description: hostingRule }],
				hostRows: [{ clientRequestHTTPHost: 'alc.ippoan.org', sampleInterval: 1 }],
				hostingRows: [{ clientRequestHTTPHost: 'stash.mtamaramu.com', clientCountryName: 'NL', description: hostingRule, sampleInterval: 4 }],
				count_block: [{ count: 5 }],
				count_hosting: [{ count: 4 }],
			}] } },
		});

		await stub.checkAndNotifySecurityEvents(true);

		const query = calls.find((c) => c.url.includes('api.cloudflare.com'))!.body.query;
		expect(query).toContain('description_like: "Block scanner hosting networks%"');

		const wh = calls.find((c) => c.url === 'https://hook.example/hwh')!.body;
		expect(wh.count).toBe(5);
		expect(wh.classification.categories.flatMap((c: any) => c.hosts)).toEqual([{ host: 'alc.ippoan.org', count: 1 }]);
		expect(wh.hostingBlocked).toEqual({
			total: 4,
			countries: [{ name: 'NL', count: 4 }],
			hosts: [{ name: 'stash.mtamaramu.com', count: 4 }],
		});
		expect(wh.rules.own[0].count).toBe(4);

		const sl = calls.find((c) => c.url === 'https://hook.example/hsl')!.body;
		expect(sl.text).toBe('🚨 遮断 5 件 (探られるパスなど 1 / 業者の網 4)');
		const blocks = JSON.stringify(sl.blocks);
		expect(blocks).toContain('スキャン業者の網ごと遮断');
		// 明細は、ほかのイベントの明細に混ぜない
		expect(blocks).not.toContain(hostingRule);
	});

	it('judges the successes with the route list and CF Access, end to end', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-verdicts'));
		await stub.addEndpoint(createTestEndpoint({ id: 'vsl', type: 'slack', url: 'https://hook.example/vsl' }));
		await stub.addEndpoint(createTestEndpoint({ id: 'vwh', type: 'webhook', url: 'https://hook.example/vwh' }));
		const calls: { url: string; body: any }[] = [];
		const success = (host: string, trigger: string) => ({
			value: 2,
			groups: Object.entries({
				'$workers.event.request.cf.asn': 1, '$workers.event.request.cf.asOrganization': 'X', '$workers.event.request.cf.country': 'US',
				'$workers.event.request.headers.host': host, '$workers.event.response.status': 200, '$metadata.trigger': trigger,
			}).map(([key, value]) => ({ key, value })),
		});
		(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
			const body = init?.body ? JSON.parse(init.body as string) : undefined;
			calls.push({ url, body });
			if (url.includes('raw.githubusercontent.com')) return Response.json({
				hosts: { prod: { auth: 'auth.x.org' } }, badKey: { headers: {}, wsProtocol: '', body: { id: '' } }, refuse: {}, public: { auth: ['GET /login'] },
			});
			if (url.includes('/access/apps')) return Response.json({ result: [{ type: 'self_hosted', self_hosted_domains: ['gated.x.org'], policies: [] }] });
			if (url.includes('/telemetry/query')) {
				const rows = body.queryId.endsWith('-tests') ? [] : [success('auth.x.org', 'GET /login'), success('gated.x.org', 'GET /'), success('auth.x.org', 'GET /leak')];
				return Response.json({ result: { calculations: [{ aggregates: rows }] } });
			}
			return Response.json({ data: { viewer: { zones: [{ firewallEventsAdaptive: [detail('v', '2026-12-14T20:00:00Z', 'alc.ippoan.org')], count_block: [{ count: 1 }] }] } } });
		});

		await stub.checkAndNotifySecurityEvents(true);

		const { verdicts } = calls.find((c) => c.url === 'https://hook.example/vwh')!.body;
		expect(verdicts.attention.map((p: any) => [p.host, p.okPaths])).toEqual([['auth.x.org', [{ path: 'GET /leak', count: 2 }]]]);
		expect(verdicts.settled.map((p: any) => [p.host, p.reasons])).toEqual([['auth.x.org', ['誰でも使ってよい口']], ['gated.x.org', ['CF Access を通った']]]);
		const texts = calls.find((c) => c.url === 'https://hook.example/vsl')!.body.blocks.map((b: any) => b.text?.text ?? '');
		expect(texts.find((t: string) => t.includes('中身を返した応答'))).toContain('auth.x.org ← X: GET /leak (2)');
	});

	it('puts a closed host in its own section', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-closed'));
		await stub.addEndpoint(createTestEndpoint({ id: 'csl', type: 'slack', url: 'https://hook.example/csl' }));
		const calls: { url: string; body: any }[] = [];
		(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
			calls.push({ url, body: init?.body ? JSON.parse(init.body as string) : undefined });
			if (url.includes('cloudflare-dns.com')) return Response.json({ Status: 3 });
			if (url.includes('/telemetry/query')) return Response.json({ result: { calculations: [{ aggregates: [] }] } });
			return Response.json({ data: { viewer: { zones: [{
				firewallEventsAdaptive: [detail('c', '2026-12-14T20:00:00Z', 'gone.x-staging.ippoan.org')],
				hostRows: [{ clientRequestHTTPHost: 'gone.x-staging.ippoan.org', sampleInterval: 2 }],
				count_block: [{ count: 2 }],
			}] } }, result: [] });
		});

		await stub.checkAndNotifySecurityEvents(true);

		const sl = calls.find((c) => c.url === 'https://hook.example/csl')!.body;
		expect(sl.text).not.toContain('要対応');
		const texts = sl.blocks.map((b: any) => b.text?.text ?? '');
		expect(texts.find((t: string) => t.includes('守るか決める host'))).toContain('• なし');
		expect(texts.find((t: string) => t.includes('閉じた host'))).toContain('gone.x-staging.ippoan.org (2)');
	});

	it('handles a batch that has only geo blocks (no aggregate stats)', async () => {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName('daily-geo-only'));
		await stub.addEndpoint(createTestEndpoint({ id: 'gwo', type: 'webhook', url: 'https://hook.example/gwo' }));
		const calls = captureCalls({});
		await stub.sendNotificationsBatch([{
			id: 'g', timestamp: '2026-12-14T20:00:00Z', action: 'block', clientIP: '1.1.1.1', country: 'US',
			method: 'GET', host: 'leave.ippoan.org', uri: '/', userAgent: '', ruleId: 'r', ruleName: 'Block non-JP access',
		}]);
		const wh = calls.find((c) => c.url === 'https://hook.example/gwo')!.body;
		expect(wh.count).toBe(1);
		expect(wh.geoBlocked.total).toBe(1);
	});
});
