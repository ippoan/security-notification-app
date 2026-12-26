import { describe, it, expect, beforeAll, vi } from 'vitest';
import {
	BLOCKED_ASNS, summarizeNetworks, parsePassed, passedQuery, renderNetworksHtml, renderPassedHtml, renderSettledPassedHtml, summarizePassed, NETWORKS_FALLBACK_NOTE,
	type NetworkRow, type PassedRow,
} from '../src/networks';
import { testEnv, setupTestEnvironment, createTestEndpoint } from './helpers/test-helpers';

const row = (asn: number, name: string, country: string, count: number): NetworkRow => ({ asn, name, country, count });
const aggregate = (asn: number, org: string, country: string, value: number, host = 'a.ippoan.org', status = 404, trigger = '') => ({
	value,
	groups: [
		{ key: '$workers.event.request.cf.asn', value: asn },
		{ key: '$workers.event.request.cf.asOrganization', value: org },
		{ key: '$workers.event.request.cf.country', value: country },
		{ key: '$workers.event.request.headers.host', value: host },
		{ key: '$workers.event.response.status', value: status },
		{ key: '$metadata.trigger', value: trigger },
	],
});
const passed = (asn: number, name: string, country: string, count: number, host: string, status: number, trigger = '', agent = ''): PassedRow =>
	({ asn, name, country, count, host, status, trigger, agent });
const telemetry = (...aggregates: unknown[]) => ({ success: true, result: { calculations: [{ aggregates }] } });
const escape = (s: string) => s.replace(/</g, '&lt;');

describe('networks', () => {
	it('merges countries per AS, drops JP, and puts the most passed first', () => {
		const s = summarizeNetworks(
			[row(396982, 'Google LLC', 'US', 5), row(396982, 'Google LLC', 'FI', 4), row(4713, 'DOCOMO', 'JP', 99), row(64500, 'NewHost', 'NL', 20)],
			[row(48090, 'TECHOFF', 'NL', 100), row(64500, 'NewHost', 'NL', 1), row(0, '', 'US', 7), row(64501, 'Small', 'US', 1)],
		);
		expect(s.map((n) => [n.asn, n.countries.join(), n.passed, n.blocked, n.note])).toEqual([
			[64500, 'NL', 20, 1, 'まだ止めていない'],
			[396982, 'US,FI', 9, 0, '共用クラウド (網ごとは不可)'],
			[48090, 'NL', 0, 100, '網ごと遮断中'],
			[64501, 'US', 0, 1, 'まだ止めていない'],
		]);
	});

	it('renders the table, escapes names, and caps the rows', () => {
		const many = Array.from({ length: 17 }, (_, i) => row(64500 + i, i === 0 ? '<b>x' : `n${i}`, 'US', 20 - i));
		const html = renderNetworksHtml(summarizeNetworks(many, []), true, escape);
		expect(html).toContain('&lt;b>x');
		expect(html).toContain('ほか 2 業者');
		expect(html).not.toContain(NETWORKS_FALLBACK_NOTE);
	});

	it('lists blocked networks in their own table even when nothing of theirs passed', () => {
		const many = Array.from({ length: 16 }, (_, i) => row(64500 + i, `n${i}`, 'US', 20 - i));
		const html = renderNetworksHtml(summarizeNetworks(many, [row(197170, 'TechTies', 'NL', 5), row(48090, 'TECHOFF', 'NL', 9)]), true, escape);
		const [open, blocked] = html.split('🚫 網ごと遮断中の業者');
		expect(open).not.toContain('TECHOFF');
		expect(open).toContain('まだ止めていない</td>');
		expect(blocked).toContain(`(${BLOCKED_ASNS.size} 網)`);
		expect(blocked.indexOf('TECHOFF')).toBeLessThan(blocked.indexOf('TechTies'));
		expect(blocked).toContain('アクセスの無かった遮断中の網: AS216014');
		const all = renderNetworksHtml(summarizeNetworks([], Array.from(BLOCKED_ASNS, (asn) => row(asn, 'x', 'NL', 1))), true, escape);
		expect(all).not.toContain('アクセスの無かった');
	});

	it('shows "-" and the note when the Worker logs are unavailable', () => {
		const html = renderNetworksHtml(summarizeNetworks(null, [row(1, 'a', 'US', 2)]), false, escape);
		expect(html).toContain(NETWORKS_FALLBACK_NOTE);
		expect(html).toContain('>-</td>');
		expect(html).not.toContain('ほか');
	});

	it('reads telemetry aggregates and rejects other shapes', () => {
		expect(parsePassed(telemetry(aggregate(1, 'a', 'US', 3, 'h', 200, 'GET /'), { value: 2 }))).toEqual([
			passed(1, 'a', 'US', 3, 'h', 200, 'GET /'), passed(0, '', '', 2, '', 0, ''),
		]);
		expect(() => parsePassed({ success: false })).toThrow();
		const q = passedQuery(new Date(1000), new Date(2000), 'all') as any;
		expect(q.timeframe).toEqual({ from: 1000, to: 2000 });
		expect(JSON.stringify(q.parameters.groupBys)).not.toContain('$metadata.trigger');
		const p = passedQuery(new Date(1000), new Date(2000), 'paths') as any;
		expect(p.parameters.groupBys.slice(-2).map((g: any) => g.value)).toEqual(['$metadata.trigger', '$workers.event.request.headers.user-agent']);
		expect(p.parameters.filters).toHaveLength(4);
		const t = passedQuery(new Date(1000), new Date(2000), 'tests') as any;
		expect(t.parameters.filters.at(-1)).toMatchObject({ operation: 'regex', value: expect.stringContaining('ippoan-') });
	});

	it('groups what the Workers returned by host and network, successes first', () => {
		const s = summarizePassed(
			[
				passed(1, 'Google', 'US', 9, 'a', 404), passed(1, 'Google', 'FI', 1, 'a', 401), passed(1, 'Google', 'US', 2, 'a', 302),
				passed(2, 'X', 'NL', 1, 'b', 200), passed(2, 'X', 'NL', 1, 'b', 500), passed(3, 'Y', 'NL', 1, 'a', 403),
				passed(396982, 'Anthropic, PBC', 'US', 5, 'a', 200), passed(396982, 'Anthropic, PBC', 'US', 1, 'b', 200),
			],
			[
				passed(2, 'X', 'NL', 1, 'b', 200, 'GET /<x>', 'Mozilla/5.0 (X11) HeadlessChrome/159.0'), passed(2, 'X', 'NL', 3, 'b', 200, 'GET /y', 'GitHub-Hookshot/61a'), passed(2, 'X', 'DE', 1, 'b', 200, 'GET /y', 'GitHub-Hookshot/62b'),
				passed(396982, 'Anthropic, PBC', 'US', 5, 'a', 200, 'POST /mcp'),
			],
		);
		expect(s.rows.map((r) => [r.host, r.name, r.ok, r.redirected, r.denied, r.notFound, r.other])).toEqual([
			['b', 'X', 1, 0, 0, 0, 1],
			['a', 'Google', 0, 2, 1, 9, 0],
			['a', 'Y', 0, 0, 1, 0, 0],
		]);
		expect(s.rows[0].okPaths).toEqual([{ path: 'GET /y', count: 4 }, { path: 'GET /<x>', count: 1 }]);
		expect(s.rows[0].agents).toEqual([{ name: 'GitHub-Hookshot', count: 4 }, { name: '自動ブラウザ', count: 1 }]);
		expect(s.own).toEqual([{ name: 'Claude', count: 6 }]);
		const html = renderPassedHtml(s, undefined, escape) + renderSettledPassedHtml(s, undefined, escape);
		expect(html).toContain('GET /y (4), GET /&lt;x> (1)');
		expect(html).toContain('<td>GitHub-Hookshot, 自動ブラウザ</td>');
		// 1 件も成功の無い相手は、行にせず合計だけ書く
		expect(html).not.toContain('Google (US, FI)');
		expect(html).toContain('中身を 1 件も返していない相手が 2 組: 無し (404) 9 件、認証で拒否 2 件、転送 2 件、その他 0 件');
		expect(html).toContain('Claude 6 件');
		expect(html).not.toContain('載せきれない分');
	});

	it('names agents for the table', () => {
		const agents = ['Mozilla/5.0 (X11; Linux) Chrome/1', '', 'curl/8.5.0'].map((agent) =>
			summarizePassed([passed(1, 'X', 'NL', 1, 'h', 200)], [passed(1, 'X', 'NL', 1, 'h', 200, 'GET /', agent)]).rows[0].agents[0].name);
		expect(agents).toEqual(['ブラウザ', '名乗り無し', 'curl']);
	});

	it('moves our own GitHub and test traffic to a separate table', () => {
		const HOOK = 'GitHub-Hookshot/61a';
		const s = summarizePassed(
			[passed(8075, 'Microsoft', 'US', 10, 'ci', 200), passed(8075, 'Microsoft', 'US', 4, 'auth', 401), passed(1, 'X', 'NL', 1, 'ci', 404)],
			[passed(8075, 'Microsoft', 'US', 8, 'ci', 200, 'POST /webhooks', HOOK), passed(8075, 'Microsoft', 'US', 2, 'ci', 200, 'GET /admin', 'curl/8')],
			[
				passed(8075, 'Microsoft', 'US', 5, 'ci', 200, 'POST /webhooks', HOOK), passed(8075, 'Microsoft', 'US', 3, 'ci', 200, 'POST /webhooks', HOOK),
				passed(8075, 'Microsoft', 'US', 4, 'auth', 401, 'GET /x', 'Mozilla/5.0 (X11) HeadlessChrome/159 ippoan-auth-check/1.0'),
			],
		);
		// 目印の無い分だけが、業者の表に残る
		expect(s.rows.map((r) => [r.host, r.name, r.ok, r.notFound, r.okPaths, r.agents])).toEqual([
			['ci', 'Microsoft', 2, 0, [{ path: 'GET /admin', count: 2 }], [{ name: 'curl', count: 2 }]],
			['ci', 'X', 0, 1, [], []],
		]);
		expect(s.tests.map((r) => [r.host, r.ok, r.denied, r.agents[0].name, r.okPaths])).toEqual([
			['ci', 8, 0, 'GitHub-Hookshot', [{ path: 'POST /webhooks', count: 8 }]],
			['auth', 0, 4, 'ippoan-auth-check', []],
		]);
		const [main, tests] = [renderPassedHtml(s, undefined, escape), renderSettledPassedHtml(s, undefined, escape).split('🏠 自分たちの通信')[1]];
		expect(main).toContain('GET /admin (2)');
		expect(main).not.toContain('POST /webhooks');
		expect(tests).toContain('POST /webhooks (8)');
		expect(renderSettledPassedHtml(summarizePassed([], []), undefined, escape)).not.toContain('🏠');
	});

	it('caps the response rows and paths, and says so when logs are unavailable', () => {
		const rows = Array.from({ length: 101 }, (_, i) => passed(i + 1, `n${i}`, 'US', 1, 'a', 200));
		const paths = Array.from({ length: 12 }, (_, i) => passed(1, 'n0', 'US', 1, 'a', 200, `GET /${i}`));
		const html = renderPassedHtml(summarizePassed(rows, paths), undefined, escape);
		expect(html).toContain('ほかに 1 組あります (載せきれない分)');
		expect(html).not.toContain('1 件も返していない');
		expect(html).toContain('ほか 2 種類');
		expect(html).not.toContain('自分のサービス');
		expect(renderPassedHtml(null, undefined, escape)).toContain(NETWORKS_FALLBACK_NOTE);
	});
});

describe('networks in the daily report', () => {
	beforeAll(() => setupTestEnvironment());

	async function run(name: string, telemetryResponse: () => Response) {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName(name));
		await stub.addEndpoint(createTestEndpoint({ id: name, type: 'webhook', url: `https://hook.example/${name}` }));
		const calls: { url: string; body: any }[] = [];
		(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
			calls.push({ url, body: init?.body ? JSON.parse(init.body as string) : undefined });
			if (url.includes('/telemetry/query')) return telemetryResponse();
			return Response.json({ data: { viewer: { zones: [{
				firewallEventsAdaptive: [{ rayName: name, datetime: '2026-12-25T00:00:00Z', action: 'block' }],
				hostRows: [{ clientRequestHTTPHost: 'a.ippoan.org', clientCountryName: 'NL', description: 'x', clientAsn: '48090', clientASNDescription: 'TECHOFF', sampleInterval: 3 }],
				geoRows: [{ clientRequestHTTPHost: 'b.ippoan.org', clientCountryName: 'NL', description: 'Block non-JP', clientAsn: '48090', clientASNDescription: 'TECHOFF' }],
			}] } } });
		});
		await stub.checkAndNotifySecurityEvents(true);
		return calls.find((c) => c.url.endsWith(`/${name}`))!.body.networks;
	}

	it('combines passed and blocked counts', async () => {
		const networks = await run('net-ok', () => Response.json(telemetry(aggregate(48090, 'TECHOFF SRV LIMITED', 'NL', 9))));
		expect(networks).toHaveLength(1);
		expect(networks[0]).toMatchObject({ asn: 48090, passed: 9, blocked: 4, note: '網ごと遮断中' });
	});

	it('still notifies when the token cannot read the logs', async () => {
		const networks = await run('net-denied', () => new Response('{}', { status: 403 }));
		expect(networks[0]).toMatchObject({ asn: 48090, passed: null, blocked: 4 });
	});
});
