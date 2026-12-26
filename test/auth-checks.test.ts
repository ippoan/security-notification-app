import { describe, it, expect, vi } from 'vitest';
import { loadAuthChecks, runAuthChecks, type AuthChecksConfig } from '../src/auth-checks';
import type { PassedSummary } from '../src/networks';

const config: AuthChecksConfig = {
	hosts: { staging: { bus: 'bus-staging', empty: 'empty-staging' }, prod: { bus: 'bus' } },
	badKey: { headers: { 'X-Key': 'invalid', Authorization: 'Bearer {forgedJwt}' }, wsProtocol: 'bearer, {forgedJwt}', body: { id: 'nil' } },
	refuse: { bus: ['POST /x?q=1', 'WS /y'] },
};
const passed = (...paths: string[]): PassedSummary => ({
	own: [], tests: [],
	rows: [{ host: 'bus-staging:8443', name: 'X', countries: ['US'], ok: 1, redirected: 0, denied: 0, notFound: 0, other: 0, okPaths: paths.map((path) => ({ path, count: 1 })), agents: [] }],
});
const FOUND = { Status: 0, Answer: [{ data: '192.0.2.1' }] };
/** 一覧の取得には config を、名前の問い合わせには dns を、口には respond の status を返す。 */
const fetcher = (respond: (bad: boolean) => number, list: () => Response = () => Response.json(config), dns: (url: string) => unknown = () => FOUND) =>
	vi.fn(async (url: string, init?: RequestInit) =>
		url.startsWith('https://raw.') ? list() : url.startsWith('https://cloudflare-dns.') ? Response.json(dns(url)) : new Response('x', { status: respond('X-Key' in (init!.headers as object)) }));
const HOSTS = ['bus-staging', 'other'];

describe('auth checks', () => {
	it('verifies the listed routes of the given hosts, and marks its requests', async () => {
		const f = fetcher(() => 401);
		// 確認済みの口の 200 は、正しい鍵を持つ相手だったと言える
		const r = await runAuthChecks(HOSTS, passed('POST /x', 'GET /y'), config, f);
		expect([...r]).toEqual([['bus-staging', { verified: ['POST /x?q=1', 'WS /y'], failed: [], unchecked: [] }]]);
		const probes = f.mock.calls.filter(([url]) => url.startsWith('https://bus'));
		expect(probes.map(([url, i]) => `${i!.method} ${url}`)).toEqual([
			'POST https://bus-staging/x?q=1', 'POST https://bus-staging/x?q=1', 'GET https://bus-staging/y', 'GET https://bus-staging/y',
		]);
		for (const [, i] of probes) expect((i!.headers as any)['User-Agent']).toMatch(/^ippoan-auth-check\//);
		const ws = probes[3][1]!.headers as Record<string, string>;
		expect(ws.Upgrade).toBe('websocket');
		expect(ws['Sec-WebSocket-Protocol']).toMatch(/^bearer, [\w-]+\.[\w-]+\.A{43}$/);
		expect(probes[0][1]!.body).toBe('{}');
		expect(probes[1][1]!.body).toBe('{"id":"nil"}');
	});

	it('does not take 404, 403, 302, or an accepted bad key as a refusal', async () => {
		for (const n of [404, 403, 302]) {
			expect((await runAuthChecks(HOSTS, passed(), config, fetcher(() => n))).get('bus-staging')!.verified).toEqual([]);
		}
		const r = await runAuthChecks(HOSTS, passed(), config, fetcher((bad) => (bad ? 200 : 401)));
		expect(r.get('bus-staging')!.failed[0]).toBe('POST /x?q=1 (鍵なし 401 / 偽の鍵 200)');
		expect((await runAuthChecks(HOSTS, passed(), config, fetcher((bad) => (bad ? 401 : 400)))).get('bus-staging')!.failed).toEqual([]);
	});

	it('reports unregistered successes, missing logs, unreachable hosts, and a host without routes', async () => {
		const ok = fetcher(() => 401);
		expect((await runAuthChecks(HOSTS, passed('GET /z', 'GET /z'), config, ok)).get('bus-staging')!.unchecked).toEqual(['GET /z']);
		expect((await runAuthChecks(HOSTS, null, config, ok)).get('bus-staging')!.unchecked).toHaveLength(1);
		const down = await runAuthChecks(HOSTS, passed(), config, fetcher(() => { throw new Error('down'); }));
		expect(down.get('bus-staging')!.failed[0]).toContain('鍵なし 0');
		expect((await runAuthChecks(['empty-staging'], passed(), config, ok)).size).toBe(0);
	});

	it('marks a host closed only when DNS has no record and nothing reached a Worker', async () => {
		const run = (dns: (url: string) => unknown, p: PassedSummary | null = { rows: [], own: [], tests: [] }) => runAuthChecks(['gone', 'bus-staging'], p, config, fetcher(() => 401, undefined, dns));
		const gone = (answer: unknown) => (url: string) => (url.includes('name=gone&') ? answer : FOUND);
		for (const answer of [{ Status: 3 }, { Status: 0 }]) {
			const r = await run(gone(answer));
			expect(r.get('gone')!.closed).toBe(true);
			expect(r.get('bus-staging')!.verified).toHaveLength(2);
		}
		// テストの目印を名乗っていても、Worker に届いていれば閉じたとしない
		const marked: PassedSummary = { own: [], rows: [], tests: [{ ...passed('GET /').rows[0], host: 'gone' }] };
		expect((await run(gone({ Status: 3 }), marked)).has('gone')).toBe(false);
		// AAAA だけある・問い合わせの失敗・Worker に届いている・ログが無い、は閉じたとしない
		expect((await run((url) => (url.includes('type=AAAA') ? FOUND : { Status: 3 }))).has('gone')).toBe(false);
		expect((await run(gone({ Status: 2 }))).has('gone')).toBe(false);
		expect((await run(() => { throw new Error('down'); })).has('gone')).toBe(false);
		expect((await run(gone({ Status: 3 }), null)).has('gone')).toBe(false);
		const reached = passed('GET /');
		reached.rows[0].host = 'gone:8443';
		expect((await run(gone({ Status: 3 }), reached)).has('gone')).toBe(false);
	});

	it('merges the routes of services that share a host, and tests a wildcard with one path', async () => {
		const shared = { ...config, hosts: { prod: { bus: 'bus-staging', more: 'bus-staging' } }, refuse: { bus: ['GET /a'], more: ['GET /b/*'] } };
		const f = fetcher(() => 401);
		const r = await runAuthChecks(['bus-staging'], passed('GET /b/c', 'GET /z'), shared, f);
		expect(r.get('bus-staging')).toEqual({ verified: ['GET /a', 'GET /b/*'], failed: [], unchecked: ['GET /z'] });
		expect(f.mock.calls.map(([url]) => url)).toContain('https://bus-staging/b/auth-check');
	});

	it('reads the shared list, and returns null when it is unavailable or malformed', async () => {
		expect(await loadAuthChecks(fetcher(() => 401))).toEqual(config);
		for (const list of [() => new Response('404: Not Found', { status: 404 }), () => Response.json({ data: {} }), () => Response.json({ ...config, badKey: {} })]) {
			expect(await loadAuthChecks(fetcher(() => 401, list))).toBeNull();
		}
		expect((await runAuthChecks(HOSTS, passed(), null, fetcher(() => 401))).size).toBe(0);
	});

	it('uses the global fetch by default', async () => {
		const original = global.fetch;
		(global.fetch as any) = fetcher(() => 401);
		const r = await runAuthChecks(HOSTS, passed(), await loadAuthChecks());
		global.fetch = original;
		expect(r.get('bus-staging')!.failed).toEqual([]);
	});
});
