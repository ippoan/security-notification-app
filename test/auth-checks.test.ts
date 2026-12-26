import { describe, it, expect, vi } from 'vitest';
import { runAuthChecks, type AuthChecksConfig } from '../src/auth-checks';
import type { PassedSummary } from '../src/networks';

const config: AuthChecksConfig = {
	hosts: { staging: { bus: 'bus-staging', empty: 'empty-staging' }, prod: { bus: 'bus' } },
	badKey: { headers: { 'X-Key': 'invalid', Authorization: 'Bearer {forgedJwt}' }, wsProtocol: 'bearer, {forgedJwt}', body: { id: 'nil' } },
	refuse: { bus: ['POST /x?q=1', 'WS /y'] },
};
const passed = (...paths: string[]): PassedSummary => ({
	own: [],
	rows: [{ host: 'bus-staging:8443', name: 'X', countries: ['US'], ok: 1, redirected: 0, denied: 0, notFound: 0, other: 0, okPaths: paths.map((path) => ({ path, count: 1 })) }],
});
/** 一覧の取得には config を、口には respond の status を返す。 */
const fetcher = (respond: (bad: boolean) => number, list: () => Response = () => Response.json(config)) =>
	vi.fn(async (url: string, init?: RequestInit) =>
		url.startsWith('https://raw.') ? list() : new Response('x', { status: respond('X-Key' in (init!.headers as object)) }));
const HOSTS = ['bus-staging', 'other'];

describe('auth checks', () => {
	it('verifies the listed routes of the given hosts, and marks its requests', async () => {
		const f = fetcher(() => 401);
		// 確認済みの口の 200 は、正しい鍵を持つ相手だったと言える
		const r = await runAuthChecks(HOSTS, passed('POST /x', 'GET /y'), f);
		expect([...r]).toEqual([['bus-staging', { verified: ['POST /x?q=1', 'WS /y'], failed: [], unchecked: [] }]]);
		const probes = f.mock.calls.slice(1);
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
			expect((await runAuthChecks(HOSTS, passed(), fetcher(() => n))).get('bus-staging')!.verified).toEqual([]);
		}
		const r = await runAuthChecks(HOSTS, passed(), fetcher((bad) => (bad ? 200 : 401)));
		expect(r.get('bus-staging')!.failed[0]).toBe('POST /x?q=1 (鍵なし 401 / 偽の鍵 200)');
		expect((await runAuthChecks(HOSTS, passed(), fetcher((bad) => (bad ? 401 : 400)))).get('bus-staging')!.failed).toEqual([]);
	});

	it('reports unregistered successes, missing logs, unreachable hosts, and a host without routes', async () => {
		const ok = fetcher(() => 401);
		expect((await runAuthChecks(HOSTS, passed('GET /z', 'GET /z'), ok)).get('bus-staging')!.unchecked).toEqual(['GET /z']);
		expect((await runAuthChecks(HOSTS, null, ok)).get('bus-staging')!.unchecked).toHaveLength(1);
		const down = await runAuthChecks(HOSTS, passed(), fetcher(() => { throw new Error('down'); }));
		expect(down.get('bus-staging')!.failed[0]).toContain('鍵なし 0');
		expect((await runAuthChecks(['empty-staging'], passed(), ok)).size).toBe(0);
	});

	it('verifies nothing when the shared list is unavailable or malformed', async () => {
		for (const list of [() => new Response('404: Not Found', { status: 404 }), () => Response.json({ data: {} }), () => Response.json({ ...config, badKey: {} })]) {
			expect((await runAuthChecks(HOSTS, passed(), fetcher(() => 401, list))).size).toBe(0);
		}
	});

	it('uses the global fetch by default', async () => {
		const original = global.fetch;
		(global.fetch as any) = fetcher(() => 401);
		const r = await runAuthChecks(HOSTS, passed());
		global.fetch = original;
		expect(r.get('bus-staging')!.failed).toEqual([]);
	});
});
