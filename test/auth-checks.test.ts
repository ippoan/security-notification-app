import { describe, it, expect, vi } from 'vitest';
import { runAuthChecks, AUTH_CHECKS, type AuthCheck } from '../src/auth-checks';
import type { PassedSummary } from '../src/networks';

const checks: AuthCheck[] = [
	{ host: 'a', trigger: 'POST /x', badKey: { 'X-Key': 'invalid' } },
	{ host: 'a', trigger: 'GET /y', headers: { Upgrade: 'websocket' }, badKey: { 'X-Key': 'invalid' } },
];
const passed = (...paths: string[]): PassedSummary => ({
	own: [],
	rows: [{ host: 'a:8443', name: 'X', countries: ['US'], ok: 1, redirected: 0, denied: 0, notFound: 0, other: 0, okPaths: paths.map((path) => ({ path, count: 1 })) }],
});
const status = (n: number) => async () => new Response('x', { status: n });

describe('auth checks', () => {
	it('verifies an endpoint only when both no key and a bad key get 401', async () => {
		const fetcher = vi.fn(status(401));
		// 確認済みの口の 200 は、正しい鍵を持つ相手だったと言える
		const r = await runAuthChecks(passed('POST /x'), checks, fetcher);
		expect(r.get('a')).toEqual({ verified: ['POST /x', 'GET /y'], failed: [], unchecked: [] });
		expect(fetcher).toHaveBeenCalledTimes(4);
		expect(fetcher).toHaveBeenCalledWith('https://a/y', expect.objectContaining({ method: 'GET', headers: { Upgrade: 'websocket', 'X-Key': 'invalid' } }));
	});

	it('does not take 404, a WAF 403, or an accepted bad key as a refusal', async () => {
		for (const n of [404, 403, 302]) {
			const r = await runAuthChecks(passed(), checks.slice(0, 1), status(n));
			expect(r.get('a')!.verified).toEqual([]);
		}
		const r = await runAuthChecks(passed(), checks.slice(0, 1), async (_u, init) =>
			new Response(null, { status: 'X-Key' in (init.headers as object) ? 200 : 401 }));
		expect(r.get('a')!.failed).toEqual(['POST /x (鍵なし 401 / 偽の鍵 200)']);
	});

	it('reports unreachable hosts, unregistered successes, and missing logs', async () => {
		const down = await runAuthChecks(passed(), checks.slice(0, 1), async () => { throw new Error('down'); });
		expect(down.get('a')!.failed[0]).toContain('応答なし');
		const extra = await runAuthChecks(passed('POST /x', 'GET /z', 'GET /z'), checks, status(401));
		expect(extra.get('a')!.unchecked).toEqual(['GET /z']);
		const noLogs = await runAuthChecks(null, checks, status(401));
		expect(noLogs.get('a')!.unchecked).toHaveLength(1);
	});

	it('uses the registered hosts and the global fetch by default', async () => {
		const original = global.fetch;
		(global.fetch as any) = vi.fn(status(401));
		const r = await runAuthChecks(passed());
		global.fetch = original;
		expect([...r.keys()]).toEqual([...new Set(AUTH_CHECKS.map((c) => c.host))]);
	});
});
