import { describe, it, expect } from 'vitest';
import { accessPathRules, isBehindAccess, judgePassed, routeMatches, safeReason, verdictSubjectSuffix } from '../src/verdicts';
import { renderPassedHtml, renderSettledPassedHtml, type PassedResponse, type PassedSummary } from '../src/networks';
import type { AuthChecksConfig } from '../src/auth-checks';

const everyone = [{ decision: 'bypass', include: [{ everyone: {} }] }];
const allow = [{ decision: 'allow', include: [{ email: {} }] }];
const access = accessPathRules([
	{ type: 'self_hosted', self_hosted_domains: ['ci.x.org'], policies: allow },
	{ type: 'self_hosted', self_hosted_domains: ['ci.x.org/webhooks'], policies: everyone },
	{ type: 'self_hosted', self_hosted_domains: ['auth.x.org/cam/*'], policies: allow },
	{ type: 'self_hosted', self_hosted_domains: ['*-staging.x.org'], policies: allow },
	{ type: 'self_hosted', self_hosted_domains: ['web-staging.x.org/'], policies: everyone },
	{ type: 'self_hosted', domain: 'old.x.org' },
	{ type: 'warp', domain: 'warp.x.org' },
]);
const config: AuthChecksConfig = {
	hosts: { staging: { web: 'web-staging.x.org' }, prod: { auth: 'auth.x.org', ci: 'ci.x.org', jp: 'jp.x.org' } },
	badKey: { headers: {}, wsProtocol: '', body: { id: '' } },
	refuse: { auth: ['POST /secret', 'WS /ws?x=1'], ci: ['POST /webhooks'], web: ['GET /api/proxy/*'] },
	refuseFromJapan: { jp: ['GET /api/*'] },
	public: { '*': ['GET /.well-known/*'], auth: ['GET /login'] },
};
const escape = (s: string) => s.replace(/</g, '&lt;');
const response = (host: string, ok: number, paths: Array<[string, number]>, over: Partial<PassedResponse> = {}): PassedResponse => ({
	host, name: 'X', countries: ['US'], ok, redirected: 0, denied: 0, notFound: 0, other: 0,
	okPaths: paths.map(([path, count]) => ({ path, count })), agents: [{ name: 'curl', count: ok }], ...over,
});

describe('CF Access by path', () => {
	it.each([
		['ci.x.org', '/admin', true],
		['ci.x.org', '/webhooks', false],
		['ci.x.org', '/webhooks/a', false],
		['ci.x.org', '/webhooksx', true],
		// `cam/*` は末尾スラッシュ無しの /cam には掛からない (2026-12-26 に本番で素通りしていた)
		['auth.x.org', '/cam/images', true],
		['auth.x.org', '/cam/', true],
		['auth.x.org', '/cam', false],
		['a-staging.x.org', '/', true],
		['b.a-staging.x.org', '/', false],
		['web-staging.x.org', '/', false],
		['old.x.org', '/', true],
		['warp.x.org', '/', false],
	])('%s%s → %s', (host, path, expected) => {
		expect(isBehindAccess(host, path, access)).toBe(expected);
	});
});

describe('route verdicts', () => {
	it('matches exact routes, wildcards, and WebSocket routes', () => {
		expect(routeMatches('GET /a', 'GET /a')).toBe(true);
		expect(routeMatches('GET /a', 'GET /ab')).toBe(false);
		expect(routeMatches('GET /a', 'POST /a')).toBe(false);
		expect(routeMatches('GET /a/*', 'GET /a/b/c')).toBe(true);
		expect(routeMatches('GET /a/*', 'GET /a')).toBe(false);
		expect(routeMatches('WS /ws?x=1', 'GET /ws')).toBe(true);
	});

	it.each([
		['ci.x.org', 'GET /admin', 'CF Access を通った'],
		['ci.x.org:8443', 'POST /webhooks', '正しい鍵を持つ相手'],
		['web-staging.x.org', 'GET /api/proxy/a', '正しい鍵を持つ相手'],
		['jp.x.org', 'GET /api/a', '正しい鍵を持つ相手'],
		['AUTH.x.org', 'GET /login', '誰でも使ってよい口'],
		['unknown.x.org', 'GET /.well-known/a', '誰でも使ってよい口'],
		['auth.x.org', 'GET /cam', null],
		['ci.x.org', 'GET /webhooks', null],
		['unknown.x.org', 'GET /login', null],
		['unknown.x.org', '', null],
	])('%s %s → %s', (host, trigger, expected) => {
		expect(safeReason(host, trigger, config, access)).toBe(expected);
	});

	const passed: PassedSummary = {
		own: [{ name: 'Claude', count: 3 }],
		rows: [
			response('auth.x.org', 5, [['GET /login', 2], ['POST /secret', 1], ['GET /<leak>', 2]]),
			response('ci.x.org', 4, [['GET /admin', 4]]),
			response('norecord.x.org', 7, []),
			response('auth.x.org', 0, [], { name: 'Y', notFound: 9, denied: 1 }),
		],
		// 目印を名乗っていても、登録の無い口の成功は確認に回す
		tests: [response('ci.x.org', 3, [['POST /webhooks', 2], ['GET /webhooks', 1]], { denied: 4 })],
	};

	it('splits one row by route, and does not trust our own marker', () => {
		const v = judgePassed(passed, config, access);
		expect(v.attention.map((p) => [p.host, p.ok, p.okPaths.map((o) => o.path)])).toEqual([
			['auth.x.org', 2, ['GET /<leak>']],
			['norecord.x.org', 7, ['(口の記録なし)']],
			['ci.x.org', 1, ['GET /webhooks']],
		]);
		expect(v.settled.map((p) => [p.host, p.ok, p.reasons])).toEqual([
			['auth.x.org', 3, ['誰でも使ってよい口', '正しい鍵を持つ相手']],
			['ci.x.org', 4, ['CF Access を通った']],
		]);
		expect(verdictSubjectSuffix(v)).toBe(' 🔴要確認 3');

		const top = renderPassedHtml(passed, v, escape);
		expect(top).toContain('確認が要る応答が 3 組');
		expect(top).toContain('GET /&lt;leak> (2)');
		expect(top).not.toContain('GET /login');
		const bottom = renderSettledPassedHtml(passed, v, escape);
		expect(bottom).toContain('✅ 問題なしの応答');
		expect(bottom).toContain('誰でも使ってよい口、正しい鍵を持つ相手');
		expect(bottom).toContain('中身を 1 件も返していない相手が 1 組: 無し (404) 9 件、認証で拒否 1 件');
		expect(bottom).toContain('Claude 3 件');
		expect(bottom).toContain('🏠 自分たちの通信');
	});

	it('says there is no problem, and shows no table, when every success is accounted for', () => {
		const fine: PassedSummary = { own: [], tests: [], rows: [response('ci.x.org', 4, [['GET /admin', 4]])] };
		const v = judgePassed(fine, config, access);
		expect(verdictSubjectSuffix(v)).toBe('');
		const top = renderPassedHtml(fine, v, escape);
		expect(top).toContain('問題なし。');
		expect(top).toContain('4 件です');
		expect(top).not.toContain('<table');
	});

	it('shows everything without a verdict when the route list is unavailable', () => {
		expect(verdictSubjectSuffix(undefined)).toBe('');
		const top = renderPassedHtml(passed, undefined, escape);
		expect(top).toContain('判定していません');
		expect(top).toContain('GET /login');
		expect(renderSettledPassedHtml(passed, undefined, escape)).not.toContain('問題なしの応答');
	});
});
