// WAF を通って成功した応答を「問題なし」と「確認が要る」に分ける。
//
// 問題なしと言えるのは、次のどれかだけ。ほかはすべて「確認が要る」に残す:
//   - CF Access が守る path。成功したなら Access を通っている
//   - 鍵が要る口。鍵なし・偽の鍵を断ることを CI が毎日確かめているので、成功したなら正しい鍵を持つ相手
//   - 鍵なしで使えるのが仕様の口 (ログイン画面など)
// 口の一覧は auth-worker の scripts/auth-checks.json (auth-checks.ts が読む)。

import type { AccessApp } from './classify';
import type { AuthChecksConfig } from './auth-checks';
import type { PassedResponse, PassedSummary } from './networks';

/** CF Access の app 1 つが守る範囲。 */
export interface AccessPathRule {
	host: string;
	/** 「/」始まり。host 全体は「/」。 */
	path: string;
	/** `path/*` と書かれた app。末尾スラッシュの無い path そのものには掛からない。 */
	belowOnly: boolean;
	/** 全員を素通しにする (bypass + everyone)。 */
	open: boolean;
}

export function accessPathRules(apps: AccessApp[]): AccessPathRule[] {
	return apps.filter((a) => a.type === 'self_hosted').flatMap((a) => {
		const open = (a.policies ?? []).some((p) => p.decision === 'bypass' && (p.include ?? []).some((i) => 'everyone' in i));
		return (a.self_hosted_domains ?? [a.domain ?? '']).filter(Boolean).map((d) => {
			const slash = d.indexOf('/');
			const host = slash < 0 ? d : d.slice(0, slash);
			const raw = slash < 0 ? '/' : d.slice(slash);
			const path = raw.replace(/\/?\*?$/, '') || '/';
			return { host, path, belowOnly: path !== '/' && raw.endsWith('/*'), open };
		});
	});
}

/** その path を CF Access が守っているか。Access と同じく、より具体的な host・長い path の app が勝つ。 */
export function isBehindAccess(host: string, path: string, rules: AccessPathRule[]): boolean {
	const hostMatches = (pattern: string) =>
		new RegExp(`^${pattern.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^.]*')}$`, 'i').test(host);
	const pathMatches = (r: AccessPathRule) =>
		r.path === '/' || path.startsWith(`${r.path}/`) || (!r.belowOnly && path === r.path);
	const rank = (r: AccessPathRule) => (r.host.includes('*') ? 0 : 1e6) + r.host.length * 1e3 + r.path.length;
	const best = rules.filter((r) => hostMatches(r.host) && pathMatches(r)).sort((a, b) => rank(b) - rank(a))[0];
	return best !== undefined && !best.open;
}

const bareHost = (host: string) => host.replace(/:\d+$/, '').toLowerCase();

/** 一覧の口 (「METHOD /path」。末尾の * はその下すべて、WS は GET) に、ログの trigger が当たるか。 */
export function routeMatches(route: string, trigger: string): boolean {
	const r = route.replace(/^WS /, 'GET ').replace(/\?.*$/, '');
	return r.endsWith('*') ? trigger.startsWith(r.slice(0, -1)) : trigger === r;
}

/** 問題なしと言える理由。言えなければ null。 */
export function safeReason(host: string, trigger: string, config: AuthChecksConfig, access: AccessPathRule[]): string | null {
	const h = bareHost(host);
	const path = trigger.split(' ')[1] ?? '';
	if (isBehindAccess(h, path, access)) return 'CF Access を通った';
	const services = Object.values(config.hosts).flatMap((env) => Object.entries(env)).filter(([, name]) => name === h).map(([s]) => s);
	const listed = (table: Record<string, string[]> | undefined, keys: string[]) =>
		keys.some((k) => (table?.[k] ?? []).some((route) => routeMatches(route, trigger)));
	if (listed(config.refuse, services) || listed(config.refuseFromJapan, services)) return '正しい鍵を持つ相手';
	if (listed(config.public, [...services, '*'])) return '誰でも使ってよい口';
	return null;
}

export interface JudgedResponse extends PassedResponse {
	/** 問題なしの理由 (重複なし)。確認が要る行では空。 */
	reasons: string[];
}

export interface PassedVerdicts {
	/** 問題なしと言えない成功。okPaths はその口だけ。 */
	attention: JudgedResponse[];
	/** 問題なしの成功 (自分たちの通信を名乗る分は含まない)。 */
	settled: JudgedResponse[];
}

/**
 * 成功した応答を口ごとに判定し、行を分ける。1 行に両方あれば、それぞれの表に分かれて出る。
 * 自分たちの通信の名乗りは誰でもできるので、名乗っていても確認が要る口は attention に出す。
 */
export function judgePassed(passed: PassedSummary, config: AuthChecksConfig, access: AccessPathRule[]): PassedVerdicts {
	const attention: JudgedResponse[] = [];
	const settled: JudgedResponse[] = [];
	const split = (p: PassedResponse, ours: boolean) => {
		if (p.ok === 0) return;
		const judged = p.okPaths.map((o) => ({ o, reason: safeReason(p.host, o.path, config, access) }));
		const part = (list: typeof judged): JudgedResponse => ({
			...p,
			okPaths: list.map((j) => j.o),
			ok: list.reduce((n, j) => n + j.o.count, 0),
			reasons: Array.from(new Set(list.flatMap((j) => j.reason ?? []))),
		});
		const unknown = judged.filter((j) => j.reason === null);
		const safe = judged.filter((j) => j.reason !== null);
		if (unknown.length > 0) attention.push(part(unknown));
		// 件数はあるのに口の記録が無い行は、判定できないので確認に回す
		if (judged.length === 0) attention.push({ ...p, okPaths: [{ path: '(口の記録なし)', count: p.ok }], reasons: [] });
		if (safe.length > 0 && !ours) settled.push(part(safe));
	};
	for (const p of passed.rows) split(p, false);
	for (const p of passed.tests) split(p, true);
	return { attention, settled };
}

/** 件名の件数の前に付ける「要確認 N」。 */
export function verdictSubjectSuffix(v: PassedVerdicts | undefined): string {
	return v && v.attention.length > 0 ? ` 🔴要確認 ${v.attention.length}` : '';
}
