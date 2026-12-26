// CF Access を掛けていない host の認証が、いまも効いているかを毎朝確かめる。
//
// ログの件数では判断できない。404 は「その場所に何も無い」だけで断った証拠にならず、
// 200 は相手が正しい鍵を持っていたのか、認証が抜けているのか区別できない。
// そこで、認証のある口を鍵なしと偽の鍵でたたき、Worker が 401 を返すことを確かめる。
// 401 以外 (WAF の 403・Access の 302 を含む) は「確かめられなかった」とする。

import type { PassedSummary } from './networks';

export interface AuthCheck {
	host: string;
	/** ログの trigger と同じ「METHOD /path」。 */
	trigger: string;
	/** 毎回付けるヘッダー (認証の前に見られるもの)。 */
	headers?: Record<string, string>;
	/** 偽の鍵を入れるヘッダー。 */
	badKey: Record<string, string>;
}

const websocket = { Upgrade: 'websocket' };

/** 形も期限も正しく、署名だけが偽の JWT。ただの文字列だと、署名を検査していなくても断られてしまう。 */
const encode = (v: unknown) => btoa(JSON.stringify(v)).replace(/=+$/, '');
const forgedJwt = [
	encode({ alg: 'HS256', typ: 'JWT' }),
	encode({ sub: 'auth-check', tenant_id: '00000000-0000-0000-0000-000000000000', iat: 1700000000, exp: 4102444800 }),
	'A'.repeat(43),
].join('.');

/**
 * 認証のある口をすべて並べた host だけを載せる (1 つでも抜けると、抜けた口を見落とす)。
 * どれも認証で断られる前に書き込みが起きないことを、ソースで確かめてから足す。
 */
export const AUTH_CHECKS: readonly AuthCheck[] = [
	// nuxt-notify workers/realtime-bus/src/index.ts。口はこの 2 つだけで、ほかは 404
	{ host: 'realtime.notify-staging.ippoan.org', trigger: 'POST /broadcast', badKey: { 'X-Broadcast-Secret': 'invalid' } },
	{
		host: 'realtime.notify-staging.ippoan.org', trigger: 'GET /subscribe', headers: websocket,
		badKey: { 'Sec-WebSocket-Protocol': `bearer, ${forgedJwt}` },
	},
];

export interface HostAuth {
	/** 鍵なし・偽の鍵とも 401 だった口。 */
	verified: string[];
	/** 401 にならなかった口と、その応答。 */
	failed: string[];
	/** 今回 2xx を返したのに、確認の対象に入っていない口。 */
	unchecked: string[];
}

type Fetcher = (url: string, init: RequestInit) => Promise<Response>;

async function statusOf(check: AuthCheck, key: Record<string, string>, fetcher: Fetcher): Promise<number | string> {
	const [method, path] = check.trigger.split(' ');
	try {
		const res = await fetcher(`https://${check.host}${path}`, {
			method, headers: { ...check.headers, ...key }, redirect: 'manual', signal: AbortSignal.timeout(10000),
		});
		await res.body?.cancel();
		return res.status;
	} catch {
		return '応答なし';
	}
}

/** 登録した口をすべてたたき、host ごとにまとめる。passed が無いと成功した口を照合できないので、その旨を残す。 */
export async function runAuthChecks(
	passed: PassedSummary | null, checks: readonly AuthCheck[] = AUTH_CHECKS, fetcher: Fetcher = (url, init) => fetch(url, init),
): Promise<Map<string, HostAuth>> {
	const byHost = new Map<string, HostAuth>();
	const results = await Promise.all(checks.map(async (check) => ({
		check, none: await statusOf(check, {}, fetcher), bad: await statusOf(check, check.badKey, fetcher),
	})));
	for (const { check, none, bad } of results) {
		const h = byHost.get(check.host) ?? { verified: [], failed: [], unchecked: [] };
		byHost.set(check.host, h);
		if (none === 401 && bad === 401) h.verified.push(check.trigger);
		else h.failed.push(`${check.trigger} (鍵なし ${none} / 偽の鍵 ${bad})`);
	}
	for (const [host, h] of byHost) {
		if (!passed) {
			h.unchecked.push('Worker のログを取れず、成功した口を照合できない');
			continue;
		}
		const known = new Set(checks.filter((c) => c.host === host).map((c) => c.trigger));
		const answered = passed.rows.filter((r) => r.host.replace(/:\d+$/, '') === host).flatMap((r) => r.okPaths.map((o) => o.path));
		h.unchecked.push(...new Set(answered.filter((p) => !known.has(p))));
	}
	return byHost;
}
