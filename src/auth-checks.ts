// CF Access を掛けていない host の認証が、いまも効いているかを毎朝確かめる。
//
// ログの件数では判断できない。404 は「その場所に何も無い」だけで断った証拠にならず、
// 200 は相手が正しい鍵を持っていたのか、認証が抜けているのか区別できない。
// そこで、認証のある口を鍵なしと偽の鍵でたたき、Worker が 401 を返すことを確かめる。
//
// 口の一覧と偽の鍵の中身は auth-worker の scripts/auth-checks.json が正 (CI の認証テストと同じファイル)。
// 口を足すときはそちらに 1 行足す。ここには口を書かない。

import type { PassedSummary } from './networks';

const CONFIG_URL = 'https://raw.githubusercontent.com/ippoan/auth-worker/main/scripts/auth-checks.json';

export interface AuthChecksConfig {
	/** 環境 → service → host。 */
	hosts: Record<string, Record<string, string>>;
	badKey: { headers: Record<string, string>; wsProtocol: string; body: { id: string } & Record<string, unknown> };
	/** service → 「METHOD /path」(WebSocket は「WS /path」)。 */
	refuse: Record<string, string[]>;
}

export interface HostAuth {
	/** 鍵なし・偽の鍵とも断った口。 */
	verified: string[];
	/** 断らなかった口と、その応答。 */
	failed: string[];
	/** 今回 2xx を返したのに、確認の対象に入っていない口。 */
	unchecked: string[];
	/** 閉じた host (DNS に名前が無く、Worker にも届いていない)。 */
	closed?: boolean;
}

type Fetcher = (url: string, init?: RequestInit) => Promise<Response>;

const b64 = (v: unknown) => btoa(JSON.stringify(v)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** 形も期限も正しく、署名だけが偽の JWT。ただの文字列だと、署名を検査していなくても断られてしまう。 */
function forgedJwt(tenantId: string): string {
	return [
		b64({ alg: 'HS256', typ: 'JWT' }),
		b64({ sub: 'auth-check', tenant_id: tenantId, iat: 1700000000, exp: 4102444800 }),
		'A'.repeat(43),
	].join('.');
}

/** ログの trigger と同じ「METHOD /path」(query は付かない。WebSocket は GET)。 */
const triggerOf = (route: string) => route.replace(/^WS /, 'GET ').replace(/\?.*$/, '');

async function statusOf(host: string, route: string, bad: boolean, { badKey }: AuthChecksConfig, fetcher: Fetcher): Promise<number> {
	const [kind, path] = route.split(' ');
	const ws = kind === 'WS';
	const forge = (v: string) => v.replaceAll('{forgedJwt}', forgedJwt(badKey.body.id));
	const headers: Record<string, string> = {
		// Worker のログで、攻撃ではなくこのテストだと見分けるための目印
		'User-Agent': 'ippoan-auth-check/1.0 (+https://github.com/ippoan/auth-worker)',
		'X-Auth-Check': 'security-notification',
		Origin: `https://${host}`,
		'X-Alc-Proxy-Origin': `https://${host}`,
		'X-GitHub-Event': 'ping',
		'Content-Type': 'application/json',
	};
	if (ws) headers.Upgrade = 'websocket';
	if (bad) {
		for (const [k, v] of Object.entries(badKey.headers)) headers[k] = forge(v);
		if (ws) headers['Sec-WebSocket-Protocol'] = forge(badKey.wsProtocol);
	}
	try {
		const res = await fetcher(`https://${host}${path}`, {
			method: ws ? 'GET' : kind,
			headers,
			body: ws || kind === 'GET' ? undefined : JSON.stringify(bad ? badKey.body : {}),
			redirect: 'manual',
			signal: AbortSignal.timeout(10000),
		});
		await res.body?.cancel();
		return res.status;
	} catch {
		return 0;
	}
}

/** Worker に届いた分すべて。テストの目印は誰でも名乗れるので、認証の確認では区別しない。 */
const reached = (passed: PassedSummary) => [...passed.rows, ...passed.tests];

/**
 * 閉じた host か。閉じた後も、IP を覚えているスキャナーが名前を付けて送ってくるので、WAF の記録には残り続ける。
 * DNS に名前が無くても Worker の route が残っていれば届くので、Worker に届いた記録が無いことも条件にする。
 * 名前を引けなかった (障害など) ときは false = 判断しない。
 */
async function isClosed(host: string, passed: PassedSummary, fetcher: Fetcher): Promise<boolean> {
	if (reached(passed).some((r) => r.host.replace(/:\d+$/, '') === host)) return false;
	try {
		const answers = await Promise.all(['A', 'AAAA'].map(async (type) => {
			const res = await fetcher(`https://cloudflare-dns.com/dns-query?name=${host}&type=${type}`, {
				headers: { Accept: 'application/dns-json' }, signal: AbortSignal.timeout(10000),
			});
			return await res.json() as { Status?: number; Answer?: unknown[] };
		}));
		// 0 = 名前はあるがレコードが無い / 3 = 名前が無い (NXDOMAIN)
		return answers.every((a) => (a.Status === 0 || a.Status === 3) && !a.Answer?.length);
	} catch {
		return false;
	}
}

/**
 * 閉じた host を見分け、残りのうち一覧に載っている host の口をたたいて、host ごとにまとめる。
 * 一覧を取れなければ、口はどれも未確認のまま。
 * passed が無いと、2xx を返した口を照合できないので、その旨を残す。
 */
export async function runAuthChecks(
	hosts: Iterable<string>, passed: PassedSummary | null, fetcher: Fetcher = (url, init) => fetch(url, init),
): Promise<Map<string, HostAuth>> {
	const byHost = new Map<string, HostAuth>();
	const targets = new Set(hosts);
	if (passed) {
		await Promise.all(Array.from(targets, async (host) => {
			if (!(await isClosed(host, passed, fetcher))) return;
			targets.delete(host);
			byHost.set(host, { verified: [], failed: [], unchecked: [], closed: true });
		}));
	}
	let config: AuthChecksConfig;
	try {
		const res = await fetcher(CONFIG_URL, { signal: AbortSignal.timeout(10000) });
		config = await res.json();
		// 形が違うファイルで通知ごと止めない (使う欄がそろっているかをここで見る)
		if (!config.hosts || !config.refuse || !config.badKey?.body || !config.badKey.headers) throw new Error(`unexpected shape (HTTP ${res.status})`);
	} catch (error) {
		console.error('Failed to read auth-checks.json:', error);
		return byHost;
	}
	const listed = Object.values(config.hosts).flatMap((services) => Object.entries(services)).filter(([, host]) => targets.has(host));
	await Promise.all(listed.map(async ([service, host]) => {
		const routes = config.refuse[service] ?? [];
		if (routes.length === 0) return; // 口が載っていない host は未確認のまま
		const h: HostAuth = { verified: [], failed: [], unchecked: [] };
		byHost.set(host, h);
		// 同じ host へ一度に送りすぎないよう、1 口ずつ順に
		for (const route of routes) {
			const none = await statusOf(host, route, false, config, fetcher);
			const bad = await statusOf(host, route, true, config, fetcher);
			if (bad === 401 && (none === 401 || none === 400)) h.verified.push(route);
			else h.failed.push(`${route} (鍵なし ${none} / 偽の鍵 ${bad})`);
		}
		if (!passed) {
			h.unchecked.push('Worker のログを取れず、成功した口を照合できない');
			return;
		}
		const known = new Set(routes.map(triggerOf));
		const answered = reached(passed).filter((r) => r.host.replace(/:\d+$/, '') === host).flatMap((r) => r.okPaths.map((o) => o.path));
		h.unchecked.push(...new Set(answered.filter((p) => !known.has(p))));
	}));
	return byHost;
}
