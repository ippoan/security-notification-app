// 接続元の業者 (AS) 別の件数。WAF をすり抜けて Worker に届いた 404 と、WAF で遮断した分を並べ、
// 次に網ごと止める相手を通知から選べるようにする。

/**
 * WAF ルール「Block scanner hosting networks」で網ごと止めている AS。
 * 表に印を付けるためだけの写しなので、WAF 側を変えたらここも合わせる。
 */
export const BLOCKED_ASNS: ReadonlySet<number> = new Set([
	216014, // BESTDC
	48090, 47890, // TECHOFF SRV
	197170, // TechTies
	218785, // TC DATACENTER
	209605, // UAB Host Baltic
	9009, // M247
	132203, // 6 COLLYER QUAY (Tencent)
	14061, // DigitalOcean
	18450, // DEDIK SERVICES
	211298, // Driftnet
	24940, // Hetzner
	32934, // Meta (SNS のリンクのプレビューも止まる)
]);
/** 自分の Cloud Run や Claude も同じ網から来るので、網ごとは止められない相手。 */
export const SHARED_CLOUD_ASNS: ReadonlySet<number> = new Set([
	396982, 15169, // Google
	16509, 14618, // Amazon
	8075, // Microsoft
	13335, // Cloudflare
]);
/** 国内は自分の端末と利用者が大半なので表から外す。 */
const HOME_COUNTRY = 'JP';
const NETWORKS_LIMIT = 15;

export interface NetworkRow {
	asn: number;
	name: string;
	country: string;
	count: number;
}

export interface NetworkSummary {
	asn: number;
	name: string;
	countries: string[];
	/** Worker まで届いて 404 を返した件数。null = ログを取れなかった。 */
	passed: number | null;
	blocked: number;
	note: string;
}

/** AS ごとに合算し、すり抜けた件数 → 遮断した件数の順に並べる。 */
export function summarizeNetworks(passed: NetworkRow[] | null, blocked: NetworkRow[]): NetworkSummary[] {
	const byAsn = new Map<number, NetworkSummary>();
	const add = (row: NetworkRow, key: 'passed' | 'blocked') => {
		if (row.country === HOME_COUNTRY || !row.asn) return;
		let n = byAsn.get(row.asn);
		if (!n) {
			const note = BLOCKED_ASNS.has(row.asn) ? '網ごと遮断中' : SHARED_CLOUD_ASNS.has(row.asn) ? '共用クラウド (網ごとは不可)' : 'まだ止めていない';
			n = { asn: row.asn, name: row.name, countries: [], passed: passed ? 0 : null, blocked: 0, note };
			byAsn.set(row.asn, n);
		}
		n[key] = (n[key] ?? 0) + row.count;
		if (!n.countries.includes(row.country)) n.countries.push(row.country);
	};
	for (const r of passed ?? []) add(r, 'passed');
	for (const r of blocked) add(r, 'blocked');
	return Array.from(byAsn.values()).sort((a, b) => (b.passed ?? 0) - (a.passed ?? 0) || b.blocked - a.blocked);
}

/** WAF を通って Worker に届いた国外からのアクセス (同じ組み合わせの合計)。 */
export interface PassedRow extends NetworkRow {
	host: string;
	/** Worker が返した HTTP status。0 = 途中で切れた・WebSocket など。 */
	status: number;
	/** 「GET /path」。paths のクエリのときだけ入る。 */
	trigger: string;
	/** User-Agent。paths のクエリのときだけ入る。 */
	agent: string;
}

const PASSED_ROWS_LIMIT = 2000;

/**
 * Workers Observability へのクエリ。WAF を通った国外からのアクセスを、業者・host・status 別に数える。
 * paths = true は成功 (2xx) だけをパス別に数える (404 まで入れると探られたパスの種類で上限に届く)。
 */
export function passedQuery(start: Date, end: Date, paths: boolean): unknown {
	const str = (key: string) => ({ type: 'string', value: `$workers.event.request.cf.${key}` });
	return {
		queryId: paths ? 'security-notification-passed-paths' : 'security-notification-passed',
		view: 'calculations',
		dry: true,
		timeframe: { from: start.getTime(), to: end.getTime() },
		parameters: {
			datasets: ['cloudflare-workers'],
			filterCombination: 'and',
			filters: [
				{ key: '$metadata.origin', operation: 'eq', type: 'string', value: 'fetch' },
				{ key: '$workers.event.request.cf.country', operation: 'neq', type: 'string', value: HOME_COUNTRY },
				...(paths
					? [
						{ key: '$workers.event.response.status', operation: 'gte', type: 'number', value: 200 },
						{ key: '$workers.event.response.status', operation: 'lt', type: 'number', value: 300 },
					]
					: []),
			],
			calculations: [{ operator: 'count', alias: 'n' }],
			groupBys: [{ type: 'number', value: '$workers.event.request.cf.asn' }, str('asOrganization'), str('country'),
				{ type: 'string', value: '$workers.event.request.headers.host' },
				{ type: 'number', value: '$workers.event.response.status' },
				...(paths ? [{ type: 'string', value: '$metadata.trigger' }, { type: 'string', value: '$workers.event.request.headers.user-agent' }] : [])],
			orderBy: { value: 'n', order: 'desc' },
			limit: PASSED_ROWS_LIMIT,
		},
	};
}

interface TelemetryResponse {
	success?: boolean;
	result?: { calculations?: Array<{ aggregates?: Array<{ groups?: Array<{ key: string; value: unknown }>; value: number }> }> };
}

/** クエリの応答を行にする。形が違えば throw (呼び側で「取れなかった」にする)。 */
export function parsePassed(body: unknown): PassedRow[] {
	const aggregates = (body as TelemetryResponse).result?.calculations?.[0]?.aggregates;
	if (!Array.isArray(aggregates)) throw new Error('unexpected telemetry response');
	return aggregates.map((a) => {
		const get = (key: string) => a.groups?.find((g) => g.key === key)?.value ?? '';
		return {
			asn: Number(get('$workers.event.request.cf.asn')),
			name: String(get('$workers.event.request.cf.asOrganization')),
			country: String(get('$workers.event.request.cf.country')),
			host: String(get('$workers.event.request.headers.host')),
			status: Number(get('$workers.event.response.status')),
			trigger: String(get('$metadata.trigger')),
			agent: String(get('$workers.event.request.headers.user-agent')),
			count: a.value,
		};
	});
}

/**
 * email の表。網ごと遮断中の業者は「すり抜け」が 0 で並べ替えると埋もれるので、表を分ける。
 * escape は呼び出し側の escapeHtml を注入。
 */
export function renderNetworksHtml(networks: NetworkSummary[], passedAvailable: boolean, escape: (s: string) => string): string {
	const cell = (v: string | number) => `<td${typeof v === 'number' ? ' style="text-align:right"' : ''}>${escape(String(v))}</td>`;
	const table = (heads: string[], rows: Array<Array<string | number>>) => `<table border="1" cellpadding="4" style="border-collapse: collapse;">
<tr>${heads.map((h) => `<th>${h}</th>`).join('')}</tr>
${rows.map((row) => `<tr>${row.map(cell).join('')}</tr>`).join('')}
</table>`;
	const isBlocked = (n: NetworkSummary) => BLOCKED_ASNS.has(n.asn);
	const open = networks.filter((n) => !isBlocked(n));
	const blocked = networks.filter(isBlocked).sort((a, b) => b.blocked - a.blocked);
	const quiet = Array.from(BLOCKED_ASNS).filter((asn) => !blocked.some((n) => n.asn === asn));

	const rest = open.length > NETWORKS_LIMIT ? `<p>ほか ${open.length - NETWORKS_LIMIT} 業者</p>` : '';
	const quietNote = quiet.length > 0 ? `<p>今回アクセスの無かった遮断中の網: ${quiet.map((asn) => `AS${asn}`).join(', ')}</p>` : '';
	return `<h3>まだ網ごと止めていない業者 (国内を除く)</h3>
<p>「すり抜け」は WAF を通って Worker が 404 を返した件数、「遮断」はパスなど別のルールで止めた件数です。「まだ止めていない」で「すり抜け」の多い業者が、次に網ごと止める候補です。</p>
${passedAvailable ? '' : `<p>${NETWORKS_FALLBACK_NOTE}</p>`}
${table(['業者', 'AS番号', '国', 'すり抜け', '遮断', '状態'], open.slice(0, NETWORKS_LIMIT).map((n) => [n.name, String(n.asn), n.countries.join(', '), n.passed ?? '-', n.blocked, n.note]))}${rest}
<h3>🚫 網ごと遮断中の業者 (${BLOCKED_ASNS.size} 網)</h3>
${table(['業者', 'AS番号', '国', 'すり抜け', '遮断'], blocked.map((n) => [n.name, String(n.asn), n.countries.join(', '), n.passed ?? '-', n.blocked]))}
${quietNote}`;
}

export const NETWORKS_FALLBACK_NOTE = '※ Worker のログを取れなかったため、「すり抜け」は出せていません (token に Observability の読み取り権限が要ります)。';

// --- WAF を通ったあとの応答 ---

/**
 * 自分で使っているサービス (業者名 → 表示名)。表に混ぜると見知らぬ相手が埋もれるので、件数だけ書く。
 * AS 番号では見分けられない (Claude は Google と同じ 396982 で記録される。2026-12-26 に実測)。
 */
const OWN_SERVICES: ReadonlyMap<string, string> = new Map([
	['Anthropic, PBC', 'Claude'],
	['GitHub, Inc.', 'GitHub'],
]);
const RESPONSES_LIMIT = 30;
const PATHS_PER_ROW = 3;

export interface PassedResponse {
	host: string;
	name: string;
	countries: string[];
	/** 2xx: 中身を返した。 */
	ok: number;
	/** 3xx: ログイン画面などへ転送した。 */
	redirected: number;
	/** 401 / 403: 認証で断った。 */
	denied: number;
	/** 404。 */
	notFound: number;
	/** それ以外 (ほかの 4xx・5xx・途中で切れたもの)。 */
	other: number;
	/** 成功したパス (多い順、全件)。 */
	okPaths: Array<{ path: string; count: number }>;
	/** 成功した分の User-Agent (短くした名前、多い順)。自己申告なので、身元の証明にはならない。 */
	agents: Array<{ name: string; count: number }>;
}

export interface PassedSummary {
	/** 成功 → 件数の多い順。 */
	rows: PassedResponse[];
	own: Array<{ name: string; count: number }>;
}

/** User-Agent を表に載せる長さにする (「GitHub-Hookshot/61a610f」→「GitHub-Hookshot」)。 */
function agentName(agent: string): string {
	if (!agent) return '名乗り無し';
	if (/^Mozilla\//.test(agent)) return 'ブラウザ';
	return agent.split(/[\/\s]/)[0].slice(0, 30);
}

function responseKind(status: number): 'ok' | 'redirected' | 'denied' | 'notFound' | 'other' {
	if (status >= 200 && status < 300) return 'ok';
	if (status >= 300 && status < 400) return 'redirected';
	if (status === 401 || status === 403) return 'denied';
	return status === 404 ? 'notFound' : 'other';
}

/** 通過した分を host と業者の組でまとめる。okPathRows は成功した分のパス別の行。 */
export function summarizePassed(all: PassedRow[], okPathRows: PassedRow[]): PassedSummary {
	const own = new Map<string, number>();
	const byKey = new Map<string, PassedResponse>();
	const keyOf = (r: PassedRow) => `${r.host} ${r.name}`;
	for (const r of all) {
		const service = OWN_SERVICES.get(r.name);
		if (service) {
			own.set(service, (own.get(service) ?? 0) + r.count);
			continue;
		}
		let p = byKey.get(keyOf(r));
		if (!p) {
			p = { host: r.host, name: r.name, countries: [], ok: 0, redirected: 0, denied: 0, notFound: 0, other: 0, okPaths: [], agents: [] };
			byKey.set(keyOf(r), p);
		}
		p[responseKind(r.status)] += r.count;
		if (!p.countries.includes(r.country)) p.countries.push(r.country);
	}
	for (const r of okPathRows) {
		const p = byKey.get(keyOf(r));
		if (!p) continue;
		const known = p.okPaths.find((o) => o.path === r.trigger);
		if (known) known.count += r.count;
		else p.okPaths.push({ path: r.trigger, count: r.count });
		const name = agentName(r.agent);
		const agent = p.agents.find((a) => a.name === name);
		if (agent) agent.count += r.count;
		else p.agents.push({ name, count: r.count });
	}
	const total = (p: PassedResponse) => p.ok + p.redirected + p.denied + p.notFound + p.other;
	const rows = Array.from(byKey.values()).sort((a, b) => b.ok - a.ok || total(b) - total(a));
	for (const p of rows) {
		p.okPaths.sort((a, b) => b.count - a.count);
		p.agents.sort((a, b) => b.count - a.count);
	}
	return { rows, own: Array.from(own, ([name, count]) => ({ name, count })) };
}

/** email の表。escape は呼び出し側の escapeHtml を注入。 */
export function renderPassedHtml(summary: PassedSummary | null, escape: (s: string) => string): string {
	const title = '<h2>🚪 WAF を通ったあとの応答 (国外から)</h2>';
	if (!summary) return `${title}\n<p>${NETWORKS_FALLBACK_NOTE}</p>`;
	const cell = (v: string | number) => `<td${typeof v === 'number' ? ' style="text-align:right"' : ''}>${escape(String(v))}</td>`;
	const paths = (p: PassedResponse) => {
		const shown = p.okPaths.slice(0, PATHS_PER_ROW).map((o) => `${o.path} (${o.count})`);
		if (p.okPaths.length > PATHS_PER_ROW) shown.push(`ほか ${p.okPaths.length - PATHS_PER_ROW} 種類`);
		return shown.join(', ');
	};
	const rows = summary.rows.slice(0, RESPONSES_LIMIT).map((p) =>
		`<tr>${[p.host, `${p.name} (${p.countries.join(', ')})`, p.ok, p.redirected, p.denied, p.notFound, p.other, paths(p), p.agents.slice(0, PATHS_PER_ROW).map((a) => a.name).join(', ')].map(cell).join('')}</tr>`,
	).join('');
	const rest = summary.rows.length > RESPONSES_LIMIT ? `<p>ほか ${summary.rows.length - RESPONSES_LIMIT} 組</p>` : '';
	const own = summary.own.length > 0
		? `<p>表から除いた自分のサービス: ${escape(summary.own.map((o) => `${o.name} ${o.count} 件`).join(', '))}</p>`
		: '';
	return `${title}
<p>WAF で止まらず Worker まで届いた分です。「成功」は中身を返した件数なので、見覚えのないパスが無いかを見ます。ログ保存が off の Worker の分は出ません。</p>
<p>Microsoft・Amazon には、自分たちの GitHub の通信 (webhook・GitHub Actions) が含まれます。「名乗り」は相手の自己申告 (User-Agent) で、GitHub-Hookshot = GitHub の webhook、ippoan-auth-check = 認証テストです。</p>
<table border="1" cellpadding="4" style="border-collapse: collapse;">
<tr><th>host</th><th>業者 (国)</th><th>成功</th><th>転送</th><th>認証で拒否</th><th>無し (404)</th><th>その他</th><th>成功したパス</th><th>名乗り</th></tr>
${rows}
</table>${rest}${own}`;
}
