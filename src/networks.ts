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
	// 2026-12-26 追加 (ユーザー指示)。1 週間の記録では偵察だけだった
	403005, // Ghosty Networks / Blatant Technologies
	4766, // Korea Telecom (韓国の一般回線も止まる)
	29222, // Infomaniak
	3356, // Lumen (Level 3)。記録では Palo Alto Networks のスキャナーと出る。米国の一般回線も止まる
	58215, 209413, // DEDIK SERVICES (18450 とは別の網)
	213388, // IIC RAIL
	9121, // Turk Telekom (トルコの一般回線も止まる)
	44382, // White Label Services
	199457, // Solid Core Hosting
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
 * 自分たちの通信が User-Agent に入れる目印 (正規表現) と、メールに書く説明。
 * 自分で名乗りを決められるものは `ippoan-` で始める (ippoan-ci・ippoan-auth-check・ippoan-verify)。
 * 誰でも名乗れるので、通知から除外はせず、別の表に分けるだけにする。
 */
const TEST_AGENTS = 'GitHub-Hookshot|ippoan-|cloudflare-access|auth-client';

/**
 * Workers Observability へのクエリ。WAF を通った国外からのアクセスを、業者・host・status 別に数える。
 * 'paths' は成功 (2xx) だけをパス別に数える (404 まで入れると探られたパスの種類で上限に届く)。
 * 'tests' は、自分たちの GitHub とテストの目印を名乗る分だけを、status・パス別に数える。
 */
export function passedQuery(start: Date, end: Date, kind: 'all' | 'paths' | 'tests'): unknown {
	const paths = kind !== 'all';
	const str = (key: string) => ({ type: 'string', value: `$workers.event.request.cf.${key}` });
	return {
		queryId: `security-notification-passed-${kind}`,
		view: 'calculations',
		dry: true,
		timeframe: { from: start.getTime(), to: end.getTime() },
		parameters: {
			datasets: ['cloudflare-workers'],
			filterCombination: 'and',
			filters: [
				{ key: '$metadata.origin', operation: 'eq', type: 'string', value: 'fetch' },
				{ key: '$workers.event.request.cf.country', operation: 'neq', type: 'string', value: HOME_COUNTRY },
				...(kind === 'tests' ? [{ key: '$workers.event.request.headers.user-agent', operation: 'regex', type: 'string', value: TEST_AGENTS }] : []),
				...(kind === 'paths'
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
/** 成功のある相手は全部載せる。万一多すぎるときにメールが壊れないための上限。 */
const RESPONSES_LIMIT = 100;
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
	/** 自分たちの通信を名乗る分。rows には含まない。 */
	tests: PassedResponse[];
}

/** User-Agent を表に載せる長さにする (「GitHub-Hookshot/61a610f」→「GitHub-Hookshot」)。 */
function agentName(agent: string): string {
	if (!agent) return '名乗り無し';
	// ブラウザの User-Agent の末尾に足した目印 (playwright・自動ブラウザ) を先に見る
	const mark = /ippoan-[a-z-]+/.exec(agent);
	if (mark) return mark[0];
	if (/HeadlessChrome/.test(agent)) return '自動ブラウザ';
	if (/^Mozilla\//.test(agent)) return 'ブラウザ';
	return agent.split(/[\/\s]/)[0].slice(0, 30);
}

function responseKind(status: number): 'ok' | 'redirected' | 'denied' | 'notFound' | 'other' {
	if (status >= 200 && status < 300) return 'ok';
	if (status >= 300 && status < 400) return 'redirected';
	if (status === 401 || status === 403) return 'denied';
	return status === 404 ? 'notFound' : 'other';
}

/** host と業者 (keyOf) の組でまとめ、成功 → 件数の多い順に並べる。pathRows はパスと名乗りの入った行。 */
function groupPassed(all: PassedRow[], pathRows: PassedRow[], keyOf: (r: PassedRow) => string): PassedResponse[] {
	const byKey = new Map<string, PassedResponse>();
	for (const r of all) {
		let p = byKey.get(keyOf(r));
		if (!p) {
			p = { host: r.host, name: r.name, countries: [], ok: 0, redirected: 0, denied: 0, notFound: 0, other: 0, okPaths: [], agents: [] };
			byKey.set(keyOf(r), p);
		}
		p[responseKind(r.status)] += r.count;
		if (!p.countries.includes(r.country)) p.countries.push(r.country);
	}
	const add = <K extends string>(list: Array<Record<K, string> & { count: number }>, key: K, value: string, count: number) => {
		const known = list.find((x) => x[key] === value);
		if (known) known.count += count;
		else list.push({ [key]: value, count } as Record<K, string> & { count: number });
	};
	for (const r of pathRows) {
		const p = byKey.get(keyOf(r));
		if (!p) continue;
		if (responseKind(r.status) === 'ok') add(p.okPaths, 'path', r.trigger, r.count);
		add(p.agents, 'name', agentName(r.agent), r.count);
	}
	const total = (p: PassedResponse) => p.ok + p.redirected + p.denied + p.notFound + p.other;
	const rows = Array.from(byKey.values()).sort((a, b) => b.ok - a.ok || total(b) - total(a));
	for (const p of rows) {
		p.okPaths.sort((a, b) => b.count - a.count);
		p.agents.sort((a, b) => b.count - a.count);
	}
	return rows;
}

/** 行から、同じ組み合わせ (keyOf) の分を差し引く。0 件以下になった行は落とす。 */
function subtract(rows: PassedRow[], minus: PassedRow[], keyOf: (r: PassedRow) => string): PassedRow[] {
	const left = new Map<string, number>();
	for (const m of minus) left.set(keyOf(m), (left.get(keyOf(m)) ?? 0) + m.count);
	return rows.flatMap((r) => {
		const n = Math.min(left.get(keyOf(r)) ?? 0, r.count);
		if (n === 0) return [r];
		left.set(keyOf(r), left.get(keyOf(r))! - n);
		return r.count > n ? [{ ...r, count: r.count - n }] : [];
	});
}

/**
 * 通過した分を、見知らぬ相手 (rows)・自分たちの GitHub とテスト (tests)・自分のサービス (own) に分ける。
 * okPathRows は成功した分、testRows は目印を名乗る分の、パス別の行。
 */
export function summarizePassed(all: PassedRow[], okPathRows: PassedRow[], testRows: PassedRow[] = []): PassedSummary {
	const own = new Map<string, number>();
	const others: PassedRow[] = [];
	const statusKey = (r: PassedRow) => `${r.host} ${r.name} ${r.country} ${r.status}`;
	for (const r of subtract(all, testRows, statusKey)) {
		const service = OWN_SERVICES.get(r.name);
		if (service) own.set(service, (own.get(service) ?? 0) + r.count);
		else others.push(r);
	}
	const pathKey = (r: PassedRow) => `${statusKey(r)} ${r.trigger} ${r.agent}`;
	const byHostAndName = (r: PassedRow) => `${r.host} ${r.name}`;
	return {
		rows: groupPassed(others, subtract(okPathRows, testRows, pathKey), byHostAndName),
		// どの回線から来たかは毎回変わるので、テストは host と名乗りでまとめる
		tests: groupPassed(testRows, testRows, (r) => `${r.host} ${agentName(r.agent)}`),
		own: Array.from(own, ([name, count]) => ({ name, count })),
	};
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
	const agents = (p: PassedResponse) => p.agents.slice(0, PATHS_PER_ROW).map((a) => a.name).join(', ');
	const table = (list: PassedResponse[], who: string, whoOf: (p: PassedResponse) => string, extra?: string) => {
		// 中身を返した相手は 1 件でも必ず載せ、1 件も返していない相手だけをまとめる
		const answered = list.filter((p) => p.ok > 0);
		const refused = list.filter((p) => p.ok === 0);
		const sum = (key: 'redirected' | 'denied' | 'notFound' | 'other') => refused.reduce((n, p) => n + p[key], 0);
		const rows = answered.slice(0, RESPONSES_LIMIT).map((p) => {
			const cells = [p.host, whoOf(p), p.ok, p.redirected, p.denied, p.notFound, p.other, paths(p)];
			return `<tr>${(extra ? [...cells, agents(p)] : cells).map(cell).join('')}</tr>`;
		}).join('');
		const rest = (answered.length > RESPONSES_LIMIT ? `<p>⚠️ 成功のある相手がほかに ${answered.length - RESPONSES_LIMIT} 組あります (載せきれない分)</p>` : '')
			+ (refused.length > 0 ? `<p>このほか、中身を 1 件も返していない相手が ${refused.length} 組: 無し (404) ${sum('notFound')} 件、認証で拒否 ${sum('denied')} 件、転送 ${sum('redirected')} 件、その他 ${sum('other')} 件</p>` : '');
		return `<table border="1" cellpadding="4" style="border-collapse: collapse;">
<tr><th>host</th><th>${who}</th><th>成功</th><th>転送</th><th>認証で拒否</th><th>無し (404)</th><th>その他</th><th>成功したパス</th>${extra ? `<th>${extra}</th>` : ''}</tr>
${rows}
</table>${rest}`;
	};
	const own = summary.own.length > 0
		? `<p>表から除いた自分のサービス: ${escape(summary.own.map((o) => `${o.name} ${o.count} 件`).join(', '))}</p>`
		: '';
	const tests = summary.tests.length > 0
		? `<h3>🏠 自分たちの通信 (GitHub・テスト・ログイン)</h3>
<p>目印を名乗った分です: GitHub-Hookshot = GitHub の webhook、ippoan-ci = CI の報告と画面テスト、ippoan-auth-check = 認証テスト (「認証で拒否」になるのが正常)、ippoan-verify = Claude の画面確認、cloudflare-access = CF Access のログイン、auth-client = 自分たちの Worker どうし。名乗りは自己申告なので、見覚えのないパスの成功があれば疑ってください。</p>
${table(summary.tests, '名乗り', agents)}`
		: '';
	return `${title}
<p>WAF で止まらず Worker まで届いた分です。「成功」は中身を返した件数なので、見覚えのないパスが無いかを見ます。「名乗り」は相手の自己申告 (User-Agent) です。ログ保存が off の Worker の分は出ません。</p>
${table(summary.rows, '業者 (国)', (p) => `${p.name} (${p.countries.join(', ')})`, '名乗り')}${own}
${tests}`;
}
