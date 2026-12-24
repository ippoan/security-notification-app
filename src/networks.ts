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
			const note = BLOCKED_ASNS.has(row.asn) ? '網ごと遮断中' : SHARED_CLOUD_ASNS.has(row.asn) ? '共用クラウド (網ごとは不可)' : '';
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

/** Workers Observability へのクエリ。AS・国別に、Worker が 404 を返した件数を数える。 */
export function passedNetworksQuery(start: Date, end: Date): unknown {
	const str = (key: string) => ({ type: 'string', value: `$workers.event.request.cf.${key}` });
	return {
		queryId: 'security-notification-networks',
		view: 'calculations',
		dry: true,
		timeframe: { from: start.getTime(), to: end.getTime() },
		parameters: {
			datasets: ['cloudflare-workers'],
			filterCombination: 'and',
			filters: [
				{ key: '$metadata.origin', operation: 'eq', type: 'string', value: 'fetch' },
				{ key: '$workers.event.response.status', operation: 'eq', type: 'number', value: 404 },
				{ key: '$workers.event.request.cf.country', operation: 'neq', type: 'string', value: HOME_COUNTRY },
			],
			calculations: [{ operator: 'count', alias: 'n' }],
			groupBys: [{ type: 'number', value: '$workers.event.request.cf.asn' }, str('asOrganization'), str('country')],
			orderBy: { value: 'n', order: 'desc' },
			limit: 200,
		},
	};
}

interface TelemetryResponse {
	success?: boolean;
	result?: { calculations?: Array<{ aggregates?: Array<{ groups?: Array<{ key: string; value: unknown }>; value: number }> }> };
}

/** クエリの応答を行にする。形が違えば throw (呼び側で「取れなかった」にする)。 */
export function parsePassedNetworks(body: unknown): NetworkRow[] {
	const aggregates = (body as TelemetryResponse).result?.calculations?.[0]?.aggregates;
	if (!Array.isArray(aggregates)) throw new Error('unexpected telemetry response');
	return aggregates.map((a) => {
		const get = (key: string) => a.groups?.find((g) => g.key === `$workers.event.request.cf.${key}`)?.value ?? '';
		return { asn: Number(get('asn')), name: String(get('asOrganization')), country: String(get('country')), count: a.value };
	});
}

/** email の表。escape は呼び出し側の escapeHtml を注入。 */
export function renderNetworksHtml(networks: NetworkSummary[], passedAvailable: boolean, escape: (s: string) => string): string {
	const cell = (v: string, right = false) => `<td${right ? ' style="text-align:right"' : ''}>${escape(v)}</td>`;
	const rows = networks.slice(0, NETWORKS_LIMIT).map((n) =>
		`<tr>${cell(n.name)}${cell(String(n.asn))}${cell(n.countries.join(', '))}${cell(n.passed === null ? '-' : String(n.passed), true)}${cell(String(n.blocked), true)}${cell(n.note)}</tr>`,
	).join('');
	const rest = networks.length > NETWORKS_LIMIT ? `<p>ほか ${networks.length - NETWORKS_LIMIT} 業者</p>` : '';
	return `<h3>接続元の業者別 (国内を除く)</h3>
<p>「すり抜け」は WAF を通って Worker が 404 を返した件数です。備考が空で「すり抜け」の多い業者が、次に網ごと止める候補です。</p>
${passedAvailable ? '' : `<p>${NETWORKS_FALLBACK_NOTE}</p>`}
<table border="1" cellpadding="4" style="border-collapse: collapse;">
<tr><th>業者</th><th>AS番号</th><th>国</th><th>すり抜け</th><th>遮断</th><th>備考</th></tr>
${rows}
</table>${rest}`;
}

export const NETWORKS_FALLBACK_NOTE = '※ Worker のログを取れなかったため、「すり抜け」は出せていません (token に Observability の読み取り権限が要ります)。';
