// CF Access 観点で WAF firewall event の host を分類する pure module。
//
// index.ts (Worker / Durable Object) から import して通知に
// 「この host は CF Access 対応が必要か / 不明か」のトリアージ情報を載せる。
// すべて副作用なし = vitest で全分岐を網羅テストする (coverage 100% gate)。
//
// 「gated (= 既に CF Access 済み)」は CF Access の app の一覧 (`accessRulesFromApps`)
// で決める。一覧を取れなかったときだけ config の gated パターン (手書き) に倒す。

import type { HostAuth } from './auth-checks';

export type AccessCategory = 'access-candidate' | 'unknown' | 'gated' | 'public';

/** CF Access の app 1 つが host 全体に掛けている設定。 */
export interface AccessRule {
	/** app の host (`*` は 1 段分だけ)。 */
	pattern: string;
	/** 全員を素通しにする (bypass + everyone)。わざと公開している host。 */
	open: boolean;
}

export interface ClassifyConfig {
	/** CF Access の実設定。あればこちらで決め、`gated` は見ない。 */
	access?: AccessRule[];
	/** 既に CF Access で保護済みとみなす host パターン (`access` を取れないときの代わり)。 */
	gated: string[];
	/** dev/staging/internal 風で「Access 対応を検討すべき」host パターン。 */
	candidate: string[];
	/** 公開本番で「Access 不要 (WAF/Bot で対処)」とみなす host パターン。 */
	public: string[];
}

export interface ClassifyEnv {
	ACCESS_GATED_PATTERNS?: string;
	ACCESS_CANDIDATE_PATTERNS?: string;
	ACCESS_PUBLIC_PATTERNS?: string;
	NOTIFY_MIN_EVENTS?: string;
}

// ippoan のデフォルト。staging/dev custom domain は CF Access 済み
// (security-notification-app 起点の Access 整備で `*-staging.ippoan.org` /
// `*-dev.ippoan.org` を gate 済み)。env で上書き可能。
export const DEFAULT_CLASSIFY_CONFIG: ClassifyConfig = {
	gated: ['*-staging.ippoan.org', '*-dev.ippoan.org'],
	candidate: ['*staging*', '*dev*', '*test*', '*internal*', '*admin*', '*preview*'],
	public: ['*.ippoan.org', '*.mtamaramu.com', '*.m-tama-ramu.workers.dev'],
};

// 表示順 = トリアージ優先度 (要対応 → 不明 → 済 → 公開)。
export const CATEGORY_ORDER: AccessCategory[] = ['access-candidate', 'unknown', 'gated', 'public'];

export const CATEGORY_LABEL: Record<AccessCategory, string> = {
	'access-candidate': '⚠️ 要 CF Access 検討',
	unknown: '❓ 不明 (要確認)',
	gated: '✅ CF Access 済み',
	public: '🌐 公開 (Access 不要)',
};

/** glob 風 (`*` = 任意文字列) パターンで host を完全一致判定する。case-insensitive。 */
export function matchHostPattern(host: string, pattern: string): boolean {
	const escaped = pattern
		.toLowerCase()
		.replace(/[.+?^${}()|[\]\\]/g, '\\$&')
		.replace(/\*/g, '.*');
	return new RegExp(`^${escaped}$`).test(host.toLowerCase());
}

function matchesAny(host: string, patterns: string[]): boolean {
	return patterns.some((p) => matchHostPattern(host, p));
}

/** CF Access の API が返す app のうち、分類に使う欄だけ。 */
export interface AccessApp {
	type?: string;
	domain?: string;
	self_hosted_domains?: string[];
	policies?: Array<{ decision?: string; include?: Array<Record<string, unknown>> }>;
}

/**
 * app の一覧を host 全体のルールにする。path 付き (`host/api`) は host の一部にしか
 * 効かないので使わない (`host/` と `host/*` は host 全体)。
 */
export function accessRulesFromApps(apps: AccessApp[]): AccessRule[] {
	return apps
		.filter((a) => a.type === 'self_hosted')
		.flatMap((a) => {
			const open = (a.policies ?? []).some(
				(p) => p.decision === 'bypass' && (p.include ?? []).some((i) => 'everyone' in i),
			);
			return (a.self_hosted_domains ?? [a.domain ?? ''])
				.map((d) => d.replace(/\/\*?$/, ''))
				.filter((d) => d !== '' && !d.includes('/'))
				.map((pattern) => ({ pattern, open }));
		});
}

/** host に効く app。Access と同じく `*` は `.` をまたがず、より具体的な host が勝つ。 */
export function findAccessRule(host: string, rules: AccessRule[]): AccessRule | undefined {
	const matches = (pattern: string) => {
		const escaped = pattern
			.toLowerCase()
			.replace(/[.+?^${}()|[\]\\]/g, '\\$&')
			.replace(/\*/g, '[^.]*');
		return new RegExp(`^${escaped}$`).test(host.toLowerCase());
	};
	const rank = (r: AccessRule) => (r.pattern.includes('*') ? 0 : 1000) + r.pattern.length;
	return rules.filter((r) => matches(r.pattern)).sort((a, b) => rank(b) - rank(a))[0];
}

/** host を CF Access 観点の 4 カテゴリに分類する (Access の設定を最優先で判定)。 */
export function classifyHost(hostWithPort: string, cfg: ClassifyConfig = DEFAULT_CLASSIFY_CONFIG): AccessCategory {
	// 標準でないポートに来た event の host には `:8080` 等が付く
	const host = hostWithPort.replace(/:\d+$/, '');
	if (cfg.access) {
		const rule = findAccessRule(host, cfg.access);
		if (rule) return rule.open ? 'public' : 'gated';
	} else if (matchesAny(host, cfg.gated)) {
		return 'gated';
	}
	if (matchesAny(host, cfg.candidate)) return 'access-candidate';
	if (matchesAny(host, cfg.public)) return 'public';
	return 'unknown';
}

function splitCsv(v?: string): string[] | undefined {
	if (!v) return undefined;
	const arr = v
		.split(',')
		.map((s) => s.trim())
		.filter(Boolean);
	return arr.length > 0 ? arr : undefined;
}

/** env の comma-separated パターンを読む。未設定はデフォルトに fallback。 */
export function parseClassifyConfig(env: ClassifyEnv): ClassifyConfig {
	return {
		gated: splitCsv(env.ACCESS_GATED_PATTERNS) ?? DEFAULT_CLASSIFY_CONFIG.gated,
		candidate: splitCsv(env.ACCESS_CANDIDATE_PATTERNS) ?? DEFAULT_CLASSIFY_CONFIG.candidate,
		public: splitCsv(env.ACCESS_PUBLIC_PATTERNS) ?? DEFAULT_CLASSIFY_CONFIG.public,
	};
}

/** 通知の件数閾値。未設定・不正・0 以下は 1 (= 現状維持: 1 件でも通知)。 */
export function parseMinEvents(env: ClassifyEnv): number {
	const n = env.NOTIFY_MIN_EVENTS ? parseInt(env.NOTIFY_MIN_EVENTS, 10) : NaN;
	return Number.isFinite(n) && n > 0 ? n : 1;
}

export interface CategoryBucket {
	category: AccessCategory;
	count: number;
	hosts: Array<{ host: string; count: number }>;
}

export interface ClassifiedSummary {
	total: number;
	/** access-candidate + unknown = 人間のトリアージが要る件数。 */
	actionableCount: number;
	/** CATEGORY_ORDER 順、count>0 の bucket のみ。 */
	buckets: CategoryBucket[];
}

/** events (1 件 = 1 カウント) を host 分類で集計する。 */
export function summarize(
	events: Array<{ host: string }>,
	cfg: ClassifyConfig = DEFAULT_CLASSIFY_CONFIG,
): ClassifiedSummary {
	return summarizeCounts(events.map((e) => ({ host: e.host, count: 1 })), cfg);
}

/**
 * host 別の件数 (同じ host が複数行に出てもよい) を host 分類で集計する。
 * 日次通知は明細の件数でなく、対象期間全体の host 別件数をここに渡す。
 */
export function summarizeCounts(
	rows: Array<{ host: string; count: number }>,
	cfg: ClassifyConfig = DEFAULT_CLASSIFY_CONFIG,
): ClassifiedSummary {
	const perCategory: Record<AccessCategory, Map<string, number>> = {
		'access-candidate': new Map(),
		unknown: new Map(),
		gated: new Map(),
		public: new Map(),
	};
	for (const r of rows) {
		const m = perCategory[classifyHost(r.host, cfg)];
		m.set(r.host, (m.get(r.host) ?? 0) + r.count);
	}

	// 全 4 カテゴリを常に出す (count 0 の ⚠️要対応 / ❓不明 も通知に表示する)。
	const buckets: CategoryBucket[] = CATEGORY_ORDER.map((category) => {
		const m = perCategory[category];
		const hosts = Array.from(m, ([host, count]) => ({ host, count })).sort((a, b) => b.count - a.count);
		const count = hosts.reduce((sum, h) => sum + h.count, 0);
		return { category, count, hosts };
	});
	const actionableCount = buckets
		.filter((b) => b.category === 'access-candidate' || b.category === 'unknown')
		.reduce((sum, b) => sum + b.count, 0);
	const total = buckets.reduce((sum, b) => sum + b.count, 0);
	return { total, actionableCount, buckets };
}

// host 別の内訳 (全 host を細分表示、上限なし)。0 件カテゴリは "なし"。
function hostsLine(bucket: CategoryBucket): string {
	if (bucket.hosts.length === 0) return 'なし';
	return bucket.hosts.map((h) => `${h.host} (${h.count})`).join(', ');
}

// 「守るか決める host」に載せる理由。
const ACTIONABLE_REASON: Partial<Record<AccessCategory, string>> = {
	'access-candidate': '名前が開発・社内向けなのに、CF Access の設定が無い',
	unknown: '公開してよい host の一覧に無く、CF Access の設定も無い',
};

export interface ProtectSummary {
	/** 守るか決める必要がある host。 */
	hosts: Array<{ host: string; count: number; reason: string }>;
	/** Access は無いが、自前の認証が効いていることを今回確かめた host と、その口。 */
	verified: Array<{ host: string; triggers: string[] }>;
	/** 閉じたので決めなくてよい host。 */
	closed: Array<{ host: string; count: number }>;
}

/**
 * CF Access を掛けるか決める必要がある host。ポート違いは 1 つにまとめる。
 * 外すのは、登録した口がすべて 401 で断り、ほかの口が成功を返していない host だけ (auth-checks.ts)。
 */
export function hostsToProtect(summary: ClassifiedSummary, auth: ReadonlyMap<string, HostAuth> = new Map()): ProtectSummary {
	const verified: ProtectSummary['verified'] = [];
	const closed: ProtectSummary['closed'] = [];
	const hosts = summary.buckets.flatMap((b) => {
		const reason = ACTIONABLE_REASON[b.category];
		if (!reason) return [];
		const m = new Map<string, number>();
		for (const h of b.hosts) {
			const host = h.host.replace(/:\d+$/, '');
			m.set(host, (m.get(host) ?? 0) + h.count);
		}
		return Array.from(m).flatMap(([host, count]) => {
			const a = auth.get(host);
			if (!a) return [{ host, count, reason: `${reason}。自前の認証があるかは未確認` }];
			if (a.closed) {
				closed.push({ host, count });
				return [];
			}
			if (a.failed.length > 0) return [{ host, count, reason: `🔴 認証で断るはずの口が 401 を返さない: ${a.failed.join(', ')}` }];
			if (a.unchecked.length > 0) return [{ host, count, reason: `認証を確かめていない成功がある: ${a.unchecked.slice(0, 5).join(', ')}` }];
			verified.push({ host, triggers: a.verified });
			return [];
		});
	});
	return { hosts, verified, closed };
}

/** 通知の先頭に置く「守るか決める host」。1 host 1 行、無ければその旨 1 行。 */
export function renderProtectLines({ hosts }: ProtectSummary): string[] {
	if (hosts.length === 0) return ['なし'];
	return hosts.map((h) => `${h.host} — ${h.reason} (WAF で遮断した分は ${h.count} 件)`);
}

/** 決めることの無い host の欄。先頭の「守るか決める host」には混ぜない。中身の無い欄は返さない。 */
export function settledSections({ verified, closed }: ProtectSummary): Array<{ title: string; note: string; lines: string[] }> {
	return [
		{
			title: '✅ 認証を確認済みの host',
			note: '対応は要りません。CF Access は無いものの、鍵なし・偽の鍵を 401 で断ることを今回確かめました。',
			lines: verified.map((v) => `${v.host} — ${v.triggers.join(', ')}`),
		},
		{
			title: '🔒 閉じた host',
			note: '対応は要りません。DNS に名前が無く、Worker にも届いていません。以前の IP を覚えているスキャナーの分だけが WAF に残っています。',
			lines: closed.map((c) => `${c.host} (${c.count})`),
		},
	].filter((s) => s.lines.length > 0);
}

/** email/Slack の件名末尾に付ける「要対応 N host」。0 件なら空文字。 */
export function classificationSubjectSuffix({ hosts }: ProtectSummary): string {
	return hosts.length > 0 ? ` ⚠️要対応 ${hosts.length} host` : '';
}

/** プレーンテキスト行 (各 bucket 1 行)。 */
export function renderClassificationLines(summary: ClassifiedSummary): string[] {
	return summary.buckets.map((b) => `${CATEGORY_LABEL[b.category]}: ${b.count} — ${hostsLine(b)}`);
}

/** Slack mrkdwn (bullet)。全 4 カテゴリを 1 行ずつ。 */
export function renderClassificationMrkdwn(summary: ClassifiedSummary): string {
	return renderClassificationLines(summary).map((l) => `• ${l}`).join('\n');
}

/** email HTML。escape は呼び出し側の escapeHtml を注入。 */
export function renderClassificationHtml(summary: ClassifiedSummary, escape: (s: string) => string): string {
	const items = summary.buckets
		.map((b) => `<li>${escape(CATEGORY_LABEL[b.category])}: <b>${b.count}</b> — ${escape(hostsLine(b))}</li>`)
		.join('');
	return `<h3>参考: 攻撃を受けた host の内訳</h3><ul>${items}</ul>`;
}

// --- 海外からのアクセス拒否 (WAF カスタムルール) ---

/**
 * 国外からの閲覧を止める WAF ルールの説明文の先頭。ruleId は zone ごとに違い、
 * ルールを作り直すと変わるので説明文で見分ける。WAF 側の説明文を変えるときは
 * ここも変える (一致しないと、海外拒否が通常の件数に混ざる)。
 */
export const GEO_RULE_PREFIX = 'Block non-JP';

export function isGeoBlock(ruleName: string): boolean {
	return ruleName.startsWith(GEO_RULE_PREFIX);
}

/**
 * スキャン業者の網を丸ごと止める WAF ルールの説明文の先頭。止める相手を決めて入れた
 * ルールで件数が多いので、海外拒否と同じく通知では別枠にする。
 */
export const HOSTING_RULE_PREFIX = 'Block scanner hosting networks';

export function isHostingBlock(ruleName: string): boolean {
	return ruleName.startsWith(HOSTING_RULE_PREFIX);
}

/** 別枠 (海外拒否・スキャン業者の網) の集計の元になる行。 */
export interface GeoRow {
	host: string;
	country: string;
	count: number;
}

export interface GeoSummary {
	total: number;
	countries: Array<{ name: string; count: number }>;
	hosts: Array<{ name: string; count: number }>;
}

/** 別枠の分を国別・host 別 (多い順) にまとめる。total は集計クエリの値を渡す。 */
export function summarizeGeo(total: number, rows: GeoRow[]): GeoSummary {
	const tally = (key: 'country' | 'host') => {
		const m = new Map<string, number>();
		for (const r of rows) m.set(r[key], (m.get(r[key]) ?? 0) + r.count);
		return Array.from(m, ([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
	};
	return { total, countries: tally('country'), hosts: tally('host') };
}

/** 「遮断 総数 件 (内訳)」。件名・本文・Slack の見出しで共用する。内訳を足すと総数になる。別枠が無ければ内訳は省く。 */
export function totalText(total: number, hosting: number, geo: number): string {
	const parts = [
		['探られるパスなど', total - hosting - geo],
		['業者の網', hosting],
		['海外', geo],
	] as const;
	const detail = hosting + geo > 0
		? ` (${parts.filter(([, n]) => n > 0).map(([label, n]) => `${label} ${n}`).join(' / ')})`
		: '';
	return `遮断 ${total} 件${detail}`;
}

/** 国別・host 別の 2 行。 */
export function renderGeoLines(geo: GeoSummary): string[] {
	const line = (items: GeoSummary['hosts']) => items.map((i) => `${i.name} (${i.count})`).join(', ');
	return [`国別: ${line(geo.countries)}`, `host 別: ${line(geo.hosts)}`];
}

// --- 遮断ルール別の件数 ---

/**
 * 自分で入れた WAF カスタムルール。0 件の日も必ず通知に出す (効いているかを見るため)。
 * ruleId は zone ごとに違うので説明文の先頭で見分け、zone をまたいで合算する。
 * WAF 側で説明文を変える・ルールを足すときは、ここも合わせる。
 */
export const OWN_RULES: ReadonlyArray<{ prefix: string; label: string }> = [
	{ prefix: HOSTING_RULE_PREFIX, label: 'スキャン業者の網' },
	{ prefix: 'Block scanner paths', label: '探られるパス (.env/.git など)' },
	{ prefix: GEO_RULE_PREFIX, label: '海外からの閲覧' },
	{ prefix: 'Block ports other than', label: '80/443 以外のポート' },
];
// 自分のルール以外 (Cloudflare の標準ルール) は種類が多いので、多い順にこの数まで。
const OTHER_RULES_LIMIT = 10;

export interface RuleSummary {
	/** OWN_RULES の順。0 件も含む。 */
	own: Array<{ name: string; count: number }>;
	/** それ以外のルール (多い順、全件)。 */
	others: Array<{ name: string; count: number }>;
}

/** 行 (ルールの説明文と件数) をルール別に合算する。 */
export function summarizeRules(rows: Array<{ rule: string; count: number }>): RuleSummary {
	const own = OWN_RULES.map((r) => ({ name: r.label, count: 0 }));
	const others = new Map<string, number>();
	for (const { rule, count } of rows) {
		const i = OWN_RULES.findIndex((r) => rule.startsWith(r.prefix));
		if (i >= 0) own[i].count += count;
		else others.set(rule, (others.get(rule) ?? 0) + count);
	}
	return {
		own,
		others: Array.from(others, ([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count),
	};
}

/** 1 ルール 1 行。末尾に標準ルールの合計と上位の内訳。 */
export function renderRuleLines(summary: RuleSummary): string[] {
	const total = summary.others.reduce((sum, r) => sum + r.count, 0);
	const shown = summary.others.slice(0, OTHER_RULES_LIMIT).map((r) => `${r.name} (${r.count})`);
	const rest = summary.others.length - shown.length;
	if (rest > 0) shown.push(`ほか ${rest} 種類`);
	return [
		...summary.own.map((r) => `${r.name}: ${r.count}`),
		`Cloudflare の標準ルール: ${total}${shown.length > 0 ? ` — ${shown.join(', ')}` : ''}`,
	];
}
