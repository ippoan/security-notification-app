import { DurableObject, WorkerEntrypoint, RpcTarget } from "cloudflare:workers";
import {
	parseClassifyConfig,
	parseMinEvents,
	summarizeCounts,
	classificationSubjectSuffix,
	renderClassificationHtml,
	renderProtectLines,
	hostsToProtect,
	settledSections,
	renderClassificationMrkdwn,
	isGeoBlock,
	summarizeGeo,
	renderGeoLines,
	GEO_RULE_PREFIX,
	isHostingBlock,
	totalText,
	HOSTING_RULE_PREFIX,
	summarizeRules,
	renderRuleLines,
	accessRulesFromApps,
	type GeoRow,
	type ClassifyEnv,
	type ClassifiedSummary,
	type AccessApp,
	type AccessRule,
} from "./classify";
import { loadAuthChecks, runAuthChecks, type HostAuth } from "./auth-checks";
import { accessPathRules, judgePassed, verdictSubjectSuffix, type AccessPathRule, type PassedVerdicts } from "./verdicts";
import {
	parsePassed,
	passedQuery,
	renderNetworksHtml,
	renderPassedHtml,
	renderSettledPassedHtml,
	summarizeNetworks,
	summarizePassed,
	type NetworkRow,
	type PassedSummary,
} from "./networks";

// CF Secrets Store binding (`secrets_store_secrets`) is exposed in production
// as an object with async `.get()`. In vitest (miniflare lacks a Secrets Store
// provider) we inject a plain string via `bindings: { CLOUDFLARE_API_TOKEN: "..." }`,
// so the helper accepts both shapes.
type SecretsStoreBinding = { get(): Promise<string> };

async function readApiToken(env: Env): Promise<string> {
	const t = (env as unknown as { CLOUDFLARE_API_TOKEN: SecretsStoreBinding | string }).CLOUDFLARE_API_TOKEN;
	return typeof t === 'string' ? t : await t.get();
}

interface NotificationEndpoint {
	id: string;
	name: string;
	type: 'webhook' | 'email' | 'slack';
	url?: string;
	email?: string;
	enabled: boolean;
	createdAt: string;
}

interface SecurityEvent {
	id: string;
	timestamp: string;
	action: string;
	clientIP: string;
	country: string;
	method: string;
	host: string;
	uri: string;
	userAgent: string;
	ruleId: string;
	ruleName: string;
}

// 通知の対象にする action。明細と集計で同じ filter を使う。
const ACTIONS = ['block', 'challenge', 'jschallenge'] as const;
// 明細 (メールの表・Slack・webhook の events) は zone ごとに新しい順でこの件数まで。
const DETAIL_LIMIT_PER_ZONE = 100;
// host 別件数を出すための軽い行 (host と sampleInterval だけ) の上限 = maxPageSize。
const HOST_ROWS_LIMIT_PER_ZONE = 10000;

/**
 * 対象期間全体の件数。明細 (limit 付き) の件数ではない。
 *
 * - total / byAction: 別枠 (geo / hosting) も含む総数。`firewallEventsAdaptiveByTimeGroups` の count (集計クエリ)。
 *   Free プランの zone では `firewallEventsAdaptiveGroups` が無効
 *   (settings.enabled=false) で、ByTimeGroups には action / host の dimension が
 *   無いため、action は filter を変えた alias で 1 本ずつ数える。
 * - hostCounts: `firewallEventsAdaptive` の host と sampleInterval だけを取り、
 *   host ごとに sampleInterval を足したもの。ByTimeGroups の count は
 *   Σ sampleInterval と一致する (2026-12-14 に 2 zone で実測一致)。
 */
interface EventStats {
	start: string;
	end: string;
	total: number;
	byAction: Record<string, number>;
	hostCounts: Array<{ host: string; count: number }>;
	/** 海外からのアクセスを拒否した分。total / byAction に含み、hostCounts には含まない。 */
	geo: { total: number; rows: GeoRow[] };
	/** スキャン業者の網ごと遮断した分。geo と同じく total / byAction に含み、hostCounts には含まない。 */
	hosting: { total: number; rows: GeoRow[] };
	/** 遮断ルール別の件数の元になる行 (別枠の分も含む)。 */
	ruleRows: Array<{ rule: string; count: number }>;
	/** WAF で遮断した分の接続元 (AS・国別)。 */
	blockedNetworks?: NetworkRow[];
	/** Worker まで届いて 404 になった分の接続元。null = 取れなかった、無し = 取りに行かない経路。 */
	passedNetworks?: NetworkRow[] | null;
	/** WAF を通ったあと Worker が何を返したか。null = 取れなかった、無し = 取りに行かない経路。 */
	passed?: PassedSummary | null;
	/** CF Access の無い host の認証を確かめた結果。無し = 確かめていない経路。 */
	auth?: Map<string, HostAuth>;
	/** host 行が上限で切れた zone があり、分類の合計が total より小さい可能性がある。 */
	hostRowsTruncated: boolean;
	/** CF Access の実設定。null = 取れなかった (手書きの一覧で分類)、無し = 取りに行かない経路。 */
	access?: AccessRule[] | null;
	/** 通過した応答の判定。無し = 口の一覧か Worker のログを取れず、判定していない。 */
	verdicts?: PassedVerdicts;
}

const ACCESS_FALLBACK_NOTE = '※ CF Access の一覧を取れなかったため、手書きの一覧 (ACCESS_GATED_PATTERNS) で分類しています。';

/** 明細だけから stats を作る (テスト送信など、集計を取らない経路用)。 */
function statsFromEvents(allEvents: SecurityEvent[]): EventStats {
	const { events, geoEvents, hostingEvents } = splitEvents(allEvents);
	const separate = (list: SecurityEvent[]) => ({
		total: list.length,
		rows: list.map((e) => ({ host: e.host, country: e.country, count: 1 })),
	});
	const byAction: Record<string, number> = {};
	for (const e of allEvents) byAction[e.action] = (byAction[e.action] ?? 0) + 1;
	const times = allEvents.map((e) => e.timestamp).sort();
	return {
		start: times[0] ?? '',
		end: times[times.length - 1] ?? '',
		total: allEvents.length,
		byAction,
		hostCounts: events.map((e) => ({ host: e.host, count: 1 })),
		geo: separate(geoEvents),
		hosting: separate(hostingEvents),
		ruleRows: allEvents.map((e) => ({ rule: e.ruleName, count: 1 })),
		hostRowsTruncated: false,
	};
}

/** 明細を別枠 (海外拒否・スキャン業者の網) とそれ以外に分ける (順序は保つ)。 */
function splitEvents(all: SecurityEvent[]): { events: SecurityEvent[]; geoEvents: SecurityEvent[]; hostingEvents: SecurityEvent[] } {
	return {
		events: all.filter((e) => !isGeoBlock(e.ruleName) && !isHostingBlock(e.ruleName)),
		geoEvents: all.filter((e) => isGeoBlock(e.ruleName)),
		hostingEvents: all.filter((e) => isHostingBlock(e.ruleName)),
	};
}

function actionSummaryText(byAction: Record<string, number>): string {
	if (Object.keys(byAction).length === 0) return 'なし';
	return Object.entries(byAction)
		.map(([action, count]) => `${action.toUpperCase()}: ${count}`)
		.join(', ');
}

export class NotificationManager extends DurableObject<Env> {
	constructor(ctx: DurableObjectState, env: Env) {
		super(ctx, env);
	}

	async addEndpoint(endpoint: NotificationEndpoint): Promise<void> {
		await this.ctx.storage.put(`endpoint:${endpoint.id}`, endpoint);
	}

	async removeEndpoint(id: string): Promise<void> {
		await this.ctx.storage.delete(`endpoint:${id}`);
	}

	async getEndpoints(): Promise<NotificationEndpoint[]> {
		const entries = await this.ctx.storage.list({ prefix: 'endpoint:' });
		return Array.from(entries.values()) as NotificationEndpoint[];
	}

	async toggleEndpoint(id: string, enabled: boolean): Promise<void> {
		const key = `endpoint:${id}`;
		const endpoint = await this.ctx.storage.get<NotificationEndpoint>(key);
		if (endpoint) {
			endpoint.enabled = enabled;
			await this.ctx.storage.put(key, endpoint);
		}
	}

	// force=true で dedupe (PROCESSED_EVENTS) と NOTIFY_MIN_EVENTS 閾値を無視し、
	// 直近 24h の全 event を再通知する (手動テスト送信用、`/api/check-events?force=1`)。
	async checkAndNotifySecurityEvents(force = false): Promise<void> {
		try {
			const now = new Date();
			const oneDayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

			const { events, stats } = await this.fetchSecurityReport(oneDayAgo, now);

			// Collect unprocessed events (force=true は全件を対象にする)
			const unprocessedEvents: SecurityEvent[] = [];

			for (const event of events) {
				const eventKey = `event:${event.id}`;
				const processed = force ? null : await this.env.PROCESSED_EVENTS.get(eventKey);

				if (!processed) {
					unprocessedEvents.push(event);
				}
			}
			
			// Send all unprocessed events in a single batch
			if (unprocessedEvents.length > 0) {
				const access = await this.fetchAccessRules();
				stats.access = access && access.hosts;
				const passed = await this.fetchPassed(oneDayAgo, now);
				stats.passed = passed && passed.summary;
				stats.passedNetworks = passed && passed.notFound;
				const summary = this.classify(stats);
				// 判断が要る host の口だけをたたく (Access 済み・公開の host には送らない)
				const authChecks = await loadAuthChecks();
				stats.auth = await runAuthChecks(hostsToProtect(summary).hosts.map((h) => h.host), stats.passed, authChecks);
				if (stats.passed && authChecks) stats.verdicts = judgePassed(stats.passed, authChecks, access?.paths ?? []);

				// 構造化 log: Workers Observability から `event:` フィルタで
				// query 可能。email を開かなくても CCoW セッションから
				// `cf_logging` MCP で attacker IP / rule / CF Access 分類を確認できる。
				console.log('security_events_detected', JSON.stringify({
					total: stats.total,
					byAction: stats.byAction,
					geoBlocked: stats.geo.total,
					hostingBlocked: stats.hosting.total,
					rules: summarizeRules(stats.ruleRows),
					networks: summarizeNetworks(stats.passedNetworks ?? null, stats.blockedNetworks ?? []).slice(0, 30),
					passed: stats.passed?.rows.slice(0, 50) ?? null,
					auth: Object.fromEntries(stats.auth),
					attention: stats.verdicts?.attention ?? null,
					range: { start: stats.start, end: stats.end },
					count: unprocessedEvents.length,
					actionable: summary.actionableCount,
					categories: summary.buckets.map((b) => ({ category: b.category, count: b.count })),
					events: unprocessedEvents.map((e) => ({
						id: e.id,
						timestamp: e.timestamp,
						action: e.action,
						clientIP: e.clientIP,
						country: e.country,
						method: e.method,
						host: e.host,
						uri: e.uri,
						ruleName: e.ruleName,
					})),
				}));

				// 件数閾値: 新規 event が NOTIFY_MIN_EVENTS 未満なら通知を抑制
				// (observability log は残す)。既定 1 = 現状維持。dedupe のため
				// 通知有無に関わらず processed mark は付ける。
				if (force || unprocessedEvents.length >= parseMinEvents(this.env as unknown as ClassifyEnv)) {
					await this.sendNotificationsBatch(unprocessedEvents, stats);
				}

				// Mark all events as processed
				for (const event of unprocessedEvents) {
					const eventKey = `event:${event.id}`;
					await this.env.PROCESSED_EVENTS.put(eventKey, JSON.stringify(event), {
						expirationTtl: 172800 // 48 hours (24h window x 2 で境界重複を吸収)
					});
				}
			}
		} catch (error) {
			console.error('Error checking security events:', error);
		}
	}

	/** host 別件数を分類する。Access の実設定があればそれで、無ければ手書きの一覧で決める。 */
	private classify(stats: EventStats): ClassifiedSummary {
		return summarizeCounts(stats.hostCounts, {
			...parseClassifyConfig(this.env as unknown as ClassifyEnv),
			access: stats.access ?? undefined,
		});
	}

	/**
	 * CF Access の app の一覧を取る (token に Access: Apps and Policies Read が要る)。
	 * 分類のためだけの値なので、取れなくても通知は止めない (null)。
	 */
	private async fetchAccessRules(): Promise<{ hosts: AccessRule[]; paths: AccessPathRule[] } | null> {
		try {
			const accountId = (this.env as unknown as { CLOUDFLARE_ACCOUNT_ID: string }).CLOUDFLARE_ACCOUNT_ID;
			const apiToken = await readApiToken(this.env);
			const apps: AccessApp[] = [];
			for (let page = 1, totalPages = 1; page <= totalPages; page++) {
				const response = await fetch(
					`https://api.cloudflare.com/client/v4/accounts/${accountId}/access/apps?per_page=100&page=${page}`,
					{ headers: { 'Authorization': `Bearer ${apiToken}` }, signal: AbortSignal.timeout(15000) },
				);
				const body = await response.json() as { result?: AccessApp[]; result_info?: { total_pages?: number } };
				if (!response.ok || !Array.isArray(body.result)) {
					throw new Error(`Access API error: ${response.status}`);
				}
				apps.push(...body.result);
				totalPages = body.result_info?.total_pages ?? 1;
			}
			return { hosts: accessRulesFromApps(apps), paths: accessPathRules(apps) };
		} catch (error) {
			console.error('Failed to fetch CF Access apps:', error);
			return null;
		}
	}

	/**
	 * WAF を通って Worker に届いた分の応答と接続元を Workers Observability から取る。
	 * notFound は業者別の表の「すり抜け」(404) に使う
	 * (Free プランの zone の HTTP 集計には AS の項目が無い)。
	 * token に Observability の読み取りが要る。取れなくても通知は止めない (null)。
	 */
	private async fetchPassed(startTime: Date, endTime: Date): Promise<{ summary: PassedSummary; notFound: NetworkRow[] } | null> {
		try {
			const accountId = (this.env as unknown as { CLOUDFLARE_ACCOUNT_ID: string }).CLOUDFLARE_ACCOUNT_ID;
			const apiToken = await readApiToken(this.env);
			const run = async (kind: 'all' | 'paths' | 'tests') => {
				const response = await fetch(
					`https://api.cloudflare.com/client/v4/accounts/${accountId}/workers/observability/telemetry/query`,
					{
						method: 'POST',
						headers: { 'Authorization': `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
						body: JSON.stringify(passedQuery(startTime, endTime, kind)),
						signal: AbortSignal.timeout(30000),
					},
				);
				if (!response.ok) throw new Error(`Observability API error: ${response.status}`);
				return parsePassed(await response.json());
			};
			const [rows, okPathRows, testRows] = await Promise.all([run('all'), run('paths'), run('tests')]);
			return { summary: summarizePassed(rows, okPathRows, testRows), notFound: rows.filter((r) => r.status === 404) };
		} catch (error) {
			console.error('Failed to fetch networks from Workers Observability:', error);
			return null;
		}
	}

	private async fetchSecurityReport(startTime: Date, endTime: Date): Promise<{ events: SecurityEvent[]; stats: EventStats }> {
		const zoneIds = this.env.CLOUDFLARE_ZONE_IDS
			.split(',')
			.map((s) => s.trim())
			.filter(Boolean);

		const apiToken = await readApiToken(this.env);
		const zoneTagsLiteral = JSON.stringify(zoneIds);
		const range = `datetime_geq: "${startTime.toISOString()}"
							datetime_leq: "${endTime.toISOString()}"`;
		const actionsLiteral = JSON.stringify(ACTIONS);
		// 別枠 (海外拒否・スキャン業者の網) は件数が多くなり得るので、明細・集計とも別 alias で取る
		// (同じ limit を分け合うと、ほかの攻撃の明細が押し出される)。
		const geoLike = `description_like: "${GEO_RULE_PREFIX}%"`;
		const hostingLike = `description_like: "${HOSTING_RULE_PREFIX}%"`;
		const notSeparate = `AND: [{ description_notlike: "${GEO_RULE_PREFIX}%" }, { description_notlike: "${HOSTING_RULE_PREFIX}%" }]`;
		const detailFields = `
						rayName
						datetime
						action
						clientIP
						clientCountryName
						clientRequestHTTPMethodName
						clientRequestHTTPHost
						clientRequestPath
						userAgent
						ruleId
						description`;
		const rowFields = `
						clientRequestHTTPHost
						clientCountryName
						description
						clientAsn
						clientASNDescription
						sampleInterval`;
		const actionCounts = ACTIONS.map((a) => `
					count_${a}: firewallEventsAdaptiveByTimeGroups(
						filter: { ${range} action: "${a}" }
						limit: 1
					) { count }`).join('');

		const query = `query {
			viewer {
				zones(filter: { zoneTag_in: ${zoneTagsLiteral} }) {
					firewallEventsAdaptive(
						filter: { ${range} action_in: ${actionsLiteral} ${notSeparate} }
						limit: ${DETAIL_LIMIT_PER_ZONE}
						orderBy: [datetime_DESC]
					) {${detailFields}
					}
					geoEvents: firewallEventsAdaptive(
						filter: { ${range} action_in: ${actionsLiteral} ${geoLike} }
						limit: ${DETAIL_LIMIT_PER_ZONE}
						orderBy: [datetime_DESC]
					) {${detailFields}
					}
					hostingEvents: firewallEventsAdaptive(
						filter: { ${range} action_in: ${actionsLiteral} ${hostingLike} }
						limit: ${DETAIL_LIMIT_PER_ZONE}
						orderBy: [datetime_DESC]
					) {${detailFields}
					}
					hostRows: firewallEventsAdaptive(
						filter: { ${range} action_in: ${actionsLiteral} ${notSeparate} }
						limit: ${HOST_ROWS_LIMIT_PER_ZONE}
					) {${rowFields}
					}
					geoRows: firewallEventsAdaptive(
						filter: { ${range} action_in: ${actionsLiteral} ${geoLike} }
						limit: ${HOST_ROWS_LIMIT_PER_ZONE}
					) {${rowFields}
					}
					hostingRows: firewallEventsAdaptive(
						filter: { ${range} action_in: ${actionsLiteral} ${hostingLike} }
						limit: ${HOST_ROWS_LIMIT_PER_ZONE}
					) {${rowFields}
					}
					count_geo: firewallEventsAdaptiveByTimeGroups(
						filter: { ${range} action_in: ${actionsLiteral} ${geoLike} }
						limit: 1
					) { count }
					count_hosting: firewallEventsAdaptiveByTimeGroups(
						filter: { ${range} action_in: ${actionsLiteral} ${hostingLike} }
						limit: 1
					) { count }${actionCounts}
				}
			}
		}`;

		const response = await fetch('https://api.cloudflare.com/client/v4/graphql', {
			method: 'POST',
			headers: {
				'Authorization': `Bearer ${apiToken}`,
				'Content-Type': 'application/json',
			},
			body: JSON.stringify({ query }),
		});

		if (!response.ok) {
			throw new Error(`Cloudflare GraphQL API error: ${response.status}`);
		}

		const data = await response.json() as any;

		if (data.errors?.length > 0) {
			throw new Error(`GraphQL error: ${data.errors[0].message}`);
		}

		const zones: any[] = data.data?.viewer?.zones ?? [];

		const byAction: Record<string, number> = {};
		const hostTotals = new Map<string, number>();
		const geo: EventStats['geo'] = { total: 0, rows: [] };
		const hosting: EventStats['hosting'] = { total: 0, rows: [] };
		const ruleTotals = new Map<string, number>();
		const blockedNetworks: NetworkRow[] = [];
		let hostRowsTruncated = false;
		for (const zone of zones) {
			for (const a of ACTIONS) {
				const n = zone[`count_${a}`]?.[0]?.count ?? 0;
				if (n > 0) byAction[a] = (byAction[a] ?? 0) + n;
			}
			const rows: any[] = zone.hostRows ?? [];
			const geoRows: any[] = zone.geoRows ?? [];
			const hostingRows: any[] = zone.hostingRows ?? [];
			geo.total += zone.count_geo?.[0]?.count ?? 0;
			hosting.total += zone.count_hosting?.[0]?.count ?? 0;
			for (const r of [...rows, ...geoRows, ...hostingRows]) {
				const rule = r.description || 'Unknown';
				ruleTotals.set(rule, (ruleTotals.get(rule) ?? 0) + (r.sampleInterval || 1));
				blockedNetworks.push({
					asn: Number(r.clientAsn),
					name: r.clientASNDescription || '',
					country: r.clientCountryName,
					count: r.sampleInterval || 1,
				});
			}
			const toSeparateRow = (r: any): GeoRow => ({ host: r.clientRequestHTTPHost, country: r.clientCountryName, count: r.sampleInterval || 1 });
			geo.rows.push(...geoRows.map(toSeparateRow));
			hosting.rows.push(...hostingRows.map(toSeparateRow));
			if (Math.max(rows.length, geoRows.length, hostingRows.length) >= HOST_ROWS_LIMIT_PER_ZONE) hostRowsTruncated = true;
			for (const r of rows) {
				const host = r.clientRequestHTTPHost;
				hostTotals.set(host, (hostTotals.get(host) ?? 0) + (r.sampleInterval || 1));
			}
		}
		const stats: EventStats = {
			start: startTime.toISOString(),
			end: endTime.toISOString(),
			total: Object.values(byAction).reduce((sum, n) => sum + n, 0),
			byAction,
			hostCounts: Array.from(hostTotals, ([host, count]) => ({ host, count })),
			geo,
			hosting,
			ruleRows: Array.from(ruleTotals, ([rule, count]) => ({ rule, count })),
			blockedNetworks,
			hostRowsTruncated,
		};

		const events: SecurityEvent[] = zones
			.flatMap((zone: any) => [...(zone.firewallEventsAdaptive ?? []), ...(zone.geoEvents ?? []), ...(zone.hostingEvents ?? [])])
			.map((event: any) => ({
				id: event.rayName,
				timestamp: event.datetime,
				action: event.action,
				clientIP: event.clientIP,
				country: event.clientCountryName,
				method: event.clientRequestHTTPMethodName,
				host: event.clientRequestHTTPHost,
				uri: event.clientRequestPath,
				userAgent: event.userAgent || '',
				ruleId: event.ruleId || '',
				ruleName: event.description || 'Unknown',
			}))
			// zone をまたいで新しい順に並べ直す (flatMap だと zone ごとの塊になる)
			.sort((a: SecurityEvent, b: SecurityEvent) => b.timestamp.localeCompare(a.timestamp));

		return { events, stats };
	}

	async sendNotifications(event: SecurityEvent): Promise<void> {
		const endpoints = await this.getEndpoints();
		const activeEndpoints = endpoints.filter(ep => ep.enabled);

		await this.sendToEndpointsBatch(activeEndpoints, [event]);
	}

	async sendNotificationsBatch(events: SecurityEvent[], stats: EventStats = statsFromEvents(events)): Promise<void> {
		if (events.length === 0) return;

		// Email は endpoint 登録に依存せず常に送る (NOTIFY_EMAIL_TO 宛)
		await this.sendEmailBatch(events, stats).catch(err =>
			console.error('Failed to send email batch:', err)
		);

		const endpoints = await this.getEndpoints();
		const activeEndpoints = endpoints.filter(ep => ep.enabled);
		await this.sendToEndpointsBatch(activeEndpoints, events, stats);
	}

	private async sendToEndpointsBatch(
		endpoints: NotificationEndpoint[],
		events: SecurityEvent[],
		stats: EventStats = statsFromEvents(events),
	): Promise<void> {
		if (events.length === 0) return;

		// Send to each endpoint with all events in a single notification
		// (email は sendNotificationsBatch で env vars 宛に常時送信されるため、
		// endpoint type 'email' は no-op として無視する)
		const promises = endpoints.map(endpoint => {
			switch (endpoint.type) {
				case 'webhook':
					return this.sendWebhookBatch(endpoint.url!, events, stats).catch(err =>
						console.error(`Failed to send batch to webhook ${endpoint.name}:`, err)
					);
				case 'slack':
					return this.sendSlackBatch(endpoint.url!, events, stats).catch(err =>
						console.error(`Failed to send batch to Slack ${endpoint.name}:`, err)
					);
				case 'email':
					return Promise.resolve();
			}
		});

		await Promise.all(promises);
	}

	// 個別送信用メソッド（現在は未使用、バッチ送信を推奨）
	// private async sendToEndpoint(endpoint: NotificationEndpoint, event: SecurityEvent): Promise<void> {
	// 	switch (endpoint.type) {
	// 		case 'webhook':
	// 			await this.sendWebhook(endpoint.url!, event);
	// 			break;
	// 		case 'slack':
	// 			await this.sendSlack(endpoint.url!, event);
	// 			break;
	// 		case 'email':
	// 			// Email implementation would go here
	// 			console.log(`Email notification to ${endpoint.email} for event ${event.id}`);
	// 			break;
	// 	}
	// }

	// private async sendWebhook(url: string, event: SecurityEvent): Promise<void> {
	// 	const response = await fetch(url, {
	// 		method: 'POST',
	// 		headers: { 'Content-Type': 'application/json' },
	// 		body: JSON.stringify({
	// 			type: 'cloudflare_security_event',
	// 			event: event,
	// 			timestamp: new Date().toISOString()
	// 		})
	// 	});

	// 	if (!response.ok) {
	// 		throw new Error(`Webhook failed: ${response.status}`);
	// 	}
	// }

	private async sendWebhookBatch(url: string, events: SecurityEvent[], stats: EventStats): Promise<void> {
		const summary = this.classify(stats);
		const response = await fetch(url, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify({
				type: 'cloudflare_security_events_batch',
				events: events,
				count: stats.total,
				byAction: stats.byAction,
				geoBlocked: summarizeGeo(stats.geo.total, stats.geo.rows),
				hostingBlocked: summarizeGeo(stats.hosting.total, stats.hosting.rows),
				rules: summarizeRules(stats.ruleRows),
				networks: summarizeNetworks(stats.passedNetworks ?? null, stats.blockedNetworks ?? []),
				passed: stats.passed ?? null,
				verdicts: stats.verdicts ?? null,
				range: { start: stats.start, end: stats.end },
				classification: {
					actionable: summary.actionableCount,
					categories: summary.buckets,
					hostRowsTruncated: stats.hostRowsTruncated,
					source: stats.access ? 'access-api' : 'patterns',
				},
				timestamp: new Date().toISOString()
			})
		});

		if (!response.ok) {
			throw new Error(`Webhook batch failed: ${response.status}`);
		}
	}

	private async sendSlackBatch(url: string, allEvents: SecurityEvent[], stats: EventStats): Promise<void> {
		const { events } = splitEvents(allEvents);
		const geo = summarizeGeo(stats.geo.total, stats.geo.rows);
		const hosting = summarizeGeo(stats.hosting.total, stats.hosting.rows);
		const headline = `🚨 ${totalText(stats.total, hosting.total, geo.total)}`;
		const otherTotal = stats.total - hosting.total - geo.total;
		const summaryText = actionSummaryText(stats.byAction);
		const summary = this.classify(stats);

		const blocks: any[] = [
			{
				type: 'header',
				text: {
					type: 'plain_text',
					text: headline
				}
			},
			{
				type: 'section',
				text: {
					type: 'mrkdwn',
					text: `*Summary:* ${summaryText}\n*Time Range (JST):* ${formatJst(stats.start)} - ${formatJst(stats.end)}`
				}
			},
			{
				type: 'section',
				text: {
					type: 'mrkdwn',
					text: `*🛡 守るか決める host:*\n${renderProtectLines(hostsToProtect(summary, stats.auth)).map((l) => `• ${l}`).join('\n')}`.slice(0, 3000)
				}
			},
			{
				type: 'section',
				text: {
					type: 'mrkdwn',
					text: `*CF Access 分類:*\n${renderClassificationMrkdwn(summary)}${stats.access === null ? `\n${ACCESS_FALLBACK_NOTE}` : ''}`
				}
			},
			{
				type: 'section',
				text: {
					type: 'mrkdwn',
					text: `*遮断ルール別:*\n${renderRuleLines(summarizeRules(stats.ruleRows)).map((l) => `• ${l}`).join('\n')}`.slice(0, 3000)
				}
			}
		];
		for (const [title, part] of [['🌏 海外からのアクセス拒否', geo], ['🕸 スキャン業者の網ごと遮断', hosting]] as const) {
			if (part.total === 0) continue;
			blocks.push({
				type: 'section',
				text: {
					type: 'mrkdwn',
					text: `*${title}:*\n${renderGeoLines(part).map((l) => `• ${l}`).join('\n')}`.slice(0, 3000)
				}
			});
		}

		if (stats.verdicts) {
			const lines = stats.verdicts.attention.map((p) => `• ${p.host} ← ${p.name}: ${p.okPaths.slice(0, 5).map((o) => `${o.path} (${o.count})`).join(', ')}`);
			blocks.push({
				type: 'section',
				text: { type: 'mrkdwn', text: `*🚪 WAF を通って中身を返した応答:*\n${lines.length > 0 ? `🔴 確認が要る\n${lines.join('\n')}` : '✅ 問題なし'}`.slice(0, 3000) }
			});
		}

		for (const { title, lines } of settledSections(hostsToProtect(summary, stats.auth))) {
			blocks.push({
				type: 'section',
				text: { type: 'mrkdwn', text: `*${title} (対応不要):*\n${lines.map((l) => `• ${l}`).join('\n')}`.slice(0, 3000) }
			});
		}

		// Add details for first 5 events
		const displayEvents = events.slice(0, 5);
		displayEvents.forEach((event, index) => {
			blocks.push({
				type: 'divider'
			});
			blocks.push({
				type: 'section',
				text: {
					type: 'mrkdwn',
					text: `*Event ${index + 1}:* ${event.action} from ${event.clientIP} (${event.country})`
				},
				fields: [
					{ type: 'mrkdwn', text: `*Host:* ${event.host}` },
					{ type: 'mrkdwn', text: `*URI:* ${event.uri}` },
					{ type: 'mrkdwn', text: `*Rule:* ${event.ruleName}` },
					{ type: 'mrkdwn', text: `*Time (JST):* ${formatJst(event.timestamp)}` }
				]
			});
		});

		if (otherTotal > displayEvents.length) {
			blocks.push({
				type: 'context',
				elements: [
					{
						type: 'mrkdwn',
						text: `... and ${otherTotal - displayEvents.length} more events`
					}
				]
			});
		}

		const message = {
			text: headline,
			blocks: blocks
		};

		const response = await fetch(url, {
			method: 'POST',
			headers: { 'Content-Type': 'application/json' },
			body: JSON.stringify(message)
		});

		if (!response.ok) {
			throw new Error(`Slack webhook batch failed: ${response.status}`);
		}
	}

	private async sendEmailBatch(allEvents: SecurityEvent[], stats: EventStats): Promise<void> {
		const { events, geoEvents, hostingEvents } = splitEvents(allEvents);
		const geo = summarizeGeo(stats.geo.total, stats.geo.rows);
		const hosting = summarizeGeo(stats.hosting.total, stats.hosting.rows);
		const summaryText = actionSummaryText(stats.byAction);
		const summary = this.classify(stats);
		const protect = hostsToProtect(summary, stats.auth);
		const totals = totalText(stats.total, hosting.total, geo.total);
		const subject = `[CF Security]${classificationSubjectSuffix(protect)}${verdictSubjectSuffix(stats.verdicts)} ${totals}`;

		const geoHtml = geo.total > 0
			? `<h2>🌏 海外からのアクセス拒否: ${geo.total} 件</h2>
<p>国外からの閲覧を止めるルールで拒否した分です。総数 ${stats.total} 件のうちの ${geo.total} 件です。</p>
<ul>${renderGeoLines(geo).map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
${renderEventTable(geoEvents, geo.total)}`
			: '';
		const hostingHtml = hosting.total > 0
			? `<h2>🕸 スキャン業者の網ごと遮断: ${hosting.total} 件</h2>
<p>偵察の多い業者を網ごと止めるルールで遮断した分です。総数 ${stats.total} 件のうちの ${hosting.total} 件です。</p>
<ul>${renderGeoLines(hosting).map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
${renderEventTable(hostingEvents, hosting.total)}`
			: '';
		const settledHtml = settledSections(protect).map((s) => `<h2>${s.title}</h2>
<p>${s.note}</p>
<ul>${s.lines.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>`).join('\n');
		const truncatedNote = stats.hostRowsTruncated
			? `<p>※ host 別の内訳は 1 zone あたり ${HOST_ROWS_LIMIT_PER_ZONE} 行までで数えたため、分類とルール別の合計は全件より少ない可能性があります。</p>`
			: '';

		const networksHtml = stats.blockedNetworks
			? renderNetworksHtml(
				summarizeNetworks(stats.passedNetworks ?? null, stats.blockedNetworks),
				Array.isArray(stats.passedNetworks),
				escapeHtml,
			)
			: '';

		const html = `<!DOCTYPE html>
<html><body style="font-family: sans-serif;">
<h2>🛡 守るか決める host</h2>
<ul>${renderProtectLines(protect).map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
${stats.access === null ? `<p>${ACCESS_FALLBACK_NOTE}</p>` : ''}
${stats.passed === undefined ? '' : renderPassedHtml(stats.passed, stats.verdicts, escapeHtml)}
<h2>🚨 ${totals}</h2>
<p><b>Summary:</b> ${escapeHtml(summaryText)}</p>
<p><b>Time range (JST):</b> ${escapeHtml(formatJst(stats.start))} - ${escapeHtml(formatJst(stats.end))}</p>
<h3>遮断ルール別の件数</h3>
<ul>${renderRuleLines(summarizeRules(stats.ruleRows)).map((l) => `<li>${escapeHtml(l)}</li>`).join('')}</ul>
<p>足すと総数になります。1 回のアクセスは、最初に当たったルールだけに数えます。</p>
${networksHtml}
${truncatedNote}
<h3>スキャン業者の網・海外拒否を除いた分の明細</h3>
${renderEventTable(events, stats.total - hosting.total - geo.total)}
${geoHtml}
${hostingHtml}
${settledHtml}
${stats.passed ? renderSettledPassedHtml(stats.passed, stats.verdicts, escapeHtml) : ''}
${renderClassificationHtml(summary, escapeHtml)}
</body></html>`;

		const { EmailMessage } = await import("cloudflare:email");
		const { createMimeMessage } = await import("mimetext");

		const from = this.env.NOTIFY_EMAIL_FROM;
		const to = this.env.NOTIFY_EMAIL_TO;

		const msg = createMimeMessage();
		msg.setSender({ name: "CF Security Notifier", addr: from });
		msg.setRecipient(to);
		msg.setSubject(subject);
		msg.addMessage({ contentType: "text/html", data: html });

		const emailMessage = new EmailMessage(from, to, msg.asRaw());
		await this.env.EMAIL.send(emailMessage);
	}

	// 個別送信用メソッド（現在は未使用、バッチ送信を推奨）
	// private async sendSlack(url: string, event: SecurityEvent): Promise<void> {
	// 	const message = {
	// 		text: `🚨 Security Alert: ${event.action.toUpperCase()}`,
	// 		blocks: [
	// 			{
	// 				type: 'section',
	// 				text: {
	// 					type: 'mrkdwn',
	// 					text: `*Security Event Detected*\n*Action:* ${event.action}\n*Time:* ${new Date(event.timestamp).toLocaleString()}`
	// 				}
	// 			},
	// 			{
	// 				type: 'section',
	// 				fields: [
	// 					{ type: 'mrkdwn', text: `*Client IP:*\n${event.clientIP}` },
	// 					{ type: 'mrkdwn', text: `*Country:*\n${event.country}` },
	// 					{ type: 'mrkdwn', text: `*Method:*\n${event.method}` },
	// 					{ type: 'mrkdwn', text: `*Host:*\n${event.host}` },
	// 					{ type: 'mrkdwn', text: `*URI:*\n${event.uri}` },
	// 					{ type: 'mrkdwn', text: `*Rule:*\n${event.ruleName}` },
	// 				]
	// 			},
	// 			{
	// 				type: 'context',
	// 				elements: [
	// 					{
	// 						type: 'mrkdwn',
	// 						text: `Ray ID: ${event.id} | User Agent: ${event.userAgent.substring(0, 50)}...`
	// 					}
	// 				]
	// 			}
	// 		]
	// 	};

	// 	const response = await fetch(url, {
	// 		method: 'POST',
	// 		headers: { 'Content-Type': 'application/json' },
	// 		body: JSON.stringify(message)
	// 	});

	// 	if (!response.ok) {
	// 		throw new Error(`Slack webhook failed: ${response.status}`);
	// 	}
	// }
}


export default class SecurityNotificationWorker extends WorkerEntrypoint<Env> {
	// RPC経由で呼び出し可能なメソッド
	async checkSecurityEvents(): Promise<{ success: boolean; message: string }> {
		const notificationManager = this.env.NOTIFICATION_MANAGER.get(
			this.env.NOTIFICATION_MANAGER.idFromName("global")
		);
		await notificationManager.checkAndNotifySecurityEvents();
		return { success: true, message: 'Security events checked via RPC' };
	}

	async getEndpointsList(): Promise<NotificationEndpoint[]> {
		const notificationManager = this.env.NOTIFICATION_MANAGER.get(
			this.env.NOTIFICATION_MANAGER.idFromName("global")
		);
		return await notificationManager.getEndpoints();
	}

	// エンドポイントを追加
	async addEndpoint(endpoint: Omit<NotificationEndpoint, 'id' | 'createdAt'>): Promise<NotificationEndpoint> {
		const notificationManager = this.env.NOTIFICATION_MANAGER.get(
			this.env.NOTIFICATION_MANAGER.idFromName("global")
		);
		const newEndpoint: NotificationEndpoint = {
			...endpoint,
			id: crypto.randomUUID(),
			createdAt: new Date().toISOString()
		};
		await notificationManager.addEndpoint(newEndpoint);
		return newEndpoint;
	}

	// エンドポイントを削除
	async removeEndpoint(id: string): Promise<{ success: boolean }> {
		const notificationManager = this.env.NOTIFICATION_MANAGER.get(
			this.env.NOTIFICATION_MANAGER.idFromName("global")
		);
		await notificationManager.removeEndpoint(id);
		return { success: true };
	}

	// エンドポイントの有効/無効を切り替え
	async toggleEndpoint(id: string, enabled: boolean): Promise<{ success: boolean }> {
		const notificationManager = this.env.NOTIFICATION_MANAGER.get(
			this.env.NOTIFICATION_MANAGER.idFromName("global")
		);
		await notificationManager.toggleEndpoint(id, enabled);
		return { success: true };
	}

	// 特定のセキュリティイベントを通知（テスト用）
	async sendTestNotification(event: SecurityEvent): Promise<{ success: boolean; notifiedEndpoints: number }> {
		const notificationManager = this.env.NOTIFICATION_MANAGER.get(
			this.env.NOTIFICATION_MANAGER.idFromName("global")
		);
		await notificationManager.sendNotifications(event);
		const endpoints = await notificationManager.getEndpoints();
		const activeEndpoints = endpoints.filter(ep => ep.enabled);
		return { success: true, notifiedEndpoints: activeEndpoints.length };
	}

	// セキュリティイベントの履歴を取得（KVから）
	async getProcessedEvents(limit: number = 100): Promise<Array<{ key: string; event: SecurityEvent }>> {
		const list = await this.env.PROCESSED_EVENTS.list({ limit });
		const events = await Promise.all(
			list.keys.map(async (key) => {
				const eventData = await this.env.PROCESSED_EVENTS.get(key.name);
				return eventData ? { key: key.name, event: JSON.parse(eventData) as SecurityEvent } : null;
			})
		);
		return events.filter((e): e is { key: string; event: SecurityEvent } => e !== null);
	}

	async fetch(request: Request): Promise<Response> {
		const env = this.env;
		const ctx = this.ctx;
		const url = new URL(request.url);
		const notificationManager = env.NOTIFICATION_MANAGER.get(env.NOTIFICATION_MANAGER.idFromName("global"));

		// API endpoints for managing notification endpoints
		if (url.pathname === '/api/endpoints' && request.method === 'GET') {
			const endpoints = await notificationManager.getEndpoints();
			return Response.json({ endpoints });
		}

		if (url.pathname === '/api/endpoints' && request.method === 'POST') {
			const endpoint: NotificationEndpoint = await request.json();
			endpoint.id = crypto.randomUUID();
			endpoint.createdAt = new Date().toISOString();
			await notificationManager.addEndpoint(endpoint);
			return Response.json({ success: true, endpoint });
		}

		if (url.pathname.startsWith('/api/endpoints/') && request.method === 'DELETE') {
			const id = url.pathname.split('/').pop()!;
			await notificationManager.removeEndpoint(id);
			return Response.json({ success: true });
		}

		if (url.pathname.startsWith('/api/endpoints/') && url.pathname.endsWith('/toggle') && request.method === 'POST') {
			const id = url.pathname.split('/')[3];
			const body = await request.json() as { enabled: boolean };
			await notificationManager.toggleEndpoint(id, body.enabled);
			return Response.json({ success: true });
		}

		// Manual trigger for checking security events.
		// `?force=1` (or `?force=true`) で dedupe / 閾値を無視して直近 24h を再送 (テスト用)。
		if (url.pathname === '/api/check-events' && request.method === 'POST') {
			const forceParam = url.searchParams.get('force');
			const force = forceParam === '1' || forceParam === 'true';
			await notificationManager.checkAndNotifySecurityEvents(force);
			return Response.json({ success: true, message: 'Security events checked', force });
		}

		return new Response('Security Notification API', { status: 200 });
	}

	async scheduled(controller: ScheduledController): Promise<void> {
		const env = this.env;
		const notificationManager = env.NOTIFICATION_MANAGER.get(env.NOTIFICATION_MANAGER.idFromName("global"));
		await notificationManager.checkAndNotifySecurityEvents();
	}
}

/** メールの明細表 (新しい順に 20 件まで)。載せきれない分は件数だけ書く。 */
function renderEventTable(events: SecurityEvent[], total: number): string {
	const shown = events.slice(0, 20);
	if (shown.length === 0) return '<p>新しい明細はありません。</p>';
	const rows = shown.map(e => `
			<tr>
				<td>${escapeHtml(formatJst(e.timestamp))}</td>
				<td>${escapeHtml(e.action)}</td>
				<td>${escapeHtml(e.clientIP)}</td>
				<td>${escapeHtml(e.country)}</td>
				<td>${escapeHtml(e.method)}</td>
				<td>${escapeHtml(e.host)}${escapeHtml(e.uri)}</td>
				<td>${escapeHtml(e.ruleName)}</td>
			</tr>
		`).join('');
	const moreNote = total > shown.length
		? `<p>... and ${total - shown.length} more events (明細は新しい順に ${shown.length} 件を表示)</p>`
		: '';
	return `<table border="1" cellpadding="4" cellspacing="0" style="border-collapse: collapse;">
	<thead><tr><th>Time (JST)</th><th>Action</th><th>Client IP</th><th>Country</th><th>Method</th><th>Host/URI</th><th>Rule</th></tr></thead>
	<tbody>${rows}</tbody>
</table>
${moreNote}`;
}

function escapeHtml(s: string): string {
	return s
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

// Workers default to UTC, so explicitly pin display to JST.
function formatJst(iso: string): string {
	return new Date(iso).toLocaleString('ja-JP', {
		timeZone: 'Asia/Tokyo',
		year: 'numeric',
		month: '2-digit',
		day: '2-digit',
		hour: '2-digit',
		minute: '2-digit',
		second: '2-digit',
		hour12: false,
	});
}
