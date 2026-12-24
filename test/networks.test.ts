import { describe, it, expect, beforeAll, vi } from 'vitest';
import {
	summarizeNetworks, parsePassedNetworks, passedNetworksQuery, renderNetworksHtml, NETWORKS_FALLBACK_NOTE, type NetworkRow,
} from '../src/networks';
import { testEnv, setupTestEnvironment, createTestEndpoint } from './helpers/test-helpers';

const row = (asn: number, name: string, country: string, count: number): NetworkRow => ({ asn, name, country, count });
const aggregate = (asn: number, org: string, country: string, value: number) => ({
	value,
	groups: [
		{ key: '$workers.event.request.cf.asn', value: asn },
		{ key: '$workers.event.request.cf.asOrganization', value: org },
		{ key: '$workers.event.request.cf.country', value: country },
	],
});
const telemetry = (...aggregates: unknown[]) => ({ success: true, result: { calculations: [{ aggregates }] } });
const escape = (s: string) => s.replace(/</g, '&lt;');

describe('networks', () => {
	it('merges countries per AS, drops JP, and puts the most passed first', () => {
		const s = summarizeNetworks(
			[row(396982, 'Google LLC', 'US', 5), row(396982, 'Google LLC', 'FI', 4), row(4713, 'DOCOMO', 'JP', 99), row(64500, 'NewHost', 'NL', 20)],
			[row(48090, 'TECHOFF', 'NL', 100), row(64500, 'NewHost', 'NL', 1), row(0, '', 'US', 7), row(64501, 'Small', 'US', 1)],
		);
		expect(s.map((n) => [n.asn, n.countries.join(), n.passed, n.blocked, n.note])).toEqual([
			[64500, 'NL', 20, 1, ''],
			[396982, 'US,FI', 9, 0, '共用クラウド (網ごとは不可)'],
			[48090, 'NL', 0, 100, '網ごと遮断中'],
			[64501, 'US', 0, 1, ''],
		]);
	});

	it('renders the table, escapes names, and caps the rows', () => {
		const many = Array.from({ length: 17 }, (_, i) => row(64500 + i, i === 0 ? '<b>x' : `n${i}`, 'US', 20 - i));
		const html = renderNetworksHtml(summarizeNetworks(many, []), true, escape);
		expect(html).toContain('&lt;b>x');
		expect(html).toContain('ほか 2 業者');
		expect(html).not.toContain(NETWORKS_FALLBACK_NOTE);
	});

	it('shows "-" and the note when the Worker logs are unavailable', () => {
		const html = renderNetworksHtml(summarizeNetworks(null, [row(1, 'a', 'US', 2)]), false, escape);
		expect(html).toContain(NETWORKS_FALLBACK_NOTE);
		expect(html).toContain('>-</td>');
		expect(html).not.toContain('ほか');
	});

	it('reads telemetry aggregates and rejects other shapes', () => {
		expect(parsePassedNetworks(telemetry(aggregate(1, 'a', 'US', 3), { value: 2 }))).toEqual([row(1, 'a', 'US', 3), row(0, '', '', 2)]);
		expect(() => parsePassedNetworks({ success: false })).toThrow();
		const q = passedNetworksQuery(new Date(1000), new Date(2000)) as any;
		expect(q.timeframe).toEqual({ from: 1000, to: 2000 });
	});
});

describe('networks in the daily report', () => {
	beforeAll(() => setupTestEnvironment());

	async function run(name: string, telemetryResponse: () => Response) {
		const stub = testEnv.NOTIFICATION_MANAGER.get(testEnv.NOTIFICATION_MANAGER.idFromName(name));
		await stub.addEndpoint(createTestEndpoint({ id: name, type: 'webhook', url: `https://hook.example/${name}` }));
		const calls: { url: string; body: any }[] = [];
		(global.fetch as any) = vi.fn(async (url: string, init?: RequestInit) => {
			calls.push({ url, body: init?.body ? JSON.parse(init.body as string) : undefined });
			if (url.includes('/telemetry/query')) return telemetryResponse();
			return Response.json({ data: { viewer: { zones: [{
				firewallEventsAdaptive: [{ rayName: name, datetime: '2026-12-25T00:00:00Z', action: 'block' }],
				hostRows: [{ clientRequestHTTPHost: 'a.ippoan.org', clientCountryName: 'NL', description: 'x', clientAsn: '48090', clientASNDescription: 'TECHOFF', sampleInterval: 3 }],
				geoRows: [{ clientRequestHTTPHost: 'b.ippoan.org', clientCountryName: 'NL', description: 'Block non-JP', clientAsn: '48090', clientASNDescription: 'TECHOFF' }],
			}] } } });
		});
		await stub.checkAndNotifySecurityEvents(true);
		return calls.find((c) => c.url.endsWith(`/${name}`))!.body.networks;
	}

	it('combines passed and blocked counts', async () => {
		const networks = await run('net-ok', () => Response.json(telemetry(aggregate(48090, 'TECHOFF SRV LIMITED', 'NL', 9))));
		expect(networks).toHaveLength(1);
		expect(networks[0]).toMatchObject({ asn: 48090, passed: 9, blocked: 4, note: '網ごと遮断中' });
	});

	it('still notifies when the token cannot read the logs', async () => {
		const networks = await run('net-denied', () => new Response('{}', { status: 403 }));
		expect(networks[0]).toMatchObject({ asn: 48090, passed: null, blocked: 4 });
	});
});
