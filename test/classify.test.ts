import { describe, it, expect } from 'vitest';
import {
	matchHostPattern,
	classifyHost,
	parseClassifyConfig,
	parseMinEvents,
	summarize,
	summarizeCounts,
	totalText,
	classificationSubjectSuffix,
	renderProtectLines,
	hostsToProtect,
	settledSections,
	renderClassificationLines,
	renderClassificationMrkdwn,
	renderClassificationHtml,
	DEFAULT_CLASSIFY_CONFIG,
	type ClassifyConfig,
} from '../src/classify';

describe('matchHostPattern', () => {
	it('matches a leading wildcard', () => {
		expect(matchHostPattern('alc-staging.ippoan.org', '*-staging.ippoan.org')).toBe(true);
	});
	it('matches a substring wildcard', () => {
		expect(matchHostPattern('foo-staging-bar.example', '*staging*')).toBe(true);
	});
	it('treats dots literally (no false wildcard match)', () => {
		// `.` must not act as regex "any char": `aXippoan.org` must NOT match `*.ippoan.org`
		expect(matchHostPattern('aXippoanXorg', '*.ippoan.org')).toBe(false);
		expect(matchHostPattern('a.ippoan.org', '*.ippoan.org')).toBe(true);
	});
	it('is case-insensitive', () => {
		expect(matchHostPattern('ALC-STAGING.IPPOAN.ORG', '*-staging.ippoan.org')).toBe(true);
	});
	it('matches an exact pattern and rejects non-matches', () => {
		expect(matchHostPattern('exact.example.com', 'exact.example.com')).toBe(true);
		expect(matchHostPattern('other.example.com', 'exact.example.com')).toBe(false);
	});
});

describe('classifyHost', () => {
	it('classifies gated hosts (highest precedence)', () => {
		// staging matches gated, candidate(*staging*) and public(*.ippoan.org) too — gated wins
		expect(classifyHost('alc-staging.ippoan.org')).toBe('gated');
	});
	it('classifies access-candidate (dev/staging-like, not gated)', () => {
		expect(classifyHost('foo-staging.example.com')).toBe('access-candidate');
		expect(classifyHost('admin.example.com')).toBe('access-candidate');
	});
	it('classifies public production hosts', () => {
		expect(classifyHost('alc.ippoan.org')).toBe('public');
		expect(classifyHost('rust-ichiban.mtamaramu.com')).toBe('public');
	});
	it('classifies unknown hosts', () => {
		expect(classifyHost('scanner.evil.ru')).toBe('unknown');
	});
	it('honours a custom config', () => {
		const cfg: ClassifyConfig = { gated: ['gated.x'], candidate: ['cand.x'], public: ['pub.x'] };
		expect(classifyHost('gated.x', cfg)).toBe('gated');
		expect(classifyHost('cand.x', cfg)).toBe('access-candidate');
		expect(classifyHost('pub.x', cfg)).toBe('public');
		expect(classifyHost('nope.x', cfg)).toBe('unknown');
	});
});

describe('parseClassifyConfig', () => {
	it('falls back to defaults when env is empty', () => {
		expect(parseClassifyConfig({})).toEqual(DEFAULT_CLASSIFY_CONFIG);
	});
	it('overrides from comma-separated env vars', () => {
		const cfg = parseClassifyConfig({
			ACCESS_GATED_PATTERNS: 'a.com, b.com',
			ACCESS_CANDIDATE_PATTERNS: '*stg*',
			ACCESS_PUBLIC_PATTERNS: '*.pub.com',
		});
		expect(cfg.gated).toEqual(['a.com', 'b.com']);
		expect(cfg.candidate).toEqual(['*stg*']);
		expect(cfg.public).toEqual(['*.pub.com']);
	});
	it('treats whitespace-only env as unset (falls back)', () => {
		const cfg = parseClassifyConfig({ ACCESS_GATED_PATTERNS: '  ,  ' });
		expect(cfg.gated).toEqual(DEFAULT_CLASSIFY_CONFIG.gated);
	});
});

describe('parseMinEvents', () => {
	it('defaults to 1 when unset', () => {
		expect(parseMinEvents({})).toBe(1);
	});
	it('parses a positive integer', () => {
		expect(parseMinEvents({ NOTIFY_MIN_EVENTS: '5' })).toBe(5);
	});
	it('falls back to 1 for non-numeric values', () => {
		expect(parseMinEvents({ NOTIFY_MIN_EVENTS: 'abc' })).toBe(1);
	});
	it('falls back to 1 for zero / negative', () => {
		expect(parseMinEvents({ NOTIFY_MIN_EVENTS: '0' })).toBe(1);
		expect(parseMinEvents({ NOTIFY_MIN_EVENTS: '-3' })).toBe(1);
	});
});

describe('summarize', () => {
	it('returns all 4 zero buckets for no events', () => {
		const s = summarize([]);
		expect(s.total).toBe(0);
		expect(s.actionableCount).toBe(0);
		// all 4 categories always present (so ⚠️/❓ show even at 0)
		expect(s.buckets.map((b) => b.category)).toEqual(['access-candidate', 'unknown', 'gated', 'public']);
		expect(s.buckets.every((b) => b.count === 0 && b.hosts.length === 0)).toBe(true);
	});

	it('aggregates by category and host, counting duplicates', () => {
		const events = [
			{ host: 'alc-staging.ippoan.org' }, // gated
			{ host: 'alc-staging.ippoan.org' }, // gated (duplicate host -> existing-count path)
			{ host: 'foo-staging.example.com' }, // access-candidate
			{ host: 'alc.ippoan.org' }, // public
			{ host: 'scanner.evil.ru' }, // unknown
		];
		const s = summarize(events);
		expect(s.total).toBe(5);
		// actionable = candidate(1) + unknown(1)
		expect(s.actionableCount).toBe(2);

		const byCat = Object.fromEntries(s.buckets.map((b) => [b.category, b]));
		expect(byCat['gated'].count).toBe(2);
		expect(byCat['gated'].hosts).toEqual([{ host: 'alc-staging.ippoan.org', count: 2 }]);
		expect(byCat['access-candidate'].count).toBe(1);
		expect(byCat['public'].count).toBe(1);
		expect(byCat['unknown'].count).toBe(1);

		// buckets are ordered: candidate -> unknown -> gated -> public
		expect(s.buckets.map((b) => b.category)).toEqual(['access-candidate', 'unknown', 'gated', 'public']);
	});

	it('sorts hosts within a bucket by count desc', () => {
		const events = [
			{ host: 'a.evil.ru' },
			{ host: 'b.evil.ru' },
			{ host: 'b.evil.ru' },
		];
		const s = summarize(events);
		const unknown = s.buckets.find((b) => b.category === 'unknown')!;
		expect(unknown.hosts[0]).toEqual({ host: 'b.evil.ru', count: 2 });
		expect(unknown.hosts[1]).toEqual({ host: 'a.evil.ru', count: 1 });
	});
});

describe('rendering helpers', () => {
	// 6 distinct unknown hosts -> all are listed (no truncation / 細分表示)
	const manyUnknown = summarize(
		['a', 'b', 'c', 'd', 'e', 'f'].map((p) => ({ host: `${p}.evil.ru` })),
	);
	// only gated -> actionable 0 (subject suffix empty branch)
	const onlyGated = summarize([{ host: 'alc-staging.ippoan.org' }]);
	const empty = summarize([]);

	it('classificationSubjectSuffix shows actionable count, empty when none', () => {
		expect(classificationSubjectSuffix(hostsToProtect(manyUnknown))).toBe(' ⚠️要対応 6 host');
		expect(classificationSubjectSuffix(hostsToProtect(onlyGated))).toBe('');
	});

	it('leads with the hosts that need a decision, merging ports', () => {
		const s = summarizeCounts([
			{ host: 'x-preview.ippoan.org', count: 2 },
			{ host: 'x-preview.ippoan.org:8443', count: 3 },
			{ host: 'other.example', count: 1 },
			{ host: 'home.ippoan.org', count: 9 },
		]);
		expect(renderProtectLines(hostsToProtect(s))).toEqual([
			'x-preview.ippoan.org — 名前が開発・社内向けなのに、CF Access の設定が無い。自前の認証があるかは未確認 (WAF で遮断した分は 5 件)',
			'other.example — 公開してよい host の一覧に無く、CF Access の設定も無い。自前の認証があるかは未確認 (WAF で遮断した分は 1 件)',
		]);
		expect(classificationSubjectSuffix(hostsToProtect(s))).toBe(' ⚠️要対応 2 host');
		expect(renderProtectLines(hostsToProtect(onlyGated))).toEqual(['なし']);
	});

	it('drops a host only when its own auth was verified and nothing else answered', () => {
		const s = summarizeCounts(['ok', 'bad', 'extra', 'gone'].map((n) => ({ host: `${n}-preview.ippoan.org`, count: 1 })));
		const p = hostsToProtect(s, new Map([
			['ok-preview.ippoan.org', { verified: ['POST /x'], failed: [], unchecked: [] }],
			['bad-preview.ippoan.org', { verified: [], failed: ['POST /x (鍵なし 200 / 偽の鍵 200)'], unchecked: [] }],
			['gone-preview.ippoan.org', { verified: [], failed: [], unchecked: [], closed: true }],
			['extra-preview.ippoan.org', { verified: ['POST /x'], failed: [], unchecked: ['GET /z'] }],
		]));
		expect(classificationSubjectSuffix(p)).toBe(' ⚠️要対応 2 host');
		const lines = renderProtectLines(p);
		expect(lines[0]).toContain('401 を返さない: POST /x (鍵なし 200');
		expect(lines[1]).toContain('認証を確かめていない成功がある: GET /z');
		// 決めることの無い host は先頭に混ぜず、別の欄に出す
		expect(lines).toHaveLength(2);
		expect(settledSections(p).map((x) => [x.title, x.lines])).toEqual([
			['✅ 認証を確認済みの host', ['ok-preview.ippoan.org — POST /x']],
			['🔒 閉じた host', ['gone-preview.ippoan.org (1)']],
		]);
		expect(settledSections(hostsToProtect(onlyGated))).toEqual([]);
	});

	it('always renders all 4 category lines (incl 0-count ⚠️/❓), with 0 → なし', () => {
		const lines = renderClassificationLines(onlyGated);
		expect(lines).toHaveLength(4);
		expect(lines[0]).toBe('⚠️ 要 CF Access 検討: 0 — なし');
		expect(lines[1]).toBe('❓ 不明 (要確認): 0 — なし');
		expect(lines.find((l) => l.startsWith('✅'))).toContain('✅ CF Access 済み: 1 — alc-staging.ippoan.org (1)');
	});

	it('lists every host without truncation (細分表示)', () => {
		const lines = renderClassificationLines(manyUnknown);
		const unknownLine = lines.find((l) => l.startsWith('❓'))!;
		expect(unknownLine).toContain('❓ 不明 (要確認): 6');
		expect(unknownLine).not.toContain('+'); // no "+N hosts" cap
		for (const p of ['a', 'b', 'c', 'd', 'e', 'f']) {
			expect(unknownLine).toContain(`${p}.evil.ru (1)`);
		}
	});

	it('renderClassificationMrkdwn always bullets all 4 categories', () => {
		const mrkdwn = renderClassificationMrkdwn(empty);
		expect(mrkdwn.split('\n')).toHaveLength(4);
		expect(mrkdwn).toContain('• ⚠️ 要 CF Access 検討: 0 — なし');
		expect(mrkdwn).toContain('• ❓ 不明 (要確認): 0 — なし');
		expect(renderClassificationMrkdwn(onlyGated)).toContain('• ✅ CF Access 済み: 1');
	});

	it('renderClassificationHtml escapes labels/hosts via injected escaper', () => {
		const calls: string[] = [];
		const escape = (s: string) => {
			calls.push(s);
			return s.replace(/&/g, '&amp;');
		};
		const html = renderClassificationHtml(onlyGated, escape);
		expect(html).toContain('<h3>参考: 攻撃を受けた host の内訳</h3>');
		expect(html).toContain('<b>1</b>');
		expect((html.match(/<li>/g) || []).length).toBe(4); // all 4 categories
		expect(calls.length).toBeGreaterThan(0); // escaper was invoked
	});
});

describe('summarizeCounts', () => {
	it('sums weighted host counts (same host on several rows) and total from counts', () => {
		const s = summarizeCounts([
			{ host: 'alc.ippoan.org', count: 3 },
			{ host: 'alc.ippoan.org', count: 2 },
			{ host: 'scanner.evil.ru', count: 4 },
		]);
		expect(s.total).toBe(9);
		expect(s.actionableCount).toBe(4);
		const byCat = Object.fromEntries(s.buckets.map((b) => [b.category, b]));
		expect(byCat['public'].hosts).toEqual([{ host: 'alc.ippoan.org', count: 5 }]);
		expect(byCat['unknown'].count).toBe(4);
	});
});

describe('totalText', () => {
	it('総数を先に出し、内訳を足すと総数になる', () => {
		expect(totalText(15508, 5174, 977)).toBe('遮断 15508 件 (探られるパスなど 9357 / 業者の網 5174 / 海外 977)');
	});
	it('別枠が無ければ総数だけ、0 件の内訳は出さない', () => {
		expect(totalText(6, 0, 0)).toBe('遮断 6 件');
		expect(totalText(3, 0, 3)).toBe('遮断 3 件 (海外 3)');
	});
});
