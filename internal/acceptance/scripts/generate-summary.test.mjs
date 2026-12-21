import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { generateSummary } from './generate-summary.mjs';

const summaryScript = fileURLToPath(new URL('./generate-summary.mjs', import.meta.url));

const featureMap = {
  categories: {
    Authentication: {
      description: 'Authentication coverage',
      files: { 'authn/login.spec.ts': ['OIDC login'] },
    },
  },
};

function playwrightResults(status, {
  errors = [],
  attempts = [{ status: 'passed', duration: 1_200 }],
} = {}) {
  return {
    errors,
    stats: { duration: 1_200 },
    suites: [{
      file: 'authn/login.spec.ts',
      specs: [{
        title: 'signs in through OIDC',
        tests: [{ status, results: attempts }],
      }],
    }],
  };
}

/** Run the script on one results file and one feature map. */
function runSummary(t, results, map, ...args) {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'pomerium-acceptance-summary-')));
  t.after(() => rmSync(directory, { recursive: true, force: true }));

  const output = join(directory, 'summary.md');
  writeFileSync(join(directory, 'results.json'), JSON.stringify(results));
  writeFileSync(join(directory, 'feature-map.json'), JSON.stringify(map));
  const { status } = spawnSync(process.execPath, [
    summaryScript, '--results-dir', directory, '--feature-maps-dir', directory, '--output', output, ...args,
  ]);
  return { status, markdown: readFileSync(output, 'utf8') };
}

test('accepts passing results', () => {
  const summary = generateSummary(playwrightResults('expected'), featureMap);

  assert.equal(summary.failed, false);
  assert.match(summary.markdown, /## ✅ Acceptance Test Summary/);
});

test('reports failed tests', () => {
  const summary = generateSummary(playwrightResults('unexpected', {
    attempts: [{ status: 'failed', duration: 1_200 }],
  }), featureMap);

  assert.equal(summary.failed, true);
  assert.match(summary.markdown, /## ❌ Acceptance Test Summary/);
});

test('accepts skipped results', () => {
  const summary = generateSummary(playwrightResults('skipped', {
    attempts: [{ status: 'skipped', duration: 0 }],
  }), featureMap);

  assert.equal(summary.failed, false);
  assert.match(summary.markdown, /\| ⊘ Skipped \| 1 \|/);
});

for (const [name, results, message] of [
  ['results without test outcomes', { errors: [], suites: [{ specs: [] }] }, /Results Unavailable/],
  ['an invalid suite shape', { errors: [], suites: [null] }, /invalid structure/],
  ['top-level Playwright errors', playwrightResults('expected', {
    errors: [{ message: 'global setup failed' }],
  }), /top-level error/],
  ['interrupted final attempts', playwrightResults('skipped', {
    attempts: [{ status: 'interrupted', duration: 1_200 }],
  }), /interrupted final attempt/],
  ['an unknown test outcome', playwrightResults('unknown'), /missing or unknown status/],
  ['an attempt status used as a test outcome', playwrightResults('failed', {
    attempts: [{ status: 'failed' }],
  }), /missing or unknown status/],
  ['an unknown final attempt', playwrightResults('expected', {
    attempts: [{ status: 'unknown' }],
  }), /missing or unknown status/],
  ['a flaky result without a passing final attempt', playwrightResults('flaky', {
    attempts: [{ status: 'failed', duration: 1_200 }],
  }), /without a passing final attempt/],
]) {
  test(`rejects ${name}`, () => {
    const summary = generateSummary(results, featureMap);

    assert.equal(summary.failed, true);
    assert.match(summary.markdown, message);
  });
}

test('keeps a completed flaky retry as a warning and lists it separately from clean passes', () => {
  const summary = generateSummary(playwrightResults('flaky', {
    attempts: [
      { status: 'failed', duration: 800 },
      { status: 'passed', duration: 400 },
    ],
  }), featureMap);

  assert.equal(summary.failed, false);
  assert.match(summary.markdown, /## ⚠️ Acceptance Test Summary/);
  assert.match(summary.markdown, /\| ✅ Passed \| 0 \|/);
  assert.match(summary.markdown, /\| ⚠️ Flaky \(passed on retry\) \| 1 \|/);
  assert.match(summary.markdown, /### ⚠️ Flaky Tests \(Passed on Retry\)\n\n- `signs in through OIDC` in `authn\/login\.spec\.ts` \(passed on attempt 2\)/);
});

test('writes an unavailable summary before exiting nonzero', (t) => {
  const { status, markdown } = runSummary(t, null, featureMap);

  assert.equal(status, 1);
  assert.match(markdown, /Acceptance Test Results Unavailable/);
});

test('rejects a missing harness results file', (t) => {
  const { status, markdown } = runSummary(t, playwrightResults('expected'), featureMap, '--expected-results', '2');

  assert.equal(status, 1);
  assert.match(markdown, /Expected 2 Playwright results files, but found 1/);
});

for (const [name, sessionSuites] of [
  ['absent', []],
  ['entirely skipped', [{
    file: 'authn/session.spec.ts',
    specs: [{ title: 'signs out', tests: [{ status: 'skipped', results: [{ status: 'skipped', duration: 0 }] }] }],
  }]],
]) {
  test(`a mapped spec that is ${name} reports no features and fails only a full run`, (t) => {
    const files = { 'authn/login.spec.ts': ['OIDC login'], 'authn/session.spec.ts': ['Session end'] };
    const map = { categories: { Authentication: { files } } };
    const results = playwrightResults('expected');
    results.suites.push(...sessionSuites);

    const filtered = runSummary(t, results, map);
    assert.equal(filtered.status, 0);
    assert.match(filtered.markdown, /\| Authentication \| \d \| ✅ \| OIDC login \|/);
    assert.doesNotMatch(filtered.markdown, /Session end/);

    const full = runSummary(t, results, map, '--expected-results', '1');
    assert.equal(full.status, 1);
    assert.match(full.markdown, /Mapped Specs Not Executed\n\n- `authn\/session\.spec\.ts`/);
    assert.match(full.markdown, /\| Authentication \| \d \| ❌ \| OIDC login \|/);
  });
}
