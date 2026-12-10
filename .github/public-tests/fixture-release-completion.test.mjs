import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { digest } from './verify-public-promotion.mjs';
import { collectCompletionEvidence, fixtureRepository, isCompletionWrite,
  resolveFixtureCompletion, verifyExistingReceipt } from './fixture-release-completion.mjs';

const marker = readFileSync(new URL('../fixture-release-completion.json', import.meta.url));
const exact = JSON.parse(marker);
const request = {
  repository: fixtureRepository, marker, before: exact.originalControlSha, previousMarker: null,
  requestBinding: { eventName: 'push', approvalSha256: exact.approvalSha256,
    requestSha256: 'c0f85503605887d7f0a4d8d3419858ba09255bbfbda9fd72143b596772e06818' },
};

test('ordinary pushes without a new marker retain the default promotion', () => {
  assert.equal(resolveFixtureCompletion({ ...request, marker: null }), null);
  assert.equal(resolveFixtureCompletion({ ...request, previousMarker: marker, before: 'a'.repeat(40) }), null);
});

test('only the exact new fixture marker on its original protected successor request selects completion', () => {
  assert.deepEqual(resolveFixtureCompletion(request), exact);
  assert.throws(() => resolveFixtureCompletion({ ...request, marker: Buffer.concat([marker, Buffer.from(' ')]) }), /unrecognized/);
  assert.throws(() => resolveFixtureCompletion({ ...request, previousMarker: Buffer.from('{}') }), /unrecognized/);
  assert.throws(() => resolveFixtureCompletion({ ...request, repository: 'mark-e-deyoung/open-space-duel' }), /unrecognized/);
  assert.throws(() => resolveFixtureCompletion({ ...request, before: 'a'.repeat(40) }), /exact protected approval/);
  assert.throws(() => resolveFixtureCompletion({ ...request, requestBinding: { ...request.requestBinding, eventName: 'workflow_dispatch' } }), /exact protected approval/);
  assert.throws(() => resolveFixtureCompletion({ ...request, requestBinding: { ...request.requestBinding, approvalSha256: 'a'.repeat(64) } }), /exact protected approval/);
});

function nativeFixture() {
  const receiptBytes = Buffer.from('fixture existing receipt');
  const pin = { ...exact, deploymentReceiptSha256: digest(receiptBytes) };
  const id = { id: exact.originalRunId, run_attempt: 1, head_sha: exact.originalControlSha, status: 'completed' };
  const repository = { full_name: fixtureRepository };
  const job = { run_id: id.id, run_attempt: id.run_attempt, head_sha: id.head_sha, status: id.status };
  const buildUrl = `https://api.github.com/repos/${fixtureRepository}/pages/builds/${exact.pagesBuildId}`;
  return { pin, receiptBytes, run: { ...id, repository, head_repository: repository, head_branch: 'release-control',
    path: '.github/workflows/public-promote-exact.yml', workflow_id: 448392667, event: 'push',
    actor: { id: 1854350 }, triggering_actor: { id: 1854350 }, conclusion: 'failure' },
  jobs: { total_count: 2, jobs: [
    { ...job, id: exact.verifyJobId, name: 'Verify exact release decision and native evidence', conclusion: 'success' },
    { ...job, id: exact.failedPublishJobId, name: 'Publish the exact independently approved artifact', conclusion: 'failure',
      steps: [{ name: 'Re-observe, publish exact bytes, and verify served release', conclusion: 'failure' }] },
  ] }, commit: { sha: exact.deploymentSha, parents: [{ sha: exact.deploymentParentSha }] },
  build: { url: buildUrl, commit: exact.deploymentSha, status: 'built' } };
}

async function observe(native) {
  const runRoute = '/actions/runs/48662873219/attempts/1';
  return collectCompletionEvidence({ exact: native.pin,
    api: async route => {
      if (route === runRoute) return native.run;
      if (route === '/git/commits/' + exact.deploymentSha) return native.commit;
      if (route === '/pages/builds/1452639732') return native.build;
      assert.fail('unexpected provider route ' + route);
    },
    allPages: async (route, key) => {
      assert.equal(route, runRoute + '/jobs');
      assert.equal(key, 'jobs');
      return native.jobs;
    },
    githubBlob: async route => {
      assert.equal(route, '/contents/PUBLIC-DEPLOYMENT-RECEIPT.json?ref=' + exact.deploymentSha);
      return native.receiptBytes;
    },
  });
}

test('recovery requires the original completed failure plus independent read-only success', async () => {
  const clean = nativeFixture();
  assert.equal((await observe(clean)).commit.sha, exact.deploymentSha);
  for (const [extra, expected] of [
    [{ run: { ...clean.run, run_attempt: 2 } }, /original failed protected run/],
    [{ run: { ...clean.run, conclusion: 'success' } }, /original failed protected run/],
    [{ jobs: { ...clean.jobs, jobs: [clean.jobs.jobs[1]] } }, /partial-failure jobs/],
    [{ commit: { ...clean.commit, parents: [{ sha: exact.deploymentSha }] } }, /existing Pages commit or completed build/],
    [{ build: { ...clean.build, status: 'errored' } }, /existing Pages commit or completed build/],
    [{ receiptBytes: Buffer.from('wrong receipt') }, /existing Pages receipt digest/],
  ]) await assert.rejects(observe({ ...clean, ...extra }), expected);
});

test('existing receipt must match the reconstructed original approval and exact inventory', () => {
  const inventory = [{ path: 'index.html', bytes: 42, sha256: 'a'.repeat(64) }];
  const qualified = { status: 'release-qualified', promotionControlSha: exact.originalControlSha };
  const originalBinding = { eventName: 'push', promotionControlSha: exact.originalControlSha,
    workflowSha: exact.originalControlSha };
  const receiptBytes = Buffer.from(JSON.stringify({ ...qualified, approvalSha256: exact.approvalSha256,
    promotionRequest: originalBinding, promotionRunId: exact.originalRunId,
    promotionRunAttempt: exact.originalRunAttempt, files: inventory }, null, 2) + '\n');
  const proof = { exact, evidence: { receiptBytes }, qualified, inventory,
    requestBinding: { ...originalBinding, promotionControlSha: 'a'.repeat(40), workflowSha: 'a'.repeat(40) } };
  assert.deepEqual(verifyExistingReceipt(proof), { commitSha: exact.deploymentSha, receiptBytes });
  assert.throws(() => verifyExistingReceipt({ ...proof, inventory: [] }), /original verified build or inventory/);
  assert.throws(() => verifyExistingReceipt({ ...proof, qualified: { ...qualified, promotionControlSha: 'a'.repeat(40) } }), /original verified build or inventory/);
});

test('completion admits the exact tag and only its just-created draft to publish', () => {
  const candidate = 'c300a06c40bedb420d1ae32a36ffee93b2b8a031';
  const approval = { publicCandidateSha: candidate };
  assert.ok(isCompletionWrite('POST', '/git/refs', { ref: 'refs/tags/v0.0.4-fixture', sha: candidate }, approval));
  assert.ok(isCompletionWrite('POST', '/releases', { tag_name: 'v0.0.4-fixture', target_commitish: candidate, draft: true }, approval));
  assert.ok(isCompletionWrite('PATCH', '/releases/123', { draft: false }, approval, 123));
  for (const [method, route, body] of [
    ['POST', '/git/refs', { ref: 'refs/tags/v0.0.5-fixture', sha: candidate }],
    ['POST', '/git/refs', { ref: 'refs/tags/v0.0.4-fixture', sha: exact.deploymentSha }],
    ['POST', '/releases', { tag_name: 'v0.0.4-fixture', target_commitish: candidate, draft: false }],
    ['PATCH', '/releases/124', { draft: false }], ['POST', '/pages/builds', {}],
    ['POST', '/git/commits', {}], ['POST', '/git/trees', {}], ['POST', '/git/blobs', {}],
    ['PATCH', '/git/refs/heads/gh-pages', { sha: exact.deploymentSha, force: false }],
  ]) assert.equal(isCompletionWrite(method, route, body, approval, 123), false, route);
});
