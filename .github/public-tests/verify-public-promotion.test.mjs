import test from 'node:test';
import assert from 'node:assert/strict';
import { digest, requiredJobs, verifyPromotion, repository, workflowPath } from './verify-public-promotion.mjs';

const sha = char => char.repeat(40);
const hash = char => char.repeat(64);
function fixture() {
  const bundleBytes = Buffer.from('exact inert build bytes');
  const artifactArchiveBytes = Buffer.from('exact archived build receipt and inert bundle');
  const receipt = {
    schemaVersion: 1, publicRepository: repository, publicCandidateRef: 'candidate/qualification-1',
    publicCandidateSha: sha('a'), qualificationClass: 'private-required', publicManifestSha256: hash('b'),
    projectionPolicySha256: hash('c'), promotionPolicySha256: hash('d'), bundleSha256: digest(bundleBytes),
    publicWorkflowSha: sha('e'), workflowName: 'Public candidate LRO', workflowRunId: 123,
    workflowRunAttempt: 2,
  };
  const buildReceiptBytes = Buffer.from(JSON.stringify(receipt) + '\n');
  const approval = {
    schemaVersion: 1, decision: 'approved', operation: 'release', publicRepository: repository,
    qualificationClass: 'private-required', publicCandidateSha: receipt.publicCandidateSha,
    publicManifestSha256: receipt.publicManifestSha256, projectionPolicySha256: receipt.projectionPolicySha256,
    promotionPolicySha256: receipt.promotionPolicySha256, bundleSha256: receipt.bundleSha256,
    publicWorkflowSha: receipt.publicWorkflowSha, workflowRunId: receipt.workflowRunId,
    workflowRunAttempt: receipt.workflowRunAttempt, artifactId: 456,
    artifactArchiveSha256: digest(artifactArchiveBytes), buildReceiptSha256: digest(buildReceiptBytes),
    expectedDeploymentHead: sha('f'), gates: { rights: 'cleared', sourceBoundary: 'approved', privateQualification: 'passed' },
    knownGood: null,
  };
  return {
    approval, buildReceiptBytes, bundleBytes, artifactArchiveBytes,
    control: { repository, ref: 'refs/heads/release-control', refProtected: true, commitSha: sha('1'), deploymentHead: sha('f') },
    run: { id: 123, run_attempt: 2, repository: { full_name: repository }, head_repository: { full_name: repository },
      head_sha: sha('e'), head_branch: 'release-control', path: workflowPath, event: 'push', status: 'completed', conclusion: 'success' },
    jobs: { total_count: requiredJobs.length, jobs: requiredJobs.map((name, index) => ({ id: index + 1,
      name, run_id: 123, run_attempt: 2, head_sha: sha('e'), status: 'completed', conclusion: 'success' })) },
    artifact: { id: 456, name: 'osd-spa-build', expired: false, size_in_bytes: artifactArchiveBytes.byteLength,
      digest: `sha256:${digest(artifactArchiveBytes)}`, workflow_run: { id: 123, head_sha: sha('e'), head_branch: 'release-control' } },
  };
}

test('promotes only the approved exact artifact after all native gates', () => {
  const input = fixture();
  const output = verifyPromotion(input);
  assert.equal(output.bundleSha256, digest(input.bundleBytes));
  assert.equal(output.approvedGateCount, requiredJobs.length);
  assert.equal(output.status, 'release-qualified');
  assert.equal(output.previousDeploymentHead, input.control.deploymentHead);
  assert.ok(Object.isFrozen(output));
});

const denied = [
  ['absent independent approval', f => { delete f.approval; }],
  ['additional ambiguous decision field', f => { f.approval.allow = true; }],
  ['rights still pending', f => { f.approval.gates.rights = 'pending'; }],
  ['private qualification incomplete', f => { f.approval.gates.privateQualification = 'not-run'; }],
  ['source boundary unapproved', f => { f.approval.gates.sourceBoundary = 'proposed'; }],
  ['silent downgrade to ordinary', f => { f.approval.qualificationClass = 'ordinary'; }],
  ['unprotected control branch', f => { f.control.refProtected = false; }],
  ['untrusted candidate control branch', f => { f.control.ref = 'refs/heads/candidate/qualification-1'; }],
  ['stale deployment comparison', f => { f.control.deploymentHead = sha('2'); }],
  ['foreign controller repository', f => { f.control.repository = 'other/project'; }],
  ['bundle changed', f => { f.bundleBytes = Buffer.from('changed'); }],
  ['archive changed', f => { f.artifactArchiveBytes = Buffer.from('changed'); }],
  ['receipt changed', f => { f.buildReceiptBytes = Buffer.from('{}'); }],
  ['approval rebinds candidate without a matching receipt', f => { f.approval.publicCandidateSha = sha('3'); }],
  ['approval rebinds manifest', f => { f.approval.publicManifestSha256 = hash('3'); }],
  ['different public workflow revision', f => { f.run.head_sha = sha('3'); }],
  ['different workflow path', f => { f.run.path = '.github/workflows/unrelated.yml'; }],
  ['PR merge test cannot promote', f => { f.run.event = 'pull_request'; }],
  ['failed native run', f => { f.run.conclusion = 'failure'; }],
  ['running native run', f => { f.run.status = 'in_progress'; }],
  ['run from fork', f => { f.run.head_repository.full_name = 'other/project'; }],
  ['missing native job page', f => { f.jobs.jobs.pop(); }],
  ['missing mandatory gate despite self-consistent count', f => { f.jobs.jobs.pop(); f.jobs.total_count--; }],
  ['duplicate native gate', f => { f.jobs.jobs.push({ ...f.jobs.jobs[0], id: 99 }); f.jobs.total_count++; }],
  ['duplicate job identity', f => { f.jobs.jobs[1].id = f.jobs.jobs[0].id; }],
  ['old attempt job borrowed by later green attempt', f => { f.jobs.jobs[0].run_attempt = 1; }],
  ['foreign run job borrowed', f => { f.jobs.jobs[0].run_id = 999; }],
  ['job from changed workflow', f => { f.jobs.jobs[0].head_sha = sha('3'); }],
  ['artifact expiration', f => { f.artifact.expired = true; }],
  ['wrong artifact identifier', f => { f.artifact.id++; }],
  ['artifact from another run', f => { f.artifact.workflow_run.id++; }],
  ['different native archive digest', f => { f.artifact.digest = `sha256:${hash('3')}`; }],
  ['different archive size', f => { f.artifact.size_in_bytes++; }],
  ['unknown artifact expiration state', f => { delete f.artifact.expired; }],
];
for (const [name, mutate] of denied) test(`refuses ${name}`, () => {
  const input = fixture(); mutate(input);
  assert.throws(() => verifyPromotion(input), /promotion verification:/);
});

for (const name of requiredJobs) test(`refuses failed or skipped ${name}`, () => {
  for (const conclusion of ['failure', 'skipped', 'cancelled', 'neutral']) {
    const input = fixture();
    input.jobs.jobs.find(job => job.name === name).conclusion = conclusion;
    assert.throws(() => verifyPromotion(input), /required native gate not passed/);
  }
});

function rollbackFixture() {
  const input = fixture();
  const previous = verifyPromotion(input);
  const receiptBytes = Buffer.from(JSON.stringify(previous));
  input.approval.operation = 'rollback';
  input.approval.knownGood = { deploymentCommitSha: sha('4'), deploymentReceiptSha256: digest(receiptBytes) };
  input.knownGood = { commitSha: sha('4'), receiptBytes };
  return input;
}
test('rollback selects identical bytes from an exact previously accepted deployment', () => {
  const input = rollbackFixture();
  assert.equal(verifyPromotion(input).operation, 'rollback');
});
test('rollback refuses a merely built or unrelated artifact', () => {
  const input = rollbackFixture();
  const previous = JSON.parse(input.knownGood.receiptBytes);
  previous.status = 'built';
  input.knownGood.receiptBytes = Buffer.from(JSON.stringify(previous));
  input.approval.knownGood.deploymentReceiptSha256 = digest(input.knownGood.receiptBytes);
  assert.throws(() => verifyPromotion(input), /previous deployment was not the approved artifact/);
});
test('rollback refuses a changed previous deployment receipt even with a matching candidate', () => {
  const input = rollbackFixture();
  input.knownGood.receiptBytes = Buffer.from('{}');
  assert.throws(() => verifyPromotion(input), /known-good deployment evidence mismatch/);
});
test('rollback refuses unobserved deployment commit identity', () => {
  const input = rollbackFixture(); input.knownGood.commitSha = sha('5');
  assert.throws(() => verifyPromotion(input), /known-good deployment evidence mismatch/);
});
test('rollback retains current synthetic fixture qualification and native fixture gates', () => {
  const input = rollbackFixture(); input.jobs.jobs.at(-1).conclusion = 'failure';
  assert.throws(() => verifyPromotion(input), /required native gate not passed/);
});
