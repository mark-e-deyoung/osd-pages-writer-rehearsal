import { createHash } from 'node:crypto';

// This checks an independently issued decision. It does not issue approval,
// establish a legal grant, or replace protected-branch/credential separation.
export const repository = 'mark-e-deyoung/osd-pages-writer-rehearsal';
export const workflowPath = '.github/workflows/public-candidate-lro.yml';
export const requiredJobs = Object.freeze([
  'Resolve immutable rehearsal candidate request',
  'Build exact synthetic Pages archive',
  'Independently verify synthetic Pages bytes',
]);
export const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = message => { throw new Error(`promotion verification: ${message}`); };
const hex = (value, length) => typeof value === 'string' && new RegExp(`^[a-f0-9]{${length}}$`).test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const keys = (value, names) => object(value) && Object.keys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

const identityFields = Object.freeze([
  'publicCandidateSha', 'publicManifestSha256', 'projectionPolicySha256',
  'promotionPolicySha256', 'bundleSha256', 'publicWorkflowSha',
  'workflowRunId', 'workflowRunAttempt',
]);
const approvalFields = Object.freeze([
  'schemaVersion', 'decision', 'operation', 'publicRepository', 'qualificationClass',
  ...identityFields, 'artifactId', 'artifactArchiveSha256', 'buildReceiptSha256',
  'expectedDeploymentHead', 'gates', 'knownGood',
]);

export function validateApproval(approval) {
  if (!keys(approval, approvalFields) || approval.schemaVersion !== 1 ||
      approval.decision !== 'approved' || !['release', 'rollback'].includes(approval.operation) ||
      approval.publicRepository !== repository || approval.qualificationClass !== 'private-required') {
    fail('missing, unsupported, or incomplete independent approval');
  }
  for (const field of ['publicCandidateSha', 'publicWorkflowSha', 'expectedDeploymentHead']) {
    if (!hex(approval[field], 40)) fail(`invalid ${field}`);
  }
  for (const field of ['publicManifestSha256', 'projectionPolicySha256', 'promotionPolicySha256',
    'bundleSha256', 'artifactArchiveSha256', 'buildReceiptSha256']) {
    if (!hex(approval[field], 64)) fail(`invalid ${field}`);
  }
  for (const field of ['workflowRunId', 'workflowRunAttempt', 'artifactId']) {
    if (!positive(approval[field])) fail(`invalid ${field}`);
  }
  if (!keys(approval.gates, ['rights', 'sourceBoundary', 'privateQualification']) ||
      approval.gates.rights !== 'cleared' || approval.gates.sourceBoundary !== 'approved' ||
      approval.gates.privateQualification !== 'passed') fail('required private gates are not approved');
  if (approval.operation === 'release' && approval.knownGood !== null) fail('release cannot claim a rollback subject');
  if (approval.operation === 'rollback' && (!keys(approval.knownGood, ['deploymentCommitSha', 'deploymentReceiptSha256']) ||
      !hex(approval.knownGood.deploymentCommitSha, 40) || !hex(approval.knownGood.deploymentReceiptSha256, 64))) {
    fail('rollback requires an exact previously accepted deployment');
  }
  return approval;
}

export function verifyPromotion({ approval, buildReceiptBytes, bundleBytes, artifactArchiveBytes,
  run, jobs, artifact, control, knownGood = null }) {
  validateApproval(approval);
  if (!object(control) || control.repository !== repository || control.ref !== 'refs/heads/release-control' ||
      control.refProtected !== true || !hex(control.commitSha, 40) ||
      control.deploymentHead !== approval.expectedDeploymentHead) fail('untrusted control plane or changed deployment head');

  if (!(buildReceiptBytes instanceof Uint8Array) || !(bundleBytes instanceof Uint8Array) ||
      !(artifactArchiveBytes instanceof Uint8Array)) fail('exact artifact bytes required');
  if (digest(buildReceiptBytes) !== approval.buildReceiptSha256 || digest(bundleBytes) !== approval.bundleSha256 ||
      digest(artifactArchiveBytes) !== approval.artifactArchiveSha256) fail('approved artifact bytes do not match');
  let receipt;
  try { receipt = JSON.parse(Buffer.from(buildReceiptBytes).toString('utf8')); }
  catch { fail('invalid build receipt'); }
  if (!object(receipt) || receipt.schemaVersion !== 1 || receipt.publicRepository !== repository ||
      receipt.qualificationClass !== approval.qualificationClass || receipt.workflowName !== 'Public candidate LRO' ||
      typeof receipt.publicCandidateRef !== 'string' || !/^candidate\/[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(receipt.publicCandidateRef) ||
      receipt.publicCandidateRef.includes('..') || receipt.publicCandidateRef.includes('//')) fail('unsupported build receipt');
  for (const field of identityFields) if (receipt[field] !== approval[field]) fail(`build receipt ${field} mismatch`);

  // These provider objects must be fetched by the trusted controller from the
  // authenticated GitHub API, never accepted from candidate source or artifacts.
  if (!object(run) || run.id !== approval.workflowRunId || run.run_attempt !== approval.workflowRunAttempt ||
      run.repository?.full_name !== repository || run.head_repository?.full_name !== repository ||
      run.head_sha !== approval.publicWorkflowSha || run.head_branch !== 'release-control' ||
      run.path !== workflowPath || !['push', 'workflow_dispatch'].includes(run.event) ||
      run.status !== 'completed' || run.conclusion !== 'success') fail('native trusted build run mismatch or failure');

  if (!object(jobs) || !Array.isArray(jobs.jobs) || !positive(jobs.total_count) ||
      jobs.total_count !== jobs.jobs.length || jobs.jobs.length > 1000) fail('incomplete native job inventory');
  const ids = new Set();
  for (const job of jobs.jobs) {
    if (!object(job) || !positive(job.id) || ids.has(job.id) || job.run_id !== run.id ||
        job.run_attempt !== run.run_attempt || job.head_sha !== run.head_sha) fail('foreign, duplicate, or stale native job');
    ids.add(job.id);
  }
  for (const name of requiredJobs) {
    const matches = jobs.jobs.filter(job => job.name === name);
    if (matches.length !== 1 || matches[0].status !== 'completed' || matches[0].conclusion !== 'success') {
      fail(`required native gate not passed: ${name}`);
    }
  }

  if (!object(artifact) || artifact.id !== approval.artifactId || artifact.name !== 'osd-spa-build' ||
      artifact.expired !== false || !positive(artifact.size_in_bytes) ||
      artifact.size_in_bytes !== artifactArchiveBytes.byteLength ||
      artifact.digest !== `sha256:${approval.artifactArchiveSha256}` ||
      artifact.workflow_run?.id !== run.id || artifact.workflow_run?.head_sha !== run.head_sha ||
      artifact.workflow_run?.head_branch !== 'release-control') fail('native artifact identity mismatch or expiration');

  if (approval.operation === 'rollback') {
    if (!object(knownGood) || knownGood.commitSha !== approval.knownGood.deploymentCommitSha ||
        !(knownGood.receiptBytes instanceof Uint8Array) ||
        digest(knownGood.receiptBytes) !== approval.knownGood.deploymentReceiptSha256) fail('known-good deployment evidence mismatch');
    let previous;
    try { previous = JSON.parse(Buffer.from(knownGood.receiptBytes).toString('utf8')); }
    catch { fail('invalid known-good deployment receipt'); }
    if (previous.schemaVersion !== 1 || previous.publicRepository !== repository || previous.status !== 'release-qualified' ||
        previous.qualificationClass !== 'private-required' || previous.artifactId !== approval.artifactId ||
        previous.artifactArchiveSha256 !== approval.artifactArchiveSha256 ||
        previous.buildReceiptSha256 !== approval.buildReceiptSha256) fail('previous deployment was not the approved artifact');
    for (const field of identityFields) if (previous[field] !== approval[field]) fail(`rollback ${field} mismatch`);
  } else if (knownGood !== null) fail('unexpected rollback evidence');

  return Object.freeze({
    schemaVersion: 1, publicRepository: repository, status: 'release-qualified',
    operation: approval.operation, qualificationClass: approval.qualificationClass,
    ...Object.fromEntries(identityFields.map(field => [field, approval[field]])),
    artifactId: approval.artifactId, artifactArchiveSha256: approval.artifactArchiveSha256,
    buildReceiptSha256: approval.buildReceiptSha256,
    promotionControlSha: control.commitSha, previousDeploymentHead: control.deploymentHead,
    approvedGateCount: requiredJobs.length,
  });
}
