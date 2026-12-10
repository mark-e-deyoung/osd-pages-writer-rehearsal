import { digest } from './verify-public-promotion.mjs';

export const completionPath = '.github/fixture-release-completion.json';
export const fixtureRepository = 'mark-e-deyoung/osd-pages-writer-rehearsal';
export const completionTag = 'v0.0.4-fixture';
const markerSha = 'bbc2c5e8fe84bbf69c2f05a87400c6b91ed7e8a094542ceb81c4d9e3ab9c2d40';
const workflow = '.github/workflows/public-promote-exact.yml';
const ownerId = 1854350;
const fail = message => { throw new Error('fixture release completion: ' + message); };

export function resolveFixtureCompletion({ repository, before, marker, previousMarker, requestBinding }) {
  // A marker already in the previous protected tree does not select completion.
  if (!marker || previousMarker?.equals(marker)) return null;
  if (repository !== fixtureRepository || previousMarker || digest(marker) !== markerSha) {
    fail('unrecognized or changed completion marker');
  }
  const exact = JSON.parse(marker);
  if (before !== exact.originalControlSha || requestBinding.eventName !== 'push' ||
      requestBinding.approvalSha256 !== exact.approvalSha256 ||
      requestBinding.requestSha256 !== 'c0f85503605887d7f0a4d8d3419858ba09255bbfbda9fd72143b596772e06818') {
    fail('completion does not immediately follow its exact protected approval');
  }
  return exact;
}

export async function collectCompletionEvidence({ exact, api, allPages, githubBlob }) {
  const runRoute = '/actions/runs/' + exact.originalRunId + '/attempts/' + exact.originalRunAttempt;
  const [run, jobs, commit, build, receiptBytes] = await Promise.all([
    api(runRoute), allPages(runRoute + '/jobs', 'jobs'),
    api('/git/commits/' + exact.deploymentSha), api('/pages/builds/' + exact.pagesBuildId),
    githubBlob('/contents/PUBLIC-DEPLOYMENT-RECEIPT.json?ref=' + exact.deploymentSha),
  ]);
  if (run.id !== exact.originalRunId || run.run_attempt !== exact.originalRunAttempt ||
      run.repository?.full_name !== fixtureRepository || run.head_repository?.full_name !== fixtureRepository ||
      run.head_sha !== exact.originalControlSha || run.head_branch !== 'release-control' ||
      run.path !== workflow || run.workflow_id !== 448392667 || run.event !== 'push' ||
      run.actor?.id !== ownerId || run.triggering_actor?.id !== ownerId ||
      run.status !== 'completed' || run.conclusion !== 'failure') fail('original failed protected run identity mismatch');
  const matches = (id, name, conclusion) => jobs.jobs.filter(job => job.id === id && job.name === name &&
    job.run_id === exact.originalRunId && job.run_attempt === exact.originalRunAttempt &&
    job.head_sha === exact.originalControlSha && job.status === 'completed' && job.conclusion === conclusion);
  const publisher = matches(exact.failedPublishJobId, 'Publish the exact independently approved artifact', 'failure');
  if (jobs.total_count !== 2 || jobs.jobs.length !== 2 ||
      matches(exact.verifyJobId, 'Verify exact release decision and native evidence', 'success').length !== 1 ||
      publisher.length !== 1 || !publisher[0].steps?.some(step =>
        step.name === 'Re-observe, publish exact bytes, and verify served release' && step.conclusion === 'failure')) {
    fail('original verification and partial-failure jobs do not match');
  }
  if (commit.sha !== exact.deploymentSha || commit.parents?.length !== 1 ||
      commit.parents[0].sha !== exact.deploymentParentSha ||
      build.url !== `https://api.github.com/repos/${fixtureRepository}/pages/builds/${exact.pagesBuildId}` || build.commit !== exact.deploymentSha || build.status !== 'built') {
    fail('existing Pages commit or completed build does not match');
  }
  if (digest(receiptBytes) !== exact.deploymentReceiptSha256) fail('existing Pages receipt digest differs');
  return { run, jobs, commit, build, receiptBytes };
}

export function verifyExistingReceipt({ exact, evidence, qualified, inventory, requestBinding }) {
  const originalBinding = { ...requestBinding, promotionControlSha: exact.originalControlSha,
    workflowSha: exact.originalControlSha };
  const expected = Buffer.from(JSON.stringify({ ...qualified, approvalSha256: exact.approvalSha256,
    promotionRequest: originalBinding, promotionRunId: exact.originalRunId,
    promotionRunAttempt: exact.originalRunAttempt, files: inventory }, null, 2) + '\n');
  if (!expected.equals(evidence.receiptBytes)) fail('existing receipt differs from the original verified build or inventory');
  return { commitSha: exact.deploymentSha, receiptBytes: evidence.receiptBytes };
}

export function isCompletionWrite(method, route, body, approval, draftId) {
  if (method === 'POST' && route === '/git/refs') {
    return body?.ref === 'refs/tags/' + completionTag && body.sha === approval.publicCandidateSha;
  }
  if (method === 'POST' && route === '/releases') {
    return body?.tag_name === completionTag && body.target_commitish === approval.publicCandidateSha && body.draft === true;
  }
  return method === 'PATCH' && Number.isSafeInteger(draftId) && route === '/releases/' + draftId && body?.draft === false;
}
