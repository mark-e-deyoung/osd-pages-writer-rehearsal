// Trusted control code only. No candidate checkout, package install, build,
// shell expansion, candidate script, or private credential enters this process.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { digest, repository, validateApproval, verifyPromotion } from './verify-public-promotion.mjs';
import { promotionRequestPath, resolvePromotionRequest } from './promotion-request.mjs';
import { collectCompletionEvidence, completionPath, completionTag, isCompletionWrite,
  resolveFixtureCompletion, verifyExistingReceipt } from './fixture-release-completion.mjs';

const mode = process.argv[2];
let completion = null;
let completionDraftId = null;
const fail = message => { throw new Error('public promotion: ' + message); };
const hex = (value, size) => typeof value === 'string' && new RegExp(`^[0-9a-f]{${size}}$`).test(value);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const apiRoot = `https://api.github.com/repos/${repository}`;
const readToken = process.env.GITHUB_TOKEN;
const publisherToken = process.env.OSD_PUBLISHER_TOKEN;
const controlSha = process.env.GITHUB_SHA;
const evidence = fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'osd-promotion-'));
const pause = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
const save = (name, value) => fs.writeFileSync(path.join(evidence, name), JSON.stringify(value, null, 2) + '\n', { flag: 'wx' });
const header = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
const readHeaders = { ...header, Authorization: `Bearer ${readToken}` };
const publisherHeaders = { ...header, Authorization: `Bearer ${publisherToken}` };

async function api(route, { method = 'GET', body, missing = false } = {}) {
  if (!route.startsWith('/') || route.includes('://')) fail('invalid fixed-repository API route');
  if (method !== 'GET' && mode !== 'deploy') fail('write attempted by read-only validator');
  if (method !== 'GET' && completion && !isCompletionWrite(method, route, body, approval, completionDraftId)) {
    fail('fixture completion allows only exact tag and release writes');
  }
  const credentials = method === 'GET' ? readHeaders : publisherHeaders;
  const response = await fetch(apiRoot + route, { method, headers: { ...credentials, 'Content-Type': 'application/json' },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }), redirect: 'error', signal: AbortSignal.timeout(60000) });
  if (missing && response.status === 404) return null;
  if (!response.ok) fail(`GitHub ${method} ${route.split('?')[0]} failed (${response.status}); reconcile any already recorded mutation`);
  return response.status === 204 ? null : response.json();
}

async function allPages(route, key) {
  const list = [];
  let expected;
  for (let page = 1; page <= 20; page++) {
    const value = await api(`${route}${route.includes('?') ? '&' : '?'}per_page=100&page=${page}`);
    if (!Array.isArray(value[key]) || !Number.isSafeInteger(value.total_count)) fail('invalid provider inventory');
    if (expected === undefined) expected = value.total_count;
    if (expected !== value.total_count || expected > 1000) fail('changing or excessive provider inventory');
    list.push(...value[key]);
    if (list.length === expected) return { total_count: expected, [key]: list };
    if (list.length > expected || value[key].length === 0) fail('incomplete provider inventory');
  }
  fail('provider inventory pagination did not converge');
}

async function archiveBytes(artifact) {
  const response = await fetch(apiRoot + `/actions/artifacts/${artifact.id}/zip`, {
    headers: readHeaders, redirect: 'manual', signal: AbortSignal.timeout(60000),
  });
  if (response.status !== 302) fail('expected GitHub artifact redirect');
  const location = new URL(response.headers.get('location'));
  if (location.protocol !== 'https:' || location.username || location.password) fail('unsafe artifact redirect');
  // Never forward the GitHub bearer token to the signed artifact storage URL.
  const download = await fetch(location, { redirect: 'error', signal: AbortSignal.timeout(60000) });
  if (!download.ok || !download.body) fail('artifact download failed');
  const chunks = [];
  let bytes = 0;
  for await (const chunk of download.body) {
    bytes += chunk.length;
    if (bytes > 32 * 1024 * 1024 || bytes > artifact.size_in_bytes) fail('artifact archive exceeds provider size');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function requireRule(rules, type, predicate = () => true) {
  if (!Array.isArray(rules) || !rules.some(rule => rule.type === type && predicate(rule.parameters ?? {}))) {
    fail(`required active control rule absent: ${type}`);
  }
}

function observeControlRuleSeparation(rules) {
  if (!Array.isArray(rules) || rules.some(rule => !Number.isSafeInteger(rule.ruleset_id) || rule.ruleset_id <= 0)) {
    fail('control rules must identify their native enforcing rulesets');
  }
  const updateRules = rules.filter(rule => rule.type === 'update');
  requireRule(updateRules, 'update', params => params.update_allows_fetch_and_merge !== true);
  const updateRulesetIds = new Set(updateRules.map(rule => rule.ruleset_id));
  const qualityIds = [...new Set(rules.map(rule => rule.ruleset_id))].filter(id => !updateRulesetIds.has(id));
  const qualityRulesetId = qualityIds.find(id => {
    const group = rules.filter(rule => rule.ruleset_id === id);
    const has = (type, predicate = () => true) => group.some(rule => rule.type === type && predicate(rule.parameters ?? {}));
    return has('pull_request', params => Number.isSafeInteger(params.required_approving_review_count) &&
      params.required_approving_review_count >= 0 && params.required_review_thread_resolution === true) &&
      has('required_status_checks', params => params.strict_required_status_checks_policy === true &&
        params.required_status_checks?.some(check => check.context === 'Release control safety')) &&
      has('non_fast_forward') && has('deletion');
  });
  if (qualityRulesetId === undefined) fail('required control quality rules must be separate from update-bypass rules');
  // The metadata-read endpoint does not expose bypass actors. A private
  // administrator observation must separately establish owner PR-only bypass
  // on the update ruleset and NO bypass on this quality ruleset before enablement.
  return { updateRulesetIds: [...updateRulesetIds].sort((a, b) => a - b), qualityRulesetId };
}

async function observeControl(candidateRef, expectedHead) {
  const [control, deployment, candidate, controlRules, candidateRules] = await Promise.all([
    api('/branches/release-control'), api('/branches/gh-pages'), api('/branches/' + encodeURIComponent(candidateRef)),
    api('/rules/branches/release-control'), api('/rules/branches/' + encodeURIComponent(candidateRef)),
  ]);
  if (control.protected !== true || control.commit?.sha !== controlSha || deployment.protected !== true) {
    fail('unprotected control/deployment branch or control changed after dispatch');
  }
  const controlRuleSeparation = observeControlRuleSeparation(controlRules);
  requireRule(candidateRules, 'update', params => params.update_allows_fetch_and_merge !== true);
  for (const name of ['non_fast_forward', 'deletion']) requireRule(candidateRules, name);
  if (candidate.commit?.sha !== approval.publicCandidateSha || deployment.commit?.sha !== expectedHead) {
    fail('immutable candidate changed or deployment predecessor changed');
  }
  return { repository, ref: 'refs/heads/release-control', refProtected: true, commitSha: controlSha,
    deploymentHead: deployment.commit.sha, observedControlRules: controlRules, observedCandidateRules: candidateRules,
    controlRuleSeparation };
}

async function githubBlob(route) {
  const data = await api(route);
  if (data.type !== 'file' || data.encoding !== 'base64' || typeof data.content !== 'string') fail('expected exact GitHub file');
  return Buffer.from(data.content, 'base64');
}

async function createBlob(bytes) {
  const expected = createHash('sha1').update(`blob ${bytes.length}\0`).update(bytes).digest('hex');
  const result = await api('/git/blobs', { method: 'POST', body: { content: bytes.toString('base64'), encoding: 'base64' } });
  if (result.sha !== expected) fail('GitHub blob differs from exact materialized bytes');
  return result.sha;
}

async function commitExactSite(siteRoot, qualified, inventory) {
  const before = await api('/git/commits/' + approval.expectedDeploymentHead);
  const tree = await api('/git/trees/' + before.tree.sha);
  if (tree.truncated || !Array.isArray(tree.tree)) fail('incomplete previous deployment tree');
  const preserved = new Set(['.github', 'AGENTS.md', 'README.md', 'CNAME']);
  const entries = tree.tree.filter(entry => preserved.has(entry.path)).map(entry => {
    if ((entry.path === '.github' && (entry.type !== 'tree' || entry.mode !== '040000')) ||
        (entry.path !== '.github' && (entry.type !== 'blob' || entry.mode !== '100644'))) fail('unsafe existing control path');
    return { path: entry.path, mode: entry.mode, type: entry.type, sha: entry.sha };
  });
  for (const file of inventory) {
    const bytes = fs.readFileSync(path.join(siteRoot, file.path));
    if (bytes.length !== file.bytes || digest(bytes) !== file.sha256) fail('materialized payload changed before publication');
    entries.push({ path: file.path, mode: '100644', type: 'blob', sha: await createBlob(bytes) });
  }
  const receiptBytes = Buffer.from(JSON.stringify({ ...qualified, approvalSha256: approvalSha, promotionRequest: requestBinding,
    promotionRunId: Number(process.env.GITHUB_RUN_ID), promotionRunAttempt: Number(process.env.GITHUB_RUN_ATTEMPT),
    files: inventory }, null, 2) + '\n');
  entries.push({ path: 'PUBLIC-DEPLOYMENT-RECEIPT.json', mode: '100644', type: 'blob', sha: await createBlob(receiptBytes) });
  const materializedTree = await api('/git/trees', { method: 'POST', body: { tree: entries } });
  if (!hex(materializedTree.sha, 40)) fail('missing deployment tree');
  const commit = await api('/git/commits', { method: 'POST', body: {
    message: `deploy: candidate ${approval.publicCandidateSha} artifact ${approval.bundleSha256}`,
    tree: materializedTree.sha, parents: [approval.expectedDeploymentHead],
  } });
  if (!hex(commit.sha, 40) || commit.parents?.length !== 1 || commit.parents[0].sha !== approval.expectedDeploymentHead) {
    fail('deployment commit does not preserve exact predecessor');
  }
  save('prepared-deployment.json', { commit: commit.sha, tree: materializedTree.sha,
    expectedPredecessor: approval.expectedDeploymentHead, receiptSha256: digest(receiptBytes) });
  // The commit has exactly the approved old HEAD as its only parent. This
  // ordinary fast-forward update fails on any racing deployment; never force.
  await observeControl(receipt.publicCandidateRef, approval.expectedDeploymentHead);
  const updated = await api('/git/refs/heads/gh-pages', { method: 'PATCH', body: { sha: commit.sha, force: false } });
  if (updated.object?.sha !== commit.sha || (await api('/branches/gh-pages')).commit?.sha !== commit.sha) {
    fail('deployment reference readback mismatch');
  }
  save('published-deployment.json', { commit: commit.sha, predecessor: approval.expectedDeploymentHead,
    candidate: approval.publicCandidateSha, bundleSha256: approval.bundleSha256 });
  return { commitSha: commit.sha, receiptBytes };
}

async function observePages(deployment, inventory) {
  await api('/pages/builds', { method: 'POST', body: {} });
  let built = false;
  for (let attempt = 0; attempt < 30; attempt++) {
    const state = await api('/pages/builds/latest');
    if (state.commit === deployment.commitSha && state.status === 'built') { built = true; break; }
    if (state.commit === deployment.commitSha && state.status === 'errored') fail('Pages build failed after publication');
    await pause(10000);
  }
  if (!built) fail('Pages deployment not observed within bounded wait');
  return verifyServedDeployment(deployment, inventory);
}

async function verifyServedDeployment(deployment, inventory, ordinaryUrl = false) {
  const files = inventory.filter(item => item.path !== '.nojekyll').concat({ path: 'PUBLIC-DEPLOYMENT-RECEIPT.json',
    bytes: deployment.receiptBytes.length, sha256: digest(deployment.receiptBytes) });
  let observed = false;
  for (let attempt = 0; attempt < 12; attempt++) {
    const results = await Promise.all(files.map(async file => {
      const suffix = ordinaryUrl ? '' : '?release=' + deployment.commitSha;
      const url = `https://mark-e-deyoung.github.io/osd-pages-writer-rehearsal/${file.path.split('/').map(encodeURIComponent).join('/')}${suffix}`;
      const response = await fetch(url, { redirect: 'error', cache: 'no-store', signal: AbortSignal.timeout(30000) });
      if (!response.ok) return false;
      const bytes = new Uint8Array(await response.arrayBuffer());
      return bytes.length === file.bytes && digest(bytes) === file.sha256;
    }));
    if (results.every(Boolean)) { observed = true; break; }
    await pause(10000);
  }
  if (!observed) fail('served files do not yet match the exact approved artifact');
  const result = { schemaVersion: 1, status: 'DEPLOYED_AND_SERVED_BYTES_VERIFIED', publicRepository: repository,
    deploymentCommitSha: deployment.commitSha, publicCandidateSha: approval.publicCandidateSha,
    bundleSha256: approval.bundleSha256, approvalSha256: approvalSha,
    observedFiles: files.length, observedAt: new Date().toISOString() };
  save('deployment-observation.json', result);
  return result;
}

async function publishRelease(version, deployment, observation, notes) {
  const tag = 'v' + version;
  const tagRef = 'refs/tags/' + tag;
  const requireExactTag = async () => {
    const observed = await api('/git/ref/tags/' + tag);
    if (observed.ref !== tagRef || observed.object?.type !== 'commit' ||
        observed.object.sha !== approval.publicCandidateSha) {
      fail('release tag differs from the exact approved candidate; reconcile recorded partial publication');
    }
  };
  // target_commitish is ignored by GitHub if another actor creates the tag
  // after preflight. Create the lightweight ref explicitly: POST is create-only
  // and fails on an existing ref. Never update, force, or adopt a racing tag.
  save('prepared-release-tag.json', { ref: tagRef, publicCandidateSha: approval.publicCandidateSha });
  const createdTag = await api('/git/refs', { method: 'POST', body: {
    ref: tagRef, sha: approval.publicCandidateSha,
  } });
  if (createdTag.ref !== tagRef || createdTag.object?.type !== 'commit' ||
      createdTag.object.sha !== approval.publicCandidateSha) fail('created release tag identity mismatch');
  save('created-release-tag.json', { ref: tagRef, publicCandidateSha: approval.publicCandidateSha });
  await requireExactTag();
  const created = await api('/releases', { method: 'POST', body: { tag_name: tag,
    target_commitish: approval.publicCandidateSha, name: `Open Space Duel ${version}`,
    body: notes, draft: true, prerelease: version.includes('-') } });
  if (!Number.isSafeInteger(created.id) || created.draft !== true) fail('draft release creation did not return identity');
  if (completion) completionDraftId = created.id;
  save('draft-release.json', { id: created.id, tag, target: approval.publicCandidateSha });
  await requireExactTag();
  const assets = new Map([
    ['osd-spa.tar.gz', bundle], ['osd-spa-build-artifact.zip', archive],
    ['PUBLIC-BUILD-RECEIPT.json', buildReceiptBytes], ['PUBLIC-RELEASE-APPROVAL.json', approvalBytes],
    ['PUBLIC-DEPLOYMENT-RECEIPT.json', deployment.receiptBytes],
    ['PUBLIC-DEPLOYMENT-OBSERVATION.json', Buffer.from(JSON.stringify(observation, null, 2) + '\n')],
  ]);
  for (const [name, bytes] of assets) {
    const response = await fetch(`https://uploads.github.com/repos/${repository}/releases/${created.id}/assets?name=${encodeURIComponent(name)}`, {
      method: 'POST', headers: { ...publisherHeaders, 'Content-Type': 'application/octet-stream' }, body: bytes,
      redirect: 'error', signal: AbortSignal.timeout(60000),
    });
    if (!response.ok) fail(`release asset upload failed (${response.status}); draft remains for reconciliation`);
    const asset = await response.json();
    if (asset.size !== bytes.length || asset.digest !== `sha256:${digest(bytes)}`) fail('release asset identity mismatch');
  }
  await requireExactTag();
  const released = await api('/releases/' + created.id, { method: 'PATCH', body: { draft: false } });
  if (released.draft !== false || released.tag_name !== tag) fail('release publication readback mismatch');
  save('release-publication-response.json', { id: released.id, url: released.html_url, tag,
    publicCandidateSha: approval.publicCandidateSha, bundleSha256: approval.bundleSha256 });
  await requireExactTag();
  save('published-release.json', { id: released.id, url: released.html_url, tag,
    publicCandidateSha: approval.publicCandidateSha, bundleSha256: approval.bundleSha256 });
}

if (!['verify', 'deploy'].includes(mode) || !readToken || !hex(controlSha, 40)) fail('invalid promotion mode, read token, or control identity');
if (mode === 'deploy' && (!publisherToken || publisherToken === readToken)) fail('deploy requires a distinct publisher token');
if (mode === 'verify' && publisherToken) fail('read-only verification must not receive a publisher token');
const checkoutSha = execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim();
const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH));
const pushed = process.env.GITHUB_EVENT_NAME === 'push';
const requestBinding = resolvePromotionRequest({ environment: process.env, checkoutSha, event,
  requestBytes: pushed ? fs.readFileSync(path.join(root, promotionRequestPath)) : null,
  committedRequestBytes: pushed ? execFileSync('git', ['cat-file', 'blob', `${controlSha}:${promotionRequestPath}`],
    { cwd: root, maxBuffer: 1024 }) : null });
const approvalSha = requestBinding.approvalSha256;
if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `evidence_path=${evidence}\n`);
if (pushed && fs.existsSync(path.join(root, completionPath))) {
  if (!hex(event.before, 40)) fail('invalid prior control identity for completion marker');
  const currentMarker = fs.readFileSync(path.join(root, completionPath));
  const checkedMarker = execFileSync('git', ['cat-file', 'blob', `${controlSha}:${completionPath}`], { cwd: root, maxBuffer: 2048 });
  if (!currentMarker.equals(checkedMarker)) fail('completion marker differs from exact control Git blob');
  const previous = await api('/contents/' + completionPath + '?ref=' + event.before, { missing: true });
  if (previous && (previous.type !== 'file' || previous.encoding !== 'base64' || typeof previous.content !== 'string')) {
    fail('invalid previous completion marker source');
  }
  completion = resolveFixtureCompletion({ repository, before: event.before, marker: checkedMarker,
    previousMarker: previous ? Buffer.from(previous.content, 'base64') : null, requestBinding });
}
if (mode === 'deploy' && (completion || process.env.OSD_FIXTURE_COMPLETION_EXPECTED === 'true') &&
    Boolean(completion) !== (process.env.OSD_FIXTURE_COMPLETION_EXPECTED === 'true')) {
  fail('publisher credential mode differs from the read-only verification');
}
if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `completion=${Boolean(completion)}\n`);
save('promotion-request-observation.json', requestBinding);

const approvalBytes = fs.readFileSync(path.join(root, '.github/release-approvals', approvalSha + '.json'));
if (digest(approvalBytes) !== approvalSha) fail('approval path does not bind exact decision bytes');
const approval = validateApproval(JSON.parse(approvalBytes));
const run = await api(`/actions/runs/${approval.workflowRunId}/attempts/${approval.workflowRunAttempt}`);
const jobs = await allPages(`/actions/runs/${approval.workflowRunId}/attempts/${approval.workflowRunAttempt}/jobs`, 'jobs');
const artifacts = await allPages(`/actions/runs/${approval.workflowRunId}/artifacts`, 'artifacts');
const matches = artifacts.artifacts.filter(item => item.id === approval.artifactId);
if (matches.length !== 1) fail('exact approved artifact is absent or ambiguous');
const artifact = matches[0];
if (artifact.digest !== `sha256:${approval.artifactArchiveSha256}` || artifact.expired !== false) fail('approved artifact changed or expired');
const archive = await archiveBytes(artifact);
if (archive.length !== artifact.size_in_bytes || digest(archive) !== approval.artifactArchiveSha256) fail('artifact ZIP bytes mismatch');
const archivePath = path.join(evidence, 'artifact.zip');
fs.writeFileSync(archivePath, archive, { flag: 'wx', mode: 0o600 });
const unpacked = path.join(evidence, 'unpacked');
execFileSync('python3', [path.join(root, '.github/public-tests/safe-public-artifact.py'), archivePath, unpacked], { stdio: 'inherit' });
const buildReceiptBytes = fs.readFileSync(path.join(unpacked, 'artifact/PUBLIC-BUILD-RECEIPT.json'));
const receipt = JSON.parse(buildReceiptBytes);
const bundle = fs.readFileSync(path.join(unpacked, 'artifact/osd-spa.tar.gz'));
const inventory = JSON.parse(fs.readFileSync(path.join(unpacked, 'SITE-INVENTORY.json')));
if (typeof receipt.publicCandidateRef !== 'string' || !/^candidate\/[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(receipt.publicCandidateRef) ||
    receipt.publicCandidateRef.includes('..') || receipt.publicCandidateRef.includes('//')) fail('invalid candidate ref');
const control = await observeControl(receipt.publicCandidateRef, completion?.deploymentSha ?? approval.expectedDeploymentHead);
let original = null;
if (completion) {
  if (approval.operation !== 'release' || approval.expectedDeploymentHead !== completion.deploymentParentSha) {
    fail('completion approval must name the original release predecessor');
  }
  original = await collectCompletionEvidence({ exact: completion, api, allPages, githubBlob });
}
let knownGood = null;
if (approval.operation === 'rollback') {
  knownGood = { commitSha: approval.knownGood.deploymentCommitSha,
    receiptBytes: await githubBlob(`/contents/PUBLIC-DEPLOYMENT-RECEIPT.json?ref=${approval.knownGood.deploymentCommitSha}`) };
}
// The old approval describes the parent of the verified existing Pages commit.
const qualificationControl = completion ? { ...control,
  commitSha: completion.originalControlSha, deploymentHead: completion.deploymentParentSha } : control;
const qualified = verifyPromotion({ approval, buildReceiptBytes, bundleBytes: bundle,
  artifactArchiveBytes: archive, run, jobs, artifact, control: qualificationControl, knownGood });
const version = JSON.parse(fs.readFileSync(path.join(unpacked, 'site/version.json'))).version;
if (typeof version !== 'string' || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?$/.test(version)) fail('invalid release version');
let notes = null;
if (completion && 'v' + version !== completionTag) fail('completion is restricted to v0.0.4-fixture');
async function requireAbsentRelease() {
  if (await api('/releases/tags/v' + version, { missing: true }) || await api('/git/ref/tags/v' + version, { missing: true })) {
    fail('release or tag already exists; reconcile without overwriting');
  }
}
if (approval.operation === 'release') {
  notes = fs.readFileSync(path.join(root, '.github/release-notes', `v${version}.md`), 'utf8');
  await requireAbsentRelease();
}
save('native-evidence.json', { run, jobs, artifact, control });
save('qualified-promotion.json', qualified);
if (completion) {
  const deployment = verifyExistingReceipt({ exact: completion, evidence: original, qualified, inventory, requestBinding });
  save('fixture-completion-source.json', { ...completion, observedPagesBuild: original.build.url,
    originalRunConclusion: original.run.conclusion, sourceControl: control.commitSha });
  const observation = await verifyServedDeployment(deployment, inventory, true);
  await observeControl(receipt.publicCandidateRef, completion.deploymentSha);
  if (mode === 'deploy') {
    await requireAbsentRelease();
    await publishRelease(version, deployment, observation, notes);
    await observeControl(receipt.publicCandidateRef, completion.deploymentSha);
  }
} else if (mode === 'deploy') {
  const deployment = await commitExactSite(path.join(unpacked, 'site'), qualified, inventory);
  const observation = await observePages(deployment, inventory);
  if (approval.operation === 'release') await publishRelease(version, deployment, observation, notes);
}
console.log(JSON.stringify({ status: completion && mode === 'deploy' ? 'FIXTURE_RELEASE_COMPLETION_COMPLETE' :
  mode === 'deploy' ? 'PROMOTION_COMPLETE' : 'PROMOTION_READ_ONLY_VERIFIED',
  publicCandidateSha: approval.publicCandidateSha, bundleSha256: approval.bundleSha256, evidence }));
