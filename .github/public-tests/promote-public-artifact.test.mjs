// Disposable provider fixture. All GitHub/storage/Pages calls are intercepted;
// these tests cannot contact GitHub or publish a real ref, artifact, or release.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { digest, repository, requiredJobs, workflowPath } from './verify-public-promotion.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const sha = character => character.repeat(40);
const hash = character => character.repeat(64);
const pythonBundle = `import gzip,io,tarfile,sys
from pathlib import Path
root=Path(sys.argv[1]);out=io.BytesIO()
files={'index.html':b'<main>fixture</main>','404.html':b'<main>fixture</main>','version.json':b'{"version":"0.4.0"}', '.nojekyll':b'', 'LICENSE.txt':b'notice', 'THIRD_PARTY_NOTICES.txt':b'notices', 'assets/game.js':b'throw new Error("candidate code must never execute in promotion");'}
with tarfile.open(fileobj=out,mode='w',format=tarfile.GNU_FORMAT) as archive:
 for name,data in files.items():
  member=tarfile.TarInfo('./'+name);member.mode=0o644;member.size=len(data);archive.addfile(member,io.BytesIO(data))
(root/'osd-spa.tar.gz').write_bytes(gzip.compress(out.getvalue(),mtime=0))
`;
const pythonZip = `import zipfile,sys
from pathlib import Path
root=Path(sys.argv[1])
with zipfile.ZipFile(root/'artifact.zip','w') as archive:
 for name in ['osd-spa.tar.gz','PUBLIC-BUILD-RECEIPT.json']: archive.write(root/name,name)
`;

const interceptor = String.raw`
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
const input=JSON.parse(fs.readFileSync(process.env.FIXTURE_INPUT));
const requests=[];const blobs=new Map();let finalTree=[];let head=input.approval.expectedDeploymentHead;let headReads=0;let tag=null;
const digest=b=>crypto.createHash('sha256').update(b).digest('hex');
const answer=(value,status=200,headers={})=>new Response(status===204?null:JSON.stringify(value),{status,headers:{'content-type':'application/json',...headers}});
process.on('exit',()=>fs.writeFileSync(process.env.FIXTURE_LOG,JSON.stringify(requests)));
globalThis.fetch=async function(url,options={}){
 url=new URL(String(url));const method=options.method||'GET';const body=options.body&&typeof options.body==='string'?JSON.parse(options.body):undefined;
 const route=url.pathname.replace('/repos/'+input.repository,'');
 const auth=options.headers?.Authorization;
 const role=auth==='Bearer offline-fixture-reader-token'?'reader':
    auth==='Bearer offline-fixture-publisher-token'?'publisher':auth===undefined?'none':'other';
 requests.push({host:url.hostname,route,method,body,role});
 if(url.hostname==='artifact.example.invalid'){
  assert.equal(options.headers,undefined,'GitHub credential must not follow artifact redirect');
  return new Response(fs.readFileSync(input.archivePath));
 }
 if(url.hostname==='mark-e-deyoung.github.io'){
  assert.equal(role,'none','credentials must not reach public Pages URLs');
  const file=decodeURIComponent(url.pathname.replace('/osd-pages-writer-rehearsal/',''));
  const entry=finalTree.find(item=>item.path===file);assert.ok(entry,'unexpected served path');return new Response(blobs.get(entry.sha));
 }
 if(url.hostname==='uploads.github.com'){
  assert.equal(method,'POST');
  if(role!=='publisher')return answer({message:'unexpected upload credential role'},403);
  const bytes=Buffer.from(options.body);return answer({size:bytes.length,digest:'sha256:'+digest(bytes)});
 }
 assert.equal(url.hostname,'api.github.com','network escape from provider fixture');
 if(role!==(method==='GET'?'reader':'publisher'))return answer({message:'unexpected GitHub API credential role'},403);
 if(route==='/actions/runs/123/attempts/2')return answer(input.run);
 if(route==='/actions/runs/123/attempts/2/jobs')return answer(input.jobs);
 if(route==='/actions/runs/123/artifacts')return answer({total_count:1,artifacts:[input.artifact]});
 if(route==='/actions/artifacts/456/zip')return new Response(null,{status:302,headers:{location:'https://artifact.example.invalid/approved.zip'}});
 if(route==='/branches/release-control')return answer({protected:input.scenario!=='unprotected',commit:{sha:input.controlSha}});
 if(route==='/branches/gh-pages'){
  headReads++;if(input.scenario==='racing-deployment'&&headReads>1)head='9'.repeat(40);return answer({protected:true,commit:{sha:head}});
 }
 if(route.startsWith('/branches/candidate'))return answer({protected:true,commit:{sha:input.approval.publicCandidateSha}});
 if(route==='/rules/branches/release-control')return answer(input.controlRules);
 if(route.startsWith('/rules/branches/candidate'))return answer([{type:'update',parameters:
  input.scenario==='missing-candidate-update-parameter'?{}:{update_allows_fetch_and_merge:input.scenario==='mutable-candidate'}},
  {type:'non_fast_forward'},{type:'deletion'}]);
 if(method==='GET'&&route.startsWith('/releases/tags/'))return answer({},404);
 if(method==='GET'&&route.startsWith('/git/ref/tags/'))return tag?answer(tag):answer({},404);
 if(route==='/git/commits/'+input.approval.expectedDeploymentHead)return answer({tree:{sha:'5'.repeat(40)}});
 if(method==='GET'&&route==='/git/trees/'+'5'.repeat(40))return answer({truncated:false,tree:[
  {path:'.github',type:'tree',mode:'040000',sha:'1'.repeat(40)},
  {path:'README.md',type:'blob',mode:'100644',sha:'2'.repeat(40)},
  {path:'old-generated.js',type:'blob',mode:'100644',sha:'3'.repeat(40)}]});
 if(method==='POST'&&route==='/git/blobs'){
  const bytes=Buffer.from(body.content,'base64');const sha=crypto.createHash('sha1').update('blob '+bytes.length+'\0').update(bytes).digest('hex');blobs.set(sha,bytes);return answer({sha});
 }
 if(method==='POST'&&route==='/git/trees'){
  assert.equal(body.base_tree,undefined,'constructive deployment must start from an empty tree');finalTree=body.tree;
  assert.ok(finalTree.some(x=>x.path==='.github'&&x.sha==='1'.repeat(40)));
  assert.ok(finalTree.some(x=>x.path==='README.md'&&x.sha==='2'.repeat(40)));
  assert.ok(!finalTree.some(x=>x.path==='old-generated.js'));
  return answer({sha:'6'.repeat(40)});
 }
 if(method==='POST'&&route==='/git/commits'){
  assert.deepEqual(body.parents,[input.approval.expectedDeploymentHead]);assert.equal(body.tree,'6'.repeat(40));
  return answer({sha:'7'.repeat(40),parents:[{sha:input.approval.expectedDeploymentHead}]});
 }
 if(method==='PATCH'&&route==='/git/refs/heads/gh-pages'){
  assert.equal(body.force,false);assert.equal(head,input.approval.expectedDeploymentHead);head=body.sha;return answer({object:{sha:head}});
 }
 if(method==='POST'&&route==='/pages/builds'){
  if(input.scenario==='racing-release-tag')tag={ref:'refs/tags/v0.4.0',object:{type:'commit',sha:'8'.repeat(40)}};
  return answer({status:'queued'});
 }
 if(route==='/pages/builds/latest')return answer({status:'built',commit:head});
 if(method==='POST'&&route==='/git/refs'){
  assert.deepEqual(body,{ref:'refs/tags/v0.4.0',sha:input.approval.publicCandidateSha});
  if(tag)return answer({message:'Reference already exists'},422);
  tag={ref:body.ref,object:{type:'commit',sha:body.sha}};
  return answer(tag,201);
 }
 if(method==='POST'&&route==='/releases'){
  assert.equal(body.draft,true);assert.equal(body.target_commitish,input.approval.publicCandidateSha);
  // GitHub ignores target_commitish when the tag already exists.
  tag??={ref:'refs/tags/v0.4.0',object:{type:'commit',sha:body.target_commitish}};
  if(input.scenario==='tag-changed-after-draft')tag.object.sha='8'.repeat(40);
  return answer({id:99,draft:true,tag_name:'v0.4.0',target_commitish:body.target_commitish});
 }
 if(method==='PATCH'&&route==='/releases/99'){
  if(input.scenario==='tag-changed-after-publication')tag.object.sha='8'.repeat(40);
  return answer({id:99,draft:false,tag_name:'v0.4.0',html_url:'https://github.com/'+input.repository+'/releases/tag/v0.4.0'});
 }
 throw new Error('Unexpected provider route '+method+' '+route);
};
`;

function fixture(scenario = 'accepted') {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'osd-promoter-test-'));
  const control = path.join(directory, 'control');
  const scripts = path.join(control, '.github/public-tests');
  fs.mkdirSync(scripts, { recursive: true });
  for (const file of ['promote-public-artifact.mjs', 'promotion-request.mjs', 'fixture-release-completion.mjs', 'verify-public-promotion.mjs', 'safe-public-artifact.py']) fs.copyFileSync(path.join(here, file), path.join(scripts, file));
  execFileSync('python3', ['-c', pythonBundle, directory]);
  const bundle = fs.readFileSync(path.join(directory, 'osd-spa.tar.gz'));
  const receipt = { schemaVersion: 1, publicRepository: repository, publicCandidateRef: 'candidate/fixture', publicCandidateSha: sha('a'),
    qualificationClass: 'private-required', publicManifestSha256: hash('b'), projectionPolicySha256: hash('c'),
    promotionPolicySha256: hash('d'), bundleSha256: digest(bundle), publicWorkflowSha: sha('e'),
    workflowName: 'Public candidate LRO', workflowRunId: 123, workflowRunAttempt: 2 };
  const receiptBytes = Buffer.from(JSON.stringify(receipt) + '\n');
  fs.writeFileSync(path.join(directory, 'PUBLIC-BUILD-RECEIPT.json'), receiptBytes);
  execFileSync('python3', ['-c', pythonZip, directory]);
  const archivePath = path.join(directory, 'artifact.zip');
  const archive = fs.readFileSync(archivePath);
  const approval = { schemaVersion: 1, decision: 'approved', operation: 'release', publicRepository: repository,
    qualificationClass: 'private-required', publicCandidateSha: sha('a'), publicManifestSha256: hash('b'),
    projectionPolicySha256: hash('c'), promotionPolicySha256: hash('d'), bundleSha256: digest(bundle),
    publicWorkflowSha: sha('e'), workflowRunId: 123, workflowRunAttempt: 2, artifactId: 456,
    artifactArchiveSha256: digest(archive), buildReceiptSha256: digest(receiptBytes), expectedDeploymentHead: sha('f'),
    gates: { rights: 'cleared', sourceBoundary: 'approved', privateQualification: 'passed' }, knownGood: null };
  const approvalBytes = Buffer.from(JSON.stringify(approval) + '\n');
  const approvalSha = digest(approvalBytes);
  fs.mkdirSync(path.join(control, '.github/release-approvals'));
  fs.writeFileSync(path.join(control, '.github/release-approvals', approvalSha + '.json'), approvalBytes);
  fs.mkdirSync(path.join(control, '.github/release-notes'));
  fs.writeFileSync(path.join(control, '.github/release-notes/v0.4.0.md'), 'Synthetic public fixture release.');
  fs.writeFileSync(path.join(control, '.github/promotion-request.json'), JSON.stringify({ schemaVersion: 1, approvalSha256: approvalSha }, null, 2) + '\n');
  const git = args => execFileSync('git', args, { cwd: control, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  git(['init', '--quiet']); git(['add', '.github']);
  git(['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', '-c', 'commit.gpgsign=false', 'commit', '--quiet', '-m', 'synthetic trusted control']);
  const controlSha = git(['rev-parse', 'HEAD']);
  const input = { repository, scenario, archivePath, approval, controlSha,
    run: { id: 123, run_attempt: 2, repository: { full_name: repository }, head_repository: { full_name: repository },
      head_sha: sha('e'), head_branch: 'release-control', path: workflowPath, event: 'push', status: 'completed', conclusion: 'success' },
    jobs: { total_count: requiredJobs.length, jobs: requiredJobs.map((name, index) => ({ id: index + 1, name,
      run_id: 123, run_attempt: 2, head_sha: sha('e'), status: 'completed', conclusion: scenario === 'failed-gate' && index === requiredJobs.length - 1 ? 'failure' : 'success' })) },
    artifact: { id: 456, name: 'osd-spa-build', expired: false, size_in_bytes: archive.length,
      digest: `sha256:${digest(archive)}`, workflow_run: { id: 123, head_sha: sha('e'), head_branch: 'release-control' } },
    controlRules: [
      { ruleset_id: 17, type: 'update', parameters: { update_allows_fetch_and_merge: false } },
      { ruleset_id: 23, type: 'pull_request', parameters: { required_approving_review_count: 0, required_review_thread_resolution: true } },
      { ruleset_id: 23, type: 'required_status_checks', parameters: { strict_required_status_checks_policy: true,
        required_status_checks: [{ context: 'Release control safety' }] } },
      { ruleset_id: 23, type: 'deletion' }, { ruleset_id: 23, type: 'non_fast_forward' }],
  };
  if (scenario === 'merged-control-bypass') for (const rule of input.controlRules) rule.ruleset_id = 17;
  if (scenario === 'missing-control-update') input.controlRules = input.controlRules.filter(rule => rule.type !== 'update');
  if (scenario === 'mutable-control-update') input.controlRules[0].parameters.update_allows_fetch_and_merge = true;
  if (scenario === 'missing-control-ruleset-identities') for (const rule of input.controlRules) delete rule.ruleset_id;
  if (scenario === 'missing-control-pr') input.controlRules = input.controlRules.filter(rule => rule.type !== 'pull_request');
  if (scenario === 'missing-control-check') input.controlRules = input.controlRules.filter(rule => rule.type !== 'required_status_checks');
  if (scenario === 'stricter-existing-reviews') input.controlRules[1].parameters.required_approving_review_count = 2;
  const eventPath = path.join(directory, 'event.json');
  const dispatch = scenario === 'optional-dispatch';
  fs.writeFileSync(eventPath, JSON.stringify({ repository: { full_name: repository, private: false },
    sender: { login: 'mark-e-deyoung', id: 1854350 },
    ...(dispatch ? { ref: 'release-control', inputs: { approval_sha256: approvalSha } } :
      { ref: 'refs/heads/release-control', after: controlSha, created: false, deleted: false }) }));
  const inputPath = path.join(directory, 'input.json');
  const log = path.join(directory, 'requests.json');
  const preload = path.join(directory, 'intercept.mjs');
  fs.writeFileSync(inputPath, JSON.stringify(input)); fs.writeFileSync(preload, interceptor);
  return { directory, run(mode, environment = {}) {
    const result = spawnSync(process.execPath, ['--import', preload, path.join(scripts, 'promote-public-artifact.mjs'), mode], {
      cwd: control, encoding: 'utf8', env: { ...process.env, GITHUB_TOKEN: 'offline-fixture-reader-token',
        OSD_PUBLISHER_TOKEN: mode === 'deploy' ? 'offline-fixture-publisher-token' : '', GITHUB_SHA: controlSha,
        APPROVAL_SHA256: dispatch ? approvalSha : '', GITHUB_REPOSITORY: repository, GITHUB_REF: 'refs/heads/release-control', GITHUB_REF_PROTECTED: 'true',
        GITHUB_WORKFLOW_REF: `${repository}/.github/workflows/public-promote-exact.yml@refs/heads/release-control`,
        GITHUB_WORKFLOW_SHA: controlSha, GITHUB_ACTOR: 'mark-e-deyoung', GITHUB_ACTOR_ID: '1854350', GITHUB_TRIGGERING_ACTOR: 'mark-e-deyoung',
        GITHUB_EVENT_NAME: dispatch ? 'workflow_dispatch' : 'push', GITHUB_EVENT_PATH: eventPath,
        GITHUB_RUN_ID: '900', GITHUB_RUN_ATTEMPT: '1', RUNNER_TEMP: directory, FIXTURE_INPUT: inputPath, FIXTURE_LOG: log, ...environment },
    });
    const evidence = fs.readdirSync(directory).filter(name => name.startsWith('osd-promotion-'))
      .flatMap(name => fs.readdirSync(path.join(directory, name)).filter(file => file.endsWith('.json')));
    return { ...result, requests: JSON.parse(fs.readFileSync(log)), evidence };
  } };
}

test('complete read-only qualification makes no provider mutation', () => {
  const f = fixture();
  try {
    const result = f.run('verify');
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /PROMOTION_READ_ONLY_VERIFIED/);
    assert.ok(result.requests.every(request => request.method === 'GET'));
    assert.ok(result.requests.every(request => request.role === (request.host === 'api.github.com' ? 'reader' : 'none')));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('complete writer publishes exact inert bytes with an ordinary predecessor-bound update', () => {
  const f = fixture();
  try {
    const result = f.run('deploy');
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /PROMOTION_COMPLETE/);
    const writes = result.requests.filter(request => request.route === '/git/refs/heads/gh-pages');
    assert.equal(writes.length, 1); assert.equal(writes[0].body.force, false);
    assert.equal(result.requests.filter(request => request.method === 'POST' && request.route === '/git/refs').length, 1);
    assert.ok(result.requests.filter(request => request.method === 'GET' && request.route === '/git/ref/tags/v0.4.0').length >= 5);
    assert.equal(result.requests.filter(request => request.host === 'uploads.github.com').length, 6);
    for (const request of result.requests) {
      if (request.host === 'api.github.com') assert.equal(request.role, request.method === 'GET' ? 'reader' : 'publisher');
      else if (request.host === 'uploads.github.com') assert.equal(request.role, 'publisher');
      else assert.equal(request.role, 'none');
    }
    assert.ok(result.requests.some(request => request.route === '/releases/99' && request.body.draft === false));
    assert.ok(result.evidence.includes('created-release-tag.json'));
    assert.ok(result.evidence.includes('published-release.json'));
    assert.ok(result.evidence.includes('promotion-request-observation.json'));
    assert.ok(!result.requests.some(request => request.method !== 'GET' &&
      (request.route.startsWith('/git/refs/heads/release-control') || request.route.startsWith('/contents/') ||
       request.route.startsWith('/rulesets') || request.route.startsWith('/pulls'))));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('invalid credential roles fail before contacting any provider', () => {
  const f = fixture();
  try {
    for (const [mode, env] of [
      ['deploy', { OSD_PUBLISHER_TOKEN: '' }],
      ['deploy', { OSD_PUBLISHER_TOKEN: 'offline-fixture-reader-token' }],
      ['verify', { OSD_PUBLISHER_TOKEN: 'offline-fixture-publisher-token' }],
    ]) {
      const result = f.run(mode, env);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, /publisher token/);
      assert.equal(result.requests.length, 0);
    }
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('provider refuses a publisher credential on the first read', () => {
  const f = fixture();
  try {
    const result = f.run('deploy', { GITHUB_TOKEN: 'offline-fixture-publisher-token',
      OSD_PUBLISHER_TOKEN: 'offline-fixture-other-token' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /GitHub GET .* failed \(403\)/);
    assert.equal(result.requests.length, 1);
    assert.equal(result.requests[0].method, 'GET');
    assert.equal(result.requests[0].role, 'publisher');
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('provider refuses an unauthorized credential on the first write without changing a ref', () => {
  const f = fixture();
  try {
    const result = f.run('deploy', { OSD_PUBLISHER_TOKEN: 'offline-fixture-other-token' });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /GitHub POST \/git\/blobs failed \(403\)/);
    const writes = result.requests.filter(request => request.method !== 'GET');
    assert.equal(writes.length, 1);
    assert.equal(writes[0].route, '/git/blobs');
    assert.equal(writes[0].role, 'other');
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

for (const scenario of ['unprotected', 'failed-gate', 'mutable-candidate',
  'merged-control-bypass', 'missing-control-update', 'mutable-control-update', 'missing-control-ruleset-identities',
  'missing-control-pr', 'missing-control-check']) test(`writer refuses ${scenario} before any provider write`, () => {
  const f = fixture(scenario);
  try {
    const result = f.run('deploy');
    assert.notEqual(result.status, 0);
    assert.ok(result.requests.every(request => request.method === 'GET'));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

for (const scenario of ['stricter-existing-reviews', 'optional-dispatch', 'missing-candidate-update-parameter']) test(`read-only verifier accepts ${scenario} without provider writes`, () => {
  const f = fixture(scenario);
  try {
    const result = f.run('verify');
    assert.equal(result.status, 0, result.stderr);
    assert.ok(result.requests.every(request => request.method === 'GET'));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

for (const [name, environment] of [
  ['wrong actor', { GITHUB_ACTOR: 'someone-else' }],
  ['foreign rerun actor', { GITHUB_TRIGGERING_ACTOR: 'someone-else' }],
  ['wrong ref', { GITHUB_REF: 'refs/heads/gh-pages' }],
  ['unprotected context', { GITHUB_REF_PROTECTED: 'false' }],
  ['dispatch input on push', { APPROVAL_SHA256: 'a'.repeat(64) }],
]) test(`writer rejects ${name} before any provider access`, () => {
  const f = fixture();
  try {
    const result = f.run('deploy', environment);
    assert.notEqual(result.status, 0);
    assert.equal(result.requests.length, 0);
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('racing deployment refuses ref update, Pages build and release creation', () => {
  const f = fixture('racing-deployment');
  try {
    const result = f.run('deploy');
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /deployment predecessor changed/);
    assert.ok(!result.requests.some(request => request.method !== 'GET' &&
      (request.route.startsWith('/git/refs') || request.route.startsWith('/pages') || request.route.startsWith('/releases'))));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('tag created by a racing publisher refuses release creation without overwriting the tag', () => {
  const f = fixture('racing-release-tag');
  try {
    const result = f.run('deploy');
    assert.notEqual(result.status, 0, 'an unapproved existing tag must not be published');
    assert.ok(!result.requests.some(request => request.method !== 'GET' && request.route.startsWith('/releases')));
    assert.ok(!result.requests.some(request => request.method === 'PATCH' && request.route.startsWith('/git/refs/tags/')));
    assert.ok(result.evidence.includes('published-deployment.json'));
    assert.ok(result.evidence.includes('prepared-release-tag.json'));
    assert.ok(!result.evidence.includes('created-release-tag.json'));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('changed tag after draft creation refuses release publication', () => {
  const f = fixture('tag-changed-after-draft');
  try {
    const result = f.run('deploy');
    assert.notEqual(result.status, 0);
    assert.ok(!result.requests.some(request => request.method === 'PATCH' && request.route === '/releases/99'));
    assert.ok(result.evidence.includes('draft-release.json'));
    assert.ok(!result.evidence.includes('published-release.json'));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});

test('changed tag during publication is reported as partial failure rather than accepted', () => {
  const f = fixture('tag-changed-after-publication');
  try {
    const result = f.run('deploy');
    assert.notEqual(result.status, 0);
    assert.doesNotMatch(result.stdout, /PROMOTION_COMPLETE/);
    assert.ok(result.requests.some(request => request.method === 'PATCH' && request.route === '/releases/99'));
    assert.ok(result.evidence.includes('release-publication-response.json'));
    assert.ok(!result.evidence.includes('published-release.json'));
  } finally { fs.rmSync(f.directory, { recursive: true, force: true }); }
});
