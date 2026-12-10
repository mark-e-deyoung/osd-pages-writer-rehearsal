import test from 'node:test';
import assert from 'node:assert/strict';
import { digest, repository } from './verify-public-promotion.mjs';
import { parsePromotionRequest, promotionRequestPath, promotionWorkflowRef, resolvePromotionRequest } from './promotion-request.mjs';

const approval = 'a'.repeat(64);
const control = 'b'.repeat(40);
const canonical = value => Buffer.from(JSON.stringify(value, null, 2) + '\n');
const document = () => canonical({ schemaVersion: 1, approvalSha256: approval });
function fixture(eventName = 'push') {
  const requestBytes = eventName === 'push' ? document() : null;
  return { environment: { GITHUB_REPOSITORY: repository, GITHUB_REF: 'refs/heads/release-control',
    GITHUB_REF_PROTECTED: 'true', GITHUB_SHA: control, GITHUB_WORKFLOW_SHA: control,
    GITHUB_WORKFLOW_REF: promotionWorkflowRef, GITHUB_ACTOR: 'mark-e-deyoung', GITHUB_ACTOR_ID: '1854350',
    GITHUB_TRIGGERING_ACTOR: 'mark-e-deyoung', GITHUB_EVENT_NAME: eventName,
    APPROVAL_SHA256: eventName === 'push' ? '' : approval }, checkoutSha: control,
  event: { repository: { full_name: repository, private: false }, sender: { login: 'mark-e-deyoung', id: 1854350 },
    ...(eventName === 'push' ? { ref: 'refs/heads/release-control', after: control, created: false, deleted: false } :
      { ref: 'release-control', inputs: { approval_sha256: approval } }) },
  requestBytes, committedRequestBytes: requestBytes === null ? null : Buffer.from(requestBytes) };
}

test('exact canonical two-field request binds the approval digest', () => {
  assert.deepEqual(parsePromotionRequest(document()), { schemaVersion: 1, approvalSha256: approval });
});

for (const [name, bytes] of [
  ['duplicate schemaVersion', Buffer.from(`{"schemaVersion":1,"schemaVersion":1,"approvalSha256":"${approval}"}\n`)],
  ['duplicate approvalSha256', Buffer.from(`{"schemaVersion":1,"approvalSha256":"${approval}","approvalSha256":"${approval}"}\n`)],
  ['extra field', canonical({ schemaVersion: 1, approvalSha256: approval, deploy: true })],
  ['unsupported schema', canonical({ schemaVersion: 2, approvalSha256: approval })],
  ['missing schema', canonical({ approvalSha256: approval })],
  ['nonhex digest', canonical({ schemaVersion: 1, approvalSha256: 'g'.repeat(64) })],
  ['short digest', canonical({ schemaVersion: 1, approvalSha256: 'a'.repeat(63) })],
  ['uppercase digest', canonical({ schemaVersion: 1, approvalSha256: 'A'.repeat(64) })],
  ['array', canonical([1, approval])],
  ['null', canonical(null)],
  ['malformed JSON', Buffer.from('{')],
  ['alternative order', canonical({ approvalSha256: approval, schemaVersion: 1 })],
  ['noncanonical spacing', Buffer.from(JSON.stringify({ schemaVersion: 1, approvalSha256: approval }))],
  ['excessive bytes', Buffer.alloc(1025, 32)],
]) test(`request parser refuses ${name}`, () => assert.throws(() => parsePromotionRequest(bytes), /promotion request:/));

test('protected owner push binds the exact Git blob, request bytes, and workflow identity', () => {
  const f = fixture();
  const binding = resolvePromotionRequest(f);
  assert.equal(binding.approvalSha256, approval);
  assert.equal(binding.requestSha256, digest(f.requestBytes));
  assert.equal(binding.requestBytes, f.requestBytes.length);
  assert.equal(binding.requestPath, promotionRequestPath);
  assert.equal(binding.promotionControlSha, control);
  assert.equal(binding.eventName, 'push');
  assert.ok(Object.isFrozen(binding));
});

test('optional dispatch binds native input without treating a push file as its source', () => {
  const binding = resolvePromotionRequest(fixture('workflow_dispatch'));
  assert.equal(binding.approvalSha256, approval);
  assert.equal(binding.requestSha256, null);
  assert.equal(binding.requestPath, null);
});

const invalidPush = [
  ['foreign repository', f => { f.environment.GITHUB_REPOSITORY = 'someone/else'; }],
  ['wrong actor', f => { f.environment.GITHUB_ACTOR = 'someone-else'; }],
  ['wrong actor identity', f => { f.environment.GITHUB_ACTOR_ID = '1'; }],
  ['foreign rerun actor', f => { f.environment.GITHUB_TRIGGERING_ACTOR = 'someone-else'; }],
  ['wrong ref', f => { f.environment.GITHUB_REF = 'refs/heads/gh-pages'; }],
  ['unprotected ref', f => { f.environment.GITHUB_REF_PROTECTED = 'false'; }],
  ['wrong workflow ref', f => { f.environment.GITHUB_WORKFLOW_REF = promotionWorkflowRef.replace('release-control', 'other'); }],
  ['wrong workflow commit', f => { f.environment.GITHUB_WORKFLOW_SHA = 'c'.repeat(40); }],
  ['wrong checked out commit', f => { f.checkoutSha = 'c'.repeat(40); }],
  ['unapproved event class', f => { f.environment.GITHUB_EVENT_NAME = 'pull_request'; }],
  ['foreign event repository', f => { f.event.repository.full_name = 'someone/else'; }],
  ['private event repository', f => { f.event.repository.private = true; }],
  ['wrong event sender', f => { f.event.sender.id = 1; }],
  ['wrong event ref', f => { f.event.ref = 'refs/heads/gh-pages'; }],
  ['wrong event head', f => { f.event.after = 'c'.repeat(40); }],
  ['branch creation', f => { f.event.created = true; }],
  ['branch deletion', f => { f.event.deleted = true; }],
  ['dispatch input on push', f => { f.environment.APPROVAL_SHA256 = approval; }],
  ['dispatch payload on push', f => { f.event.inputs = { approval_sha256: approval }; }],
  ['changed working file', f => { f.requestBytes = canonical({ schemaVersion: 1, approvalSha256: 'c'.repeat(64) }); }],
  ['unbound Git bytes', f => { f.committedRequestBytes = null; }],
  ['missing working file', f => { f.requestBytes = null; }],
];
for (const [name, mutate] of invalidPush) test(`protected request refuses ${name}`, () => {
  const f = fixture(); mutate(f); assert.throws(() => resolvePromotionRequest(f), /promotion request:/);
});

for (const [name, mutate] of [
  ['push file on dispatch', f => { f.requestBytes = document(); f.committedRequestBytes = document(); }],
  ['different native input', f => { f.event.inputs.approval_sha256 = 'c'.repeat(64); }],
  ['unknown native input', f => { f.event.inputs.extra = true; }],
  ['invalid input digest', f => { f.environment.APPROVAL_SHA256 = 'invalid'; f.event.inputs.approval_sha256 = 'invalid'; }],
  ['missing native input', f => { f.event.inputs = {}; }],
  ['foreign dispatch ref', f => { f.event.ref = 'gh-pages'; }],
]) test(`optional dispatch refuses ${name}`, () => {
  const f = fixture('workflow_dispatch'); mutate(f); assert.throws(() => resolvePromotionRequest(f), /promotion request:/);
});
