import { digest, repository } from './verify-public-promotion.mjs';

export const promotionRequestPath = '.github/promotion-request.json';
export const promotionWorkflowRef = `${repository}/.github/workflows/public-promote-exact.yml@refs/heads/release-control`;
const owner = 'mark-e-deyoung';
const ownerId = '1854350';
const fail = message => { throw new Error('promotion request: ' + message); };
const hex = (value, size) => typeof value === 'string' && new RegExp(`^[0-9a-f]{${size}}$`).test(value);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const bytes = value => value instanceof Uint8Array;

// A single canonical representation rejects duplicate keys as well as extra
// fields, ambiguous encodings, and other forms JSON.parse would silently accept.
export function parsePromotionRequest(requestBytes) {
  if (!bytes(requestBytes) || requestBytes.byteLength > 1024) fail('invalid request bytes or size');
  let request;
  try { request = JSON.parse(Buffer.from(requestBytes).toString('utf8')); }
  catch { fail('invalid request JSON'); }
  if (!object(request) || Object.keys(request).length !== 2 || request.schemaVersion !== 1 ||
      !hex(request.approvalSha256, 64)) fail('unsupported request schema or approval digest');
  const canonical = Buffer.from(JSON.stringify({ schemaVersion: 1, approvalSha256: request.approvalSha256 }, null, 2) + '\n');
  if (!canonical.equals(Buffer.from(requestBytes))) fail('request is not exact canonical JSON');
  return request;
}

export function resolvePromotionRequest({ environment, checkoutSha, event,
  requestBytes = null, committedRequestBytes = null }) {
  const e = environment;
  if (!object(e) || e.GITHUB_REPOSITORY !== repository || e.GITHUB_REF !== 'refs/heads/release-control' ||
      e.GITHUB_REF_PROTECTED !== 'true' || e.GITHUB_WORKFLOW_REF !== promotionWorkflowRef ||
      !hex(e.GITHUB_SHA, 40) || e.GITHUB_WORKFLOW_SHA !== e.GITHUB_SHA || checkoutSha !== e.GITHUB_SHA ||
      e.GITHUB_ACTOR !== owner || e.GITHUB_ACTOR_ID !== ownerId || e.GITHUB_TRIGGERING_ACTOR !== owner ||
      !['push', 'workflow_dispatch'].includes(e.GITHUB_EVENT_NAME)) {
    fail('requires exact owner-triggered protected control workflow context');
  }
  if (!object(event) || event.repository?.full_name !== repository || event.repository?.private !== false ||
      event.sender?.login !== owner || String(event.sender?.id) !== ownerId) fail('native event identity mismatch');

  let approvalSha256;
  let requestSha256 = null;
  if (e.GITHUB_EVENT_NAME === 'push') {
    if (event.ref !== e.GITHUB_REF || event.after !== e.GITHUB_SHA || event.created !== false || event.deleted !== false ||
        (e.APPROVAL_SHA256 !== undefined && e.APPROVAL_SHA256 !== '') || event.inputs !== undefined) {
      fail('push identity or approval input source mismatch');
    }
    if (!bytes(requestBytes) || !bytes(committedRequestBytes) ||
        !Buffer.from(requestBytes).equals(Buffer.from(committedRequestBytes))) fail('request differs from exact control Git blob');
    approvalSha256 = parsePromotionRequest(requestBytes).approvalSha256;
    requestSha256 = digest(requestBytes);
  } else {
    if (!['release-control', 'refs/heads/release-control'].includes(event.ref) ||
        !object(event.inputs) || Object.keys(event.inputs).length !== 1 ||
        !hex(e.APPROVAL_SHA256, 64) || event.inputs.approval_sha256 !== e.APPROVAL_SHA256 ||
        requestBytes !== null || committedRequestBytes !== null) fail('dispatch identity or approval input source mismatch');
    approvalSha256 = e.APPROVAL_SHA256;
  }
  return Object.freeze({ schemaVersion: 1, eventName: e.GITHUB_EVENT_NAME,
    publicRepository: repository, promotionControlSha: e.GITHUB_SHA,
    workflowRef: promotionWorkflowRef, workflowSha: e.GITHUB_WORKFLOW_SHA,
    actor: owner, actorId: Number(ownerId), triggeringActor: owner,
    approvalSha256, requestPath: requestSha256 === null ? null : promotionRequestPath,
    requestSha256, requestBytes: requestSha256 === null ? null : requestBytes.byteLength });
}
