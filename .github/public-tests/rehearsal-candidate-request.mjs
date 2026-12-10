import { readFileSync } from 'node:fs';

const bytes = readFileSync(process.argv[2]);
if (bytes.length > 1024) throw new Error('Candidate request too large');
const request = JSON.parse(bytes.toString('utf8'));
if (!request || request.schemaVersion !== 1 ||
    !['known-good', 'successor', 'semantic-known-good', 'semantic-successor'].includes(request.variant) ||
    typeof request.candidateCommitSha !== 'string' || !/^[0-9a-f]{40}$/.test(request.candidateCommitSha)) {
  throw new Error('Invalid synthetic candidate request');
}
const normalized = Buffer.from(JSON.stringify({ schemaVersion: 1, variant: request.variant,
  candidateCommitSha: request.candidateCommitSha }, null, 2) + '\n');
if (!normalized.equals(bytes)) throw new Error('Candidate request is not canonical');
console.log(request.variant + ' ' + request.candidateCommitSha);
