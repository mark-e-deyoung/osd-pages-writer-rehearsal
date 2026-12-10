"""Build and independently verify the public-safe Pages rehearsal variants."""

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile


REPOSITORY = 'mark-e-deyoung/osd-pages-writer-rehearsal'
BASE_PATH = '/osd-pages-writer-rehearsal/'
VARIANTS = {'known-good': '0.0.1-fixture', 'successor': '0.0.2-fixture',
            'semantic-known-good': '0.0.3-fixture', 'semantic-successor': '0.0.4-fixture'}
SEMANTIC_STEPS = {'semantic-known-good': 1, 'semantic-successor': 2}


def canonical(value):
    return (json.dumps(value, separators=(',', ':'), sort_keys=True) + '\n').encode()


def digest(contents):
    return hashlib.sha256(contents).hexdigest()


def checkout_head(directory):
    return subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=directory, text=True).strip()


def payload(variant):
    version = VARIANTS[variant]
    asset = f'assets/{variant}.txt'
    page = (f'<!doctype html><meta charset="utf-8"><title>Disposable Pages rehearsal</title>'
            f'<h1>Disposable Pages rehearsal</h1><p>{variant} {version}</p>'
            f'<a href="{BASE_PATH}{asset}">Synthetic payload</a>\n').encode()
    executable = {}
    if variant in SEMANTIC_STEPS:
        entry = f'assets/{variant}.js'
        page += (f'<button id="fixture-trigger" disabled>Exercise</button> '
                 f'<output id="fixture-count" aria-live="polite">0</output>\n'
                 f'<script type="module" crossorigin src="{BASE_PATH}{entry}"></script>\n').encode()
        executable[entry] = (f'''if (['{BASE_PATH}', '{BASE_PATH}index.html'].includes(window.location.pathname)) {{
  const trigger = document.querySelector('#fixture-trigger');
  const output = document.querySelector('#fixture-count');
  let count = 0;
  trigger.addEventListener('click', () => {{
    count += {SEMANTIC_STEPS[variant]};
    output.value = String(count);
  }});
  trigger.disabled = false;
}}
''').encode()
    return {
        '.nojekyll': b'',
        'index.html': page,
        '404.html': page,
        'version.json': canonical({'version': version}),
        'LICENSE.txt': b'Dedicated synthetic rehearsal fixture. Public domain (CC0 1.0).\n',
        'THIRD_PARTY_NOTICES.txt': b'No third-party payload material.\n',
        asset: f'Disposable writer fixture variant {variant}\n'.encode(),
        **executable,
    }


def build(candidate, output):
    variant = os.environ['FIXTURE_VARIANT']
    if variant not in VARIANTS or os.environ['FIXTURE_CANDIDATE_REF'] != f'candidate/{variant}':
        raise ValueError('candidate variant is outside this rehearsal')
    if checkout_head(candidate) != os.environ['FIXTURE_CANDIDATE_SHA']:
        raise ValueError('candidate checkout does not match the reviewed pin')
    if checkout_head(Path.cwd()) != os.environ['GITHUB_SHA']:
        raise ValueError('trusted control checkout does not match run identity')
    if subprocess.check_output(['git', 'ls-tree', '-r', '--name-only', 'HEAD'], cwd=candidate) != b'fixture.json\n':
        raise ValueError('candidate contains undeclared payload')
    manifest = (candidate / 'fixture.json').read_bytes()
    if manifest != canonical({'schemaVersion': 1, 'variant': variant}):
        raise ValueError('candidate descriptor is not exact canonical JSON')

    output.mkdir(mode=0o700)
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w', format=tarfile.GNU_FORMAT) as archive:
        for name, contents in sorted(payload(variant).items()):
            item = tarfile.TarInfo(name)
            item.mode = 0o644
            item.size = len(contents)
            archive.addfile(item, io.BytesIO(contents))
    bundle = gzip.compress(stream.getvalue(), mtime=0)
    (output / 'osd-spa.tar.gz').write_bytes(bundle)
    receipt = {'schemaVersion': 1, 'publicRepository': REPOSITORY, 'publicCandidateRef': f'candidate/{variant}',
               'publicCandidateSha': os.environ['FIXTURE_CANDIDATE_SHA'], 'qualificationClass': 'private-required',
               'publicManifestSha256': digest(manifest), 'projectionPolicySha256': digest(Path(__file__).read_bytes()),
               'promotionPolicySha256': digest(Path(__file__).with_name('verify-public-promotion.mjs').read_bytes()),
               'bundleSha256': digest(bundle), 'publicWorkflowSha': os.environ['GITHUB_SHA'],
               'workflowName': 'Public candidate LRO', 'workflowRunId': int(os.environ['GITHUB_RUN_ID']),
               'workflowRunAttempt': int(os.environ['GITHUB_RUN_ATTEMPT'])}
    (output / 'PUBLIC-BUILD-RECEIPT.json').write_bytes(canonical(receipt))
    print(json.dumps({'fixture': variant, 'bundleSha256': receipt['bundleSha256'], 'files': len(payload(variant))}))


def verify(download):
    expected_names = {'osd-spa.tar.gz', 'PUBLIC-BUILD-RECEIPT.json'}
    if {entry.name for entry in download.iterdir()} != expected_names:
        raise ValueError('downloaded artifact file inventory mismatch')
    with tempfile.TemporaryDirectory(prefix='pages-rehearsal-archive-') as scratch:
        scratch = Path(scratch)
        zipped = scratch / 'materialization-input.zip'
        with zipfile.ZipFile(zipped, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
            for name in sorted(expected_names):
                archive.write(download / name, name)
        extracted = scratch / 'extracted'
        subprocess.run([sys.executable, Path(__file__).with_name('safe-public-artifact.py'), zipped, extracted], check=True)
        receipt = json.loads((extracted / 'artifact' / 'PUBLIC-BUILD-RECEIPT.json').read_bytes())
        variant = os.environ['FIXTURE_VARIANT']
        exact = payload(variant)
        observed = {item.relative_to(extracted / 'site').as_posix(): item.read_bytes()
                    for item in (extracted / 'site').rglob('*') if item.is_file()}
        if observed != exact or receipt['publicRepository'] != REPOSITORY or receipt['publicCandidateRef'] != f'candidate/{variant}':
            raise ValueError('materialized artifact is not the exact isolated public fixture')
        expected = (os.environ['FIXTURE_CANDIDATE_SHA'], os.environ['GITHUB_SHA'],
                    int(os.environ['GITHUB_RUN_ID']), int(os.environ['GITHUB_RUN_ATTEMPT']))
        actual = tuple(receipt[key] for key in ('publicCandidateSha', 'publicWorkflowSha', 'workflowRunId', 'workflowRunAttempt'))
        if actual != expected:
            raise ValueError('build receipt does not bind this exact fixture candidate and provider run')
        print(json.dumps({'fixture': variant, 'verifiedExactFiles': len(observed), 'bundleSha256': receipt['bundleSha256']}))


if __name__ == '__main__':
    match sys.argv[1:]:
        case ['build', candidate_path, output_path]:
            build(Path(candidate_path), Path(output_path))
        case ['verify', download_path]:
            verify(Path(download_path))
        case _:
            raise SystemExit('usage: package-fixture.py build CANDIDATE_DIR OUTPUT_DIR | verify ARTIFACT_DIR')
