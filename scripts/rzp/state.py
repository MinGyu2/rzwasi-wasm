"""Fingerprint, manifest and the checker shared by --check, noop and publishing."""
import os
import re
import stat
from pathlib import Path

from .config import INPUT_PATHS, REPOSITORY, SCHEMA, WRAPPER_PATHS
from .util import Digest, Exit, PipelineError, gzip_size, is_safe_relpath, read_json, sha256_file, walk_files

# Independent of any manifest: a release without these is broken by definition.
REQUIRED_FILES = (
    'rizin.js', 'rizin.wasm', 'index.mjs', 'index.d.ts', 'index.d.mts', 'build-info.mjs', 'package.json',
    'VERSION', 'LICENSE', 'RIZIN_LICENSE', 'THIRD_PARTY_LICENSES.txt', 'SOURCE.md', 'MODIFICATIONS.md',
    'licenses/GPL-3.0.txt', 'licenses/LGPL-3.0.txt', 'licenses/components.json',
)
HEX64 = re.compile(r'^[0-9a-f]{64}$')
SHA1 = re.compile(r'^[0-9a-f]{40}$')


class Drift(Exception):
    """The outputs are missing, stale or damaged. Not an operational failure."""


def input_files(root, paths=INPUT_PATHS):
    root = Path(root)
    found = []
    for top in paths:
        p = root / top
        if p.is_symlink():
            raise PipelineError(Exit.UNSAFE_ROOT, f'{p} is a symlink')
        if p.is_file():
            found.append(top)
        elif p.is_dir():
            found += [f'{top}/{f}' for f in walk_files(p, skip=('__pycache__',))]
        else:
            raise PipelineError(Exit.PREREQUISITE, f'{p} is missing')
    return sorted(found, key=str.encode)


def hash_files(root, files, domain):
    d = Digest(domain)
    for rel in files:
        path = Path(root) / rel
        if not stat.S_ISREG(path.lstat().st_mode):
            raise PipelineError(Exit.UNSAFE_ROOT, f'{path} is not a regular file')
        d.add(rel).add(path.read_bytes())
    return d.hexdigest()


def wrapper_sha256(root):
    return hash_files(root, input_files(root, WRAPPER_PATHS), 'rzwasi-wrapper-v1')


def fingerprint(root, facts):
    """`facts` is a flat dict of strings: refs, commits, versions, policies and pins."""
    d = Digest('rzwasi-build-fingerprint-v1')
    for key in sorted(facts):
        value = facts[key]
        d.add(key).add('null' if value is None else str(value))
    d.add(hash_files(root, input_files(root), 'rzwasi-inputs-v1'))
    return d.hexdigest()


def need(condition, message):
    if not condition:
        raise Drift(message)


def load_manifest(directory):
    path = Path(directory) / 'manifest.json'
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise Drift(f'{path} is missing') from None
    need(stat.S_ISREG(st.st_mode), f'{path} is not a regular file')
    need(st.st_size < 16 * 1024 * 1024, f'{path} is implausibly large')
    try:
        m = read_json(path)
    except (ValueError, RecursionError) as e:
        raise Drift(f'{path} is not valid JSON: {e}') from e
    validate_manifest(m)
    return m


def validate_manifest(m):
    need(isinstance(m, dict), 'manifest is not an object')
    need(m.get('schema_version') == SCHEMA, f'unsupported manifest schema {m.get("schema_version")!r}')
    need(m.get('component') == 'rzwasi-wasm' and m.get('repository') == REPOSITORY, 'manifest describes another component')
    for key in ('rzwasi_commit', 'rizin_commit'):
        need(isinstance(m.get(key), str) and SHA1.fullmatch(m[key]), f'manifest {key} is invalid')
    for key in ('wrapper_source_sha256', 'build_fingerprint'):
        need(isinstance(m.get(key), str) and HEX64.fullmatch(m[key]), f'manifest {key} is invalid')
    for key in ('rzwasi_ref', 'upstream_rizin_version', 'rizin_version', 'built_at', 'upstream_license'):
        need(isinstance(m.get(key), str) and m[key], f'manifest {key} is invalid')
    need(isinstance(m.get('jsdec_enabled'), bool), 'manifest jsdec_enabled is invalid')
    for key in ('dependencies', 'toolchain', 'optimization', 'verification', 'licensing', 'source_package'):
        need(isinstance(m.get(key), dict), f'manifest {key} is invalid')
    lic = m['licensing']
    need(isinstance(lic.get('release_ready'), bool) and isinstance(lic.get('unresolved'), list)
         and isinstance(lic.get('components'), list), 'manifest licensing fields are invalid')
    names = m.get('exported_rzweb_functions')
    need(isinstance(names, list) and names and all(isinstance(n, str) and n.startswith('rzweb_') for n in names), 'manifest exported_rzweb_functions is invalid')
    src = m['source_package']
    need(is_safe_relpath(src.get('path')) and isinstance(src.get('sha256'), str) and HEX64.fullmatch(src['sha256'])
         and type(src.get('bytes')) is int, 'manifest source_package is invalid')
    artifacts = m.get('artifacts')
    need(isinstance(artifacts, list) and artifacts, 'manifest artifacts is invalid')
    seen = set()
    for a in artifacts:
        need(isinstance(a, dict) and is_safe_relpath(a.get('path')), f'manifest lists an unsafe path: {a!r:.200}')
        need(a['path'] not in seen, f'manifest lists {a["path"]} twice')
        need(a['path'] != 'manifest.json', 'manifest lists itself')
        seen.add(a['path'])
        need(type(a.get('bytes')) is int and a['bytes'] >= 0 and type(a.get('gzip_bytes')) is int and a['gzip_bytes'] > 0
             and isinstance(a.get('sha256'), str) and HEX64.fullmatch(a['sha256']), f'manifest entry for {a["path"]} is invalid')
    missing = [f for f in REQUIRED_FILES if f not in seen]
    need(not missing, f'manifest omits required files: {", ".join(missing)}')


def inventory(directory):
    """Measured entries for every payload file; manifest.json is excluded by design."""
    directory = Path(directory)
    return [{'path': rel, 'bytes': (directory / rel).stat().st_size, 'gzip_bytes': gzip_size(directory / rel),
             'sha256': sha256_file(directory / rel)}
            for rel in walk_files(directory) if rel != 'manifest.json']


def verify_payload(directory, manifest):
    """Exact two-way comparison of the directory with the manifest."""
    directory = Path(directory)
    listed = {a['path']: a for a in manifest['artifacts']}
    actual = {}
    for base, dirs, files in os.walk(directory, followlinks=False):
        rel_base = os.path.relpath(base, directory)
        for name in dirs + files:
            path = os.path.join(base, name)
            rel = name if rel_base == '.' else f'{rel_base}/{name}'
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                need(os.listdir(path), f'unexpected empty directory {rel}')
                continue
            need(stat.S_ISREG(mode), f'{rel} is a link or special file')
            need(os.lstat(path).st_nlink == 1, f'{rel} has other hard links')
            actual[rel] = path
    need('manifest.json' in actual, 'manifest.json is missing')
    del actual['manifest.json']
    for rel in REQUIRED_FILES:
        need(rel in actual, f'required file {rel} is missing')
    need(not (extra := sorted(actual.keys() - listed.keys())), f'unlisted file {extra[:1]}')
    need(not (gone := sorted(listed.keys() - actual.keys())), f'listed file is missing: {gone[:1]}')
    for rel, path in actual.items():
        entry = listed[rel]
        need(os.stat(path).st_size == entry['bytes'], f'{rel} has the wrong size')
        need(sha256_file(path) == entry['sha256'], f'{rel} does not match its SHA-256')
        need(gzip_size(path) == entry['gzip_bytes'], f'{rel} has the wrong recorded gzip size')
    need((directory / 'index.d.ts').read_bytes() == (directory / 'index.d.mts').read_bytes(), 'index.d.mts differs from index.d.ts')


def verify_source_package(root, manifest):
    src = manifest['source_package']
    path = Path(root) / src['path']
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise Drift(f'source package {src["path"]} is missing') from None
    need(stat.S_ISREG(st.st_mode) and st.st_size == src['bytes'], f'source package {src["path"]} has the wrong size or type')
    need(sha256_file(path) == src['sha256'], f'source package {src["path"]} does not match its SHA-256')


def verify_release(root, directory, expected_fingerprint=None):
    """Full check of a release directory. Raises Drift. Returns the manifest."""
    directory = Path(directory)
    try:
        st = directory.lstat()
    except FileNotFoundError:
        raise Drift(f'{directory.name} is missing') from None
    need(stat.S_ISDIR(st.st_mode), f'{directory} is not a real directory')
    m = load_manifest(directory)
    need(m['verification'].get('status') == 'verified', f'release status is {m["verification"].get("status")!r}, not verified')
    lic = m['licensing']
    need(lic.get('release_ready') is True and len(lic.get('unresolved', [])) == 0,
         'unresolved licensing obligations prevent release')
    if expected_fingerprint is not None:
        need(m['build_fingerprint'] == expected_fingerprint, 'build fingerprint differs: a version, option, pin or local input changed')
        need(m['wrapper_source_sha256'] == wrapper_sha256(root), 'wrapper sources changed')
    verify_payload(directory, m)
    verify_source_package(root, m)
    return m
