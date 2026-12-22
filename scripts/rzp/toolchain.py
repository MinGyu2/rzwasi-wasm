"""Project-local toolchain pinned by locks/toolchain.json."""
import json
import os
import re
import shutil
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

from .util import Exit, PipelineError, log, out, read_json, real_dir, run, sha256_file, tree_digest


def load_lock(cfg):
    return read_json(cfg.root / 'locks' / 'toolchain.json')


def bootstrap(cfg, scratch):
    """Downloads, verifies and unpacks missing tools below .emsdk."""
    downloads = cfg.cache / 'downloads'
    downloads.mkdir(parents=True, exist_ok=True)
    for tool in load_lock(cfg)['tools']:
        dest = cfg.sdk / tool['name']
        if real_dir(dest) and tree_digest(dest) == tool['tree_sha256']:
            log(f'{tool["name"]} {tool["version"]}: already installed and intact')
            continue
        if dest.exists():
            raise PipelineError(Exit.PREREQUISITE, f'{dest} exists but differs from the pin; move it away first')
        archive = downloads / tool['archive']
        if not archive.exists():
            log(f'downloading {tool["url"]}')
            part = Path(scratch) / tool['archive']
            run(['curl', '--fail', '--silent', '--show-error', '--location', '--proto', '=https', '--proto-redir', '=https',
                 '--output', part, tool['url']], code=Exit.NETWORK)
            os.rename(part, archive)
        if sha256_file(archive) != tool['sha256']:
            raise PipelineError(Exit.PREREQUISITE, f'{archive} does not match its pinned SHA-256')
        unpacked = Path(scratch) / f'unpack-{tool["name"]}'
        unpack(archive, unpacked, tool['strip'])
        if (digest := tree_digest(unpacked)) != tool['tree_sha256']:
            raise PipelineError(Exit.PREREQUISITE, f'{tool["name"]}: unpacked tree is {digest}, pin says {tool["tree_sha256"]}')
        dest.parent.mkdir(exist_ok=True)
        os.rename(unpacked, dest)
        log(f'{tool["name"]} {tool["version"]}: installed')


def unpack(archive, dest, strip):
    """Extracts regular files, directories and in-tree links only."""
    dest.mkdir(parents=True)
    if archive.suffix == '.zip':
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                parts = Path(info.filename).parts
                if info.is_dir() or Path(info.filename).is_absolute() or '..' in parts:
                    raise PipelineError(Exit.PREREQUISITE, f'unsafe path in {archive.name}: {info.filename}')
                target = dest / info.filename
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(z.read(info))
                target.chmod(0o755 if (info.external_attr >> 16) & 0o100 else 0o644)
        return

    def member(info, path):
        name = '/'.join(Path(info.name).parts[strip:])
        if not name:
            return None
        if info.islnk():
            info = info.replace(linkname='/'.join(Path(info.linkname).parts[strip:]), deep=False)
        return tarfile.data_filter(info.replace(name=name, deep=False), path)
    with tarfile.open(archive) as t:
        t.extractall(dest, filter=member)


def verify(cfg):
    """Checks the installed trees against the pins and returns observed versions."""
    lock = load_lock(cfg)
    for tool in lock['tools']:
        dest = cfg.sdk / tool['name']
        if not real_dir(dest):
            raise PipelineError(Exit.PREREQUISITE, f'{tool["name"]} {tool["version"]} is not installed; run scripts/bootstrap-toolchain.sh')
        if tree_digest(dest) != tool['tree_sha256']:
            raise PipelineError(Exit.PREREQUISITE, f'{dest} was modified; move it away and run scripts/bootstrap-toolchain.sh')
    first = {}
    for name, argv in {
        'emcc': ['emcc', '--version'], 'clang': [cfg.sdk / 'emscripten/bin/clang', '--version'],
        'wasm-opt': [cfg.sdk / 'emscripten/bin/wasm-opt', '--version'], 'meson': ['meson', '--version'],
        'ninja': ['ninja', '--version'], 'typescript': ['tsc', '--version'], 'node': ['node', '--version'],
        'python': ['python3', '--version'], 'git': ['git', '--version'], 'native_cc': ['cc', '--version'],
        'gzip': ['gzip', '--version'], 'xz': ['xz', '--version'], 'bubblewrap': ['bwrap', '--version'],
    }.items():
        first[name] = out(argv, code=Exit.PREREQUISITE).splitlines()[0].strip()
    if f' {lock["emscripten"]}' not in first['emcc'].replace('-git', ''):
        raise PipelineError(Exit.PREREQUISITE, f'emcc reports {first["emcc"]}, need {lock["emscripten"]}')
    if (major := int(re.match(r'v(\d+)', first['node']).group(1))) < 20:
        raise PipelineError(Exit.PREREQUISITE, f'Node {major} is too old, need 20 or newer')
    return first


def print_digests(cfg):
    """Maintainer helper for updating locks/toolchain.json."""
    json.dump({t['name']: tree_digest(cfg.sdk / t['name']) for t in load_lock(cfg)['tools']}, sys.stdout, indent=2)
    print()


def writable_copy(src, dst):
    shutil.copytree(src, dst, symlinks=True)
    for base, _, files in os.walk(dst):
        os.chmod(base, 0o755)
        for f in files:
            p = os.path.join(base, f)
            if not os.path.islink(p):
                os.chmod(p, stat.S_IMODE(os.lstat(p).st_mode) | 0o200)
