"""Managed checkout, pinned dependency sources and the corresponding-source package."""
import configparser
import os
import re
import shutil
from pathlib import Path

from .targets import SHA
from .util import Exit, PipelineError, dump_json, log, out, read_json, real_dir, run, sha256_file, tree_digest, write_file

# Local config keys a plain clone creates. Anything else (filters, hooks,
# alternate worktrees, URL rewrites) could change what Git reads or runs.
ALLOWED_CONFIG = re.compile(
    r'^(core\.(repositoryformatversion|filemode|bare|logallrefupdates)|remote\.origin\.(url|fetch)'
    r'|branch\..+\.(remote|merge)|extensions\.objectformat)$')


def git(cfg, repo, *args, **kw):
    env = {'GIT_ALLOW_PROTOCOL': cfg.protocols, 'GIT_CEILING_DIRECTORIES': str(cfg.root), **cfg.git_env}
    return out(['git', '--no-pager', '-C', repo, *args], env=env, **kw)


def inspect_checkout(cfg):
    """Returns HEAD's commit, or None if there is no checkout. Raises if unusable."""
    repo = cfg.checkout
    if not real_dir(repo):
        return None

    def refuse(why):
        raise PipelineError(Exit.CHECKOUT, f'{repo}: {why}. Nothing was changed; resolve this by hand')
    if not real_dir(repo / '.git'):
        refuse('has no .git directory of its own')
    if (repo / '.git/objects/info/alternates').exists() or (repo / '.git/commondir').exists():
        refuse('borrows objects or metadata from another repository')
    keys = git(cfg, repo, 'config', '--local', '--name-only', '--list', code=Exit.CHECKOUT).splitlines()
    if odd := [k for k in keys if not ALLOWED_CONFIG.fullmatch(k)]:
        refuse(f'has unexpected Git configuration: {odd[0]}')
    if git(cfg, repo, 'config', '--local', '--get-all', 'remote.origin.url', code=Exit.CHECKOUT, ok=(0, 1)) != cfg.rzwasi_url:
        refuse(f'origin is not {cfg.rzwasi_url}')
    if Path(git(cfg, repo, 'rev-parse', '--show-toplevel', code=Exit.CHECKOUT)) != repo:
        refuse('is not the top level of its own worktree')
    head = git(cfg, repo, 'rev-parse', '--verify', 'HEAD', code=Exit.CHECKOUT)
    if status := git(cfg, repo, 'status', '--porcelain', '--untracked-files=all', '--ignored', code=Exit.CHECKOUT):
        refuse(f'has local changes or extra files, first: {status.splitlines()[0]}')
    if hidden := [f for f in git(cfg, repo, 'ls-files', '-v', code=Exit.CHECKOUT).splitlines() if not f.startswith('H ')]:
        refuse(f'hides changes with index flags: {hidden[0]}')
    return head


def commit_file(cfg, commit, path):
    return git(cfg, cfg.checkout, 'show', f'{commit}:{path}', code=Exit.UPSTREAM_CHANGED)


def has_commit(cfg, repo, commit):
    p = run(['git', '-C', repo, 'cat-file', '-t', commit], ok=(0, 128), env=cfg.git_env or None)
    kind = p.stdout.decode().strip()
    if kind and kind != 'commit':
        raise PipelineError(Exit.CHECKOUT, f'{commit} is a {kind}, not a commit')
    return bool(kind)


def ensure_checkout(cfg, target, scratch):
    """Clones or fetches only as needed; never resets, cleans or forces."""
    head = inspect_checkout(cfg)
    if head is None:
        tmp = Path(scratch) / 'clone'
        log(f'cloning {cfg.rzwasi_url}')
        git(cfg, cfg.root, 'clone', '--quiet', '--no-checkout', '--template=', '--', cfg.rzwasi_url, tmp, code=Exit.NETWORK)
        fetch_commit(cfg, tmp, target)
        git(cfg, tmp, 'checkout', '--quiet', '--detach', target.commit, code=Exit.CHECKOUT)
        os.rename(tmp, cfg.checkout)
        head = inspect_checkout(cfg)
    if head != target.commit:
        fetch_commit(cfg, cfg.checkout, target)
        git(cfg, cfg.checkout, 'checkout', '--quiet', '--detach', target.commit, code=Exit.CHECKOUT)
        head = inspect_checkout(cfg)
    if head != target.commit:
        raise PipelineError(Exit.CHECKOUT, f'checkout is at {head}, expected {target.commit}')


def fetch_commit(cfg, repo, target):
    if not has_commit(cfg, repo, target.commit):
        what = target.commit if target.ref.startswith('commit:') else target.ref
        log(f'fetching {what}')
        git(cfg, repo, 'fetch', '--quiet', '--no-tags', 'origin', what, code=Exit.NETWORK)
    if not has_commit(cfg, repo, target.commit):
        raise PipelineError(Exit.NETWORK, f'{target.commit} is not reachable on the remote')


def export_commit(cfg, repo, commit, dest):
    """Plain files of one commit, with export-ignore/export-subst made impossible."""
    dest.mkdir(parents=True)
    attrs = git(cfg, repo, 'ls-tree', '-r', '--name-only', commit)
    if any(p.rsplit('/', 1)[-1] == '.gitattributes' and 'export-' in git(cfg, repo, 'show', f'{commit}:{p}') for p in attrs.splitlines()):
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'{commit} uses export attributes; the source package would be incomplete')
    tar = dest.with_name(dest.name + '.tar')
    git(cfg, repo, '-c', 'core.autocrlf=false', 'archive', '--format=tar', f'--output={tar}', commit)
    run(['tar', '-xf', tar, '-C', dest, '--no-same-owner'])
    tar.unlink()


def cached_repo(cfg, name, url, commit):
    """Bare shallow repository in .cache/git holding exactly the wanted commit."""
    repo = cfg.cache / 'git' / f'{name}.git'
    if not real_dir(repo):
        repo.parent.mkdir(parents=True, exist_ok=True)
        run(['git', 'init', '--quiet', '--bare', '--template=', repo])
    if not has_commit(cfg, repo, commit):
        log(f'fetching {name} {commit}')
        git(cfg, repo, 'fetch', '--quiet', '--depth=1', '--no-tags', url, commit, code=Exit.NETWORK)
    git(cfg, repo, 'fsck', '--connectivity-only', '--no-dangling', commit, code=Exit.CHECKOUT)
    return repo


# ---------------------------------------------------------------------------
# Meson subprojects

def unused_wraps(tree):
    """Wraps that this configuration can never use; one of them tracks a moving branch."""
    options = (tree / 'meson_options.txt').read_text()
    m = re.search(r"option\('use_capstone_version'.*?value: '(\w+)'", options)
    if not m:
        raise PipelineError(Exit.UPSTREAM_CHANGED, 'cannot find the default capstone version')
    if not re.search(r"option\('install_sigdb'.*?value: false", options):
        raise PipelineError(Exit.UPSTREAM_CHANGED, 'install_sigdb is no longer off by default')
    names = {'sigdb', 'liblzma'}  # install_sigdb=false; build.sh passes -Duse_lzma=false
    names |= {w.stem for w in (tree / 'subprojects').glob('capstone-*.wrap')} - {f'capstone-{m.group(1)}'}
    return sorted(n for n in names if (tree / 'subprojects' / f'{n}.wrap').exists())


def read_wrap(path):
    p = configparser.ConfigParser(interpolation=None)
    p.read_string(path.read_text())
    kind = p.sections()[0]
    return kind, dict(p[kind])


def strip_git(tree):
    for d in Path(tree).rglob('.git'):
        shutil.rmtree(d) if d.is_dir() and not d.is_symlink() else d.unlink()


def lock_path(cfg, name, version):
    return cfg.root / 'locks' / f'{name}-{version}.json'


def ensure_subprojects(cfg, name, version, commit, tree, scratch, skip=()):
    """
    Downloads each needed wrap once, records or checks its exact identity and
    returns {directory: cached tree}. `tree` is a pristine export of `commit`.
    """
    path = lock_path(cfg, name, version)
    lock = read_json(path) if path.exists() else None
    if lock and (lock['commit'] != commit or lock['schema'] != 1):
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'{path.name} pins commit {lock["commit"]}, but {name} {version} is now {commit}')
    wraps = {w.stem: read_wrap(w) for w in sorted((tree / 'subprojects').glob('*.wrap')) if w.stem not in skip}
    store = cfg.cache / 'deps' / f'{name}-{commit}'
    entries = {e['name']: e for e in lock['subprojects']} if lock else {}
    if lock and set(entries) != set(wraps):
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'{path.name} lists other subprojects than the {name} sources')
    missing = [w for w, (_, v) in wraps.items() if w not in entries or not (store / w).is_dir()
               or tree_digest(store / w) != entries[w]['tree_sha256']]
    if missing:
        log(f'downloading {len(missing)} {name} dependencies')
        work = Path(scratch) / f'{name}-deps'
        shutil.copytree(tree, work, symlinks=True)
        cache = cfg.cache / 'packages'
        cache.mkdir(parents=True, exist_ok=True)
        run(['meson', 'subprojects', 'download', *missing], cwd=work, code=Exit.NETWORK,
            env={'MESON_PACKAGE_CACHE_DIR': str(cache)}, what='meson subprojects download')
        store.mkdir(parents=True, exist_ok=True)
        for w in missing:
            kind, v = wraps[w]
            src = work / 'subprojects' / v.get('directory', w)
            entry = {'name': w, 'directory': src.name, 'type': kind}
            if kind == 'wrap-git':
                got = out(['git', '-C', src, 'rev-parse', '--verify', 'HEAD'])
                if SHA.fullmatch(v['revision']) and got != v['revision']:
                    raise PipelineError(Exit.CHECKOUT, f'{w}: checked out {got}, wrap pins {v["revision"]}')
                entry |= {'url': v['url'], 'requested': v['revision'], 'commit': got}
            elif kind == 'wrap-file':
                archive = cache / v['source_filename']
                if sha256_file(archive) != v['source_hash']:
                    raise PipelineError(Exit.CHECKOUT, f'{w}: archive does not match source_hash')
                entry |= {'url': v['source_url'], 'archive_sha256': v['source_hash']}
            else:
                raise PipelineError(Exit.UPSTREAM_CHANGED, f'{w}: unsupported wrap type {kind}')
            strip_git(src)
            entry['tree_sha256'] = tree_digest(src)
            if w in entries and entries[w] != entry:
                raise PipelineError(Exit.UPSTREAM_CHANGED, f'{w}: downloaded sources differ from {path.name}')
            entries[w] = entry
            if (store / w).exists():
                shutil.rmtree(store / w)
            os.rename(src, store / w)
        shutil.rmtree(work)
    if not lock:
        path.parent.mkdir(exist_ok=True)
        write_file(path, dump_json({'schema': 1, 'name': name, 'version': version, 'commit': commit,
                                    'excluded_wraps': list(skip), 'subprojects': [entries[w] for w in sorted(entries)]}))
        log(f'recorded new dependency lock {path.relative_to(cfg.root)}')
    return {entries[w]['directory']: store / w for w in entries}


# ---------------------------------------------------------------------------
# Corresponding source

SDK_SOURCES = ('AUTHORS', 'LICENSE', 'ChangeLog.md', 'emscripten-version.txt', 'src', 'system/include',
               'system/lib/compiler-rt', 'system/lib/libc', 'system/lib/pthread', 'system/lib/html5',
               'system/lib/dlmalloc.c', 'system/lib/emmalloc.c', 'system/lib/jsmath.c', 'system/lib/README.md')


def assemble_package(cfg, plan, dest, scratch):
    """Everything needed to rebuild offline, apart from the pinned toolchain."""
    sources = dest / 'sources'
    export_commit(cfg, cfg.checkout, plan['rzwasi_commit'], sources / 'rzwasi')
    for name, commit, deps in plan['trees']:
        shutil.copytree(cfg.cache / 'exports' / f'{name}-{commit}', sources / name, symlinks=True)
        for directory, tree in deps.items():
            shutil.copytree(tree, sources / name / 'subprojects' / directory, symlinks=True)
        for w in plan['excluded_wraps'] if name == 'rizin' else ():
            (sources / name / 'subprojects' / f'{w}.wrap').unlink()
        write_file(sources / f'{name}.commit', commit + '\n')
    sdk = cfg.sdk / 'emscripten' / 'emscripten'
    for rel in SDK_SOURCES:
        src, dst = sdk / rel, sources / 'emscripten' / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, symlinks=True) if src.is_dir() else shutil.copy2(src, dst)
    packaging = dest / 'packaging'
    packaging.mkdir()
    for top in ('LICENSE', 'COPYING', 'update-rzwasi.sh', 'README.md', 'scripts', 'patches', 'locks', 'js', 'examples', 'tests'):
        src = cfg.root / top
        if src.is_dir():
            shutil.copytree(src, packaging / top, symlinks=True, ignore=shutil.ignore_patterns('__pycache__'))
        elif src.exists():
            shutil.copy2(src, packaging / top)
    shutil.copy2(cfg.root / 'scripts/rebuild.sh', dest / 'rebuild.sh')
    write_file(dest / 'BUILD-SETTINGS.env', ''.join(f'{k}={v}\n' for k, v in plan['settings'].items()))


def pack(tree, archive, epoch):
    """Reproducible tar.xz: sorted names, fixed owner, mode, time and block layout."""
    tar = archive.with_suffix('')
    run(['tar', '--create', f'--file={tar}', '--format=gnu', '--sort=name', f'--mtime=@{epoch}', '--owner=0', '--group=0',
         '--numeric-owner', '--mode=u+rwX,go+rX,go-w', '-C', tree.parent, tree.name])
    run(['xz', '-T4', '--block-size=64MiB', '-6', '--check=sha256', tar])


def export_cached(cfg, name, url, commit):
    """Pristine export of a dependency commit, kept in .cache/exports."""
    dest = cfg.cache / 'exports' / f'{name}-{commit}'
    repo = cached_repo(cfg, name, url, commit)
    want = git(cfg, repo, 'rev-parse', f'{commit}^{{tree}}')
    if dest.is_dir() and plain_tree_id(cfg, repo, dest) == want:
        return dest
    if dest.exists():
        shutil.rmtree(dest)
    export_commit(cfg, repo, commit, dest)
    if plain_tree_id(cfg, repo, dest) != want:
        raise PipelineError(Exit.CHECKOUT, f'export of {name} {commit} does not reproduce its Git tree')
    return dest


def plain_tree_id(cfg, repo, tree):
    """Git tree id of a plain directory, computed without touching the repository."""
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        env = {'GIT_INDEX_FILE': f'{tmp}/index', 'GIT_OBJECT_DIRECTORY': f'{tmp}/objects', **cfg.git_env}
        os.mkdir(f'{tmp}/objects')
        base = ['git', '--git-dir', repo, '--work-tree', tree, '-c', 'core.autocrlf=false', '-c', 'core.compression=0', '-c', 'core.bare=false']
        run([*base, 'add', '--all', '--force', '.'], cwd=tree, env=env)
        return out([*base, 'write-tree'], cwd=tree, env=env)


