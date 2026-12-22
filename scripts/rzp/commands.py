"""The two user-visible operations: check (read-only) and update."""
import os
import re
import shutil
import stat
from pathlib import Path

from . import build, publish, source, state, targets, toolchain
from .state import Drift
from .util import Exit, PipelineError, RootLock, fsync_dir, log, read_json, real_dir, sha256_file, warn


def release_verifier(cfg, fingerprint=None):
    def verify(directory):
        try:
            return state.verify_release(cfg.root, directory, fingerprint)
        except Drift as e:
            raise PipelineError(Exit.PUBLISH, str(e)) from e
    return verify


def upstream_selection(cfg, target, rizin_version, jsdec):
    """Versions that follow from a commit that is present in the local checkout."""
    upstream = source.commit_file(cfg, target.commit, 'VERSION').strip()
    if not targets.VERSION.fullmatch(upstream):
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'VERSION of {target.commit} is {upstream!r}, not a release')
    version = rizin_version or upstream
    chosen = {
        'rzwasi_ref': target.ref, 'rzwasi_commit': target.commit, 'upstream_rizin_version': upstream, 'rizin_version': version,
        'rizin_commit': targets.release_commit(cfg, cfg.rizin_url, version), 'jsdec': jsdec, 'jsdec_version': None, 'jsdec_commit': None}
    if jsdec:
        m = re.search(r'^JSDEC_VERSION="\$\{JSDEC_VERSION:-([0-9.]+)\}"', source.commit_file(cfg, target.commit, 'build.sh'), re.M)
        if not m or not targets.VERSION.fullmatch(m.group(1)):
            raise PipelineError(Exit.UPSTREAM_CHANGED, 'cannot find the jsdec version in build.sh')
        chosen |= {'jsdec_version': m.group(1), 'jsdec_commit': targets.release_commit(cfg, cfg.jsdec_url, m.group(1))}
    return chosen


def fingerprint(cfg, chosen, use_wasm_opt):
    return state.fingerprint(cfg.root, {
        **chosen, 'optimization': 'wasm-opt-Oz' if use_wasm_opt else 'none',
        'wasm_features': ' '.join(build.WASM_FEATURES), 'emscripten': toolchain.load_lock(cfg)['emscripten']})


def check(cfg, *, ref=None, rizin_version=None, jsdec=False, use_wasm_opt=True):
    """
    Returns a list of drift reasons, empty if current. Operational problems
    raise PipelineError instead and are never reported as drift or as current.
    """
    with RootLock(cfg.root, exclusive=False, timeout=cfg.lock_timeout):
        target = targets.resolve(cfg, ref)
        log(f'target {target.ref} {target.commit}')
        if target.note:
            log(f'note: {target.note}')
        if (cfg.root / publish.JOURNAL).exists():
            return ['an interrupted promotion needs recovery by a normal run']
        try:
            if not real_dir(cfg.dist):
                return ['dist is missing']
            manifest = state.load_manifest(cfg.dist)
        except Drift as e:
            return [str(e)]
        if (manifest['rzwasi_commit'], manifest['rzwasi_ref']) != (target.commit, target.ref):
            return [f'dist was built from {manifest["rzwasi_ref"]} {manifest["rzwasi_commit"]}']
        try:
            head = source.inspect_checkout(cfg)
        except PipelineError as e:
            if e.code != Exit.CHECKOUT:
                raise
            return [f'the managed checkout is not usable: {e}']
        if head is None:
            return ['the managed checkout rzwasi/ is missing']
        if head != target.commit:
            return [f'the managed checkout is at {head}, want {target.commit}']
        if not source.has_commit(cfg, cfg.checkout, target.commit):
            return ['the managed checkout lacks the target commit']
        chosen = upstream_selection(cfg, target, rizin_version, jsdec)
        reasons = [f'{key}: dist has {manifest[mkey]}, want {chosen[key]}' for key, mkey in
                   (('rizin_version', 'rizin_version'), ('rizin_commit', 'rizin_commit'), ('jsdec', 'jsdec_enabled'))
                   if manifest[mkey] != chosen[key]]
        if reasons:
            return reasons
        try:
            state.verify_release(cfg.root, cfg.dist, fingerprint(cfg, chosen, use_wasm_opt))
        except Drift as e:
            return [str(e)]
        return []


def dependency_plan(cfg, chosen, run_dir):
    """Fetches pinned sources and writes missing dependency locks."""
    trees, locks, excluded = [], {}, []
    rizin = source.export_cached(cfg, 'rizin', cfg.rizin_url, chosen['rizin_commit'])
    excluded = source.unused_wraps(rizin)
    deps = source.ensure_subprojects(cfg, 'rizin', chosen['rizin_version'], chosen['rizin_commit'], rizin, run_dir, excluded)
    trees.append(('rizin', chosen['rizin_commit'], deps))
    locks['rizin'] = read_json(source.lock_path(cfg, 'rizin', chosen['rizin_version']))
    if chosen['jsdec']:
        tree = source.export_cached(cfg, 'jsdec', cfg.jsdec_url, chosen['jsdec_commit'])
        deps = source.ensure_subprojects(cfg, 'jsdec', chosen['jsdec_version'], chosen['jsdec_commit'], tree, run_dir)
        trees.append(('jsdec', chosen['jsdec_commit'], deps))
        locks['jsdec'] = read_json(source.lock_path(cfg, 'jsdec', chosen['jsdec_version']))
    epoch = source.git(cfg, source.cached_repo(cfg, 'rizin', cfg.rizin_url, chosen['rizin_commit']), 'show', '-s', '--format=%ct', chosen['rizin_commit'])
    emscripten = toolchain.load_lock(cfg)['emscripten']
    return {**chosen, 'trees': trees, 'locks': locks, 'excluded_wraps': excluded, 'emscripten': emscripten, 'settings': {
        'RIZIN_VERSION': chosen['rizin_version'], 'JSDEC': '1' if chosen['jsdec'] else '0', 'JSDEC_VERSION': chosen['jsdec_version'] or '',
        'EMSCRIPTEN_VERSION': emscripten, 'SOURCE_DATE_EPOCH': epoch}}


def keep_logs(cfg, run_dir):
    kept = cfg.cache / 'logs' / run_dir.name
    for f in [*run_dir.glob('build.log'), *run_dir.glob('results-*/*.log')]:
        kept.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(f, kept / f.name)
    if kept.exists():
        warn(f'logs kept in {kept}')


def update(cfg, run_dir, *, ref=None, rizin_version=None, jsdec=False, use_wasm_opt=True, force=False, skip_tests=False, produce=build.produce,
           verify_toolchain=toolchain.verify, plan_dependencies=dependency_plan):
    """`produce`, `verify_toolchain` and `plan_dependencies` are replaced by pipeline tests only."""
    run_dir = Path(run_dir)
    exchange = {'exchange': cfg.exchange} if cfg.exchange else {}
    with RootLock(cfg.root, exclusive=True, timeout=cfg.lock_timeout):
        for name in ('dist', 'rzwasi', '.cache', '.tmp', 'sources'):
            real_dir(cfg.root / name)
        if skip_tests:
            if os.path.lexists(cfg.root / publish.JOURNAL):
                raise PipelineError(Exit.PUBLISH, 'interrupted promotion needs a normal run before --skip-smoke-test')
        else:
            publish.recover(cfg.root, release_verifier(cfg), **exchange)
        versions = verify_toolchain(cfg)
        target = targets.resolve(cfg, ref)
        log(f'target {target.ref} {target.commit}')
        if target.note:
            log(f'note: {target.note}')
        source.ensure_checkout(cfg, target, run_dir)
        targets.assert_unmoved(cfg, target, ref)
        chosen = upstream_selection(cfg, target, rizin_version, jsdec)
        log(f'Rizin {chosen["rizin_version"]} {chosen["rizin_commit"]} (upstream default {chosen["upstream_rizin_version"]}), jsdec {"on" if jsdec else "off"}')
        if not force and not skip_tests:
            try:
                state.verify_release(cfg.root, cfg.dist, fingerprint(cfg, chosen, use_wasm_opt))
                log('noop: dist is current and intact')
                return 'noop'
            except Drift as e:
                log(f'rebuild needed: {e}')
        plan = plan_dependencies(cfg, chosen, run_dir)
        wanted = fingerprint(cfg, chosen, use_wasm_opt)  # after any new dependency lock
        staging = cfg.root / f'.dist.staging-{run_dir.name.removeprefix("run-")}'
        try:
            _, archive, archive_name = produce(cfg, run_dir, staging, plan, wanted, versions, use_wasm_opt=use_wasm_opt, skip_tests=skip_tests)
        except BaseException:
            keep_logs(cfg, run_dir)
            raise
        if fingerprint(cfg, chosen, use_wasm_opt) != wanted:
            raise PipelineError(Exit.CHECKOUT, 'local build inputs changed during the run; nothing was published')
        if source.inspect_checkout(cfg) != target.commit:
            raise PipelineError(Exit.CHECKOUT, 'the managed checkout changed during the run; nothing was published')
        targets.assert_unmoved(cfg, target, ref)

        kept = cfg.root / archive_name
        kept.parent.mkdir(exist_ok=True)
        try:
            st = os.lstat(kept)
        except FileNotFoundError:  # the name contains the digest; older packages are never removed
            os.replace(archive, kept)
            fsync_dir(kept.parent)
        else:
            if stat.S_ISDIR(st.st_mode):
                raise PipelineError(Exit.UNSAFE_ROOT, f'{kept} exists but is a directory')
            if not stat.S_ISREG(st.st_mode) or st.st_size != archive.stat().st_size or sha256_file(kept) != sha256_file(archive):
                warn(f'replacing damaged source package {archive_name}')
                os.replace(archive, kept)
                fsync_dir(kept.parent)
        if skip_tests:
            dest = cfg.root / '.unverified' / run_dir.name.removeprefix('run-')
            dest.parent.mkdir(exist_ok=True)
            os.rename(staging, dest)
            warn(f'UNVERIFIED diagnostic build: {dest}. dist was not touched')
            return 'unverified'
        how = publish.promote(cfg.root, staging, release_verifier(cfg, wanted), **exchange)
        log(f'dist {how}: {wanted}')
        return how


def confinement(cfg, mode, run_dir=None):
    """Reads the kernel's mount table and fails unless isolation is really in force."""
    allowed = {'/proc', '/dev', '/tmp'} | ({str(cfg.root)} if mode == 'rw' else set())
    writable, project = [], None
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        fields = line.split()
        point, options = fields[4].replace('\\040', ' '), fields[5].split(',')
        if point == str(cfg.root):
            project = options
        if 'rw' in options and point not in allowed and not point.startswith(('/dev/', '/proc/')):
            writable.append(point)
    if project is None or writable or ('rw' in project) != (mode == 'rw'):
        raise PipelineError(Exit.CONFINEMENT, f'isolation is not in force (writable: {writable[:3]}, project: {project})')
    parent = cfg.root.parent
    if (seen := os.listdir(parent)) != [cfg.root.name]:
        raise PipelineError(Exit.CONFINEMENT, f'{len(seen)} entries of {parent} are visible')
    log(f'confinement verified from mountinfo: project {"read-write" if mode == "rw" else "read-only"}, no other writable host path, siblings not visible')
