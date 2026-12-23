#!/usr/bin/env python3
"""
Regression tests for the checker, updater and publisher.

SIMULATION: every test gets its own project root below .tmp with local Git
remotes and a stand-in for the compile-and-test step. The checking, locking,
Git and publishing code is the production code; the root is injected through
Config here and nowhere else.
"""
import contextlib
import io
import json
import multiprocessing
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT / 'scripts'))
sys.dont_write_bytecode = True
SCRATCH = Path(os.environ.get('RZWASI_SCRATCH') or PROJECT / '.tmp')
SCRATCH.mkdir(exist_ok=True)

from rzp import build, commands, licenses, publish, source, state, targets  # noqa: E402
from rzp.config import Config  # noqa: E402
from rzp.util import Digest, Exit, PipelineError, RootLock, dump_json, is_safe_relpath, sha256_file, write_file  # noqa: E402

# The production code relies on the Git settings of the sandbox, such as disabled hooks and no
# optional locks. Read them from there, so that these tests also notice when one is lost.
for name in [n for n in os.environ if n.startswith('GIT_')]:
    del os.environ[name]
os.environ.update(re.findall(r'--setenv (GIT_\w+) ([^\s"$)]+)', (PROJECT / 'scripts/lib/sandbox.sh').read_text()))

GIT_ENV = {**os.environ, 'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_AUTHOR_NAME': 't', 'GIT_AUTHOR_EMAIL': 't@invalid',
           'GIT_COMMITTER_NAME': 't', 'GIT_COMMITTER_EMAIL': 't@invalid', 'GIT_AUTHOR_DATE': '2026-01-01T00:00:00Z', 'GIT_COMMITTER_DATE': '2026-01-01T00:00:00Z'}


def sh(*argv, cwd):
    return subprocess.run([str(a) for a in argv], cwd=cwd, env=GIT_ENV, check=True, capture_output=True, text=True).stdout.strip()


def fake_versions(_cfg):
    return {'emcc': 'simulated'}


def fake_plan(_cfg, chosen, _run):
    return dict(chosen)


def fake_produce(cfg, run_dir, staging, plan, fingerprint, versions, *, use_wasm_opt, skip_tests):
    """Writes a complete tiny release and source package."""
    staging.mkdir()
    for name in state.REQUIRED_FILES:
        (staging / name).parent.mkdir(exist_ok=True)
        (staging / name).write_text(f'{name} {plan["rzwasi_commit"]}\n')
    for name in ('index.d.ts', 'index.d.mts'):
        shutil.copy(cfg.root / 'js/index.d.ts', staging / name)
    archive = run_dir / 'source.tar.xz'
    archive.write_text(f'source {fingerprint}')
    digest = sha256_file(archive)
    name = f'sources/{digest[:12]}.tar.xz'
    write_file(staging / 'manifest.json', dump_json({
        'schema_version': 1, 'component': 'rzwasi-wasm', 'repository': 'https://github.com/IndAlok/rzwasi', 'upstream_license': 'LGPL-3.0-only',
        **{k: plan[k] for k in ('rzwasi_ref', 'rzwasi_commit', 'upstream_rizin_version', 'rizin_version', 'rizin_commit')},
        'jsdec_enabled': plan['jsdec'], 'dependencies': {}, 'toolchain': versions, 'optimization': {},
        'licensing': {'release_ready': True, 'unresolved': [], 'components': []},
        'wrapper_source_sha256': state.wrapper_sha256(cfg.root), 'build_fingerprint': fingerprint, 'built_at': str(time.time_ns()),
        'exported_rzweb_functions': ['rzweb_cmd'], 'source_package': {'path': name, 'bytes': archive.stat().st_size, 'sha256': digest},
        'verification': {'status': 'unverified' if skip_tests else 'verified'}, 'artifacts': state.inventory(staging)}))
    return None, archive, name


class Tree(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix='pipeline-', dir=SCRATCH)).resolve()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.root = self.base / 'project'
        self.root.mkdir()
        for name in ('js', 'locks', 'patches'):
            shutil.copytree(PROJECT / name, self.root / name)
        for name in ('scripts', 'tests', 'examples'):
            (self.root / name).mkdir()
            (self.root / name / 'file').write_text(name)
        (self.root / 'LICENSE').write_text('LGPL-3.0-only\n')
        (self.root / 'COPYING').write_text('GPL-3.0\n')
        (self.root / 'update-rzwasi.sh').write_text('#')
        self.upstream = self.base / 'rzwasi-remote'
        self.rizin = self.base / 'rizin-remote'
        for repo in (self.upstream, self.rizin):
            repo.mkdir()
            sh('git', 'init', '-q', '-b', 'main', cwd=repo)
        self.first = self.commit(VERSION='0.9.1\n', **{'build.sh': 'JSDEC_VERSION="${JSDEC_VERSION:-0.9.0}"\n', '.gitignore': '*.log\n'})
        self.rizin_commit = self.commit(self.rizin, a='1')
        sh('git', 'tag', '-a', '-m', 'release', 'v0.9.1', cwd=self.rizin)
        sh('git', 'tag', 'v0.9.0', cwd=self.rizin)
        self.cfg = Config(root=self.root, rzwasi_url=f'file://{self.upstream}', rizin_url=f'file://{self.rizin}', jsdec_url=f'file://{self.rizin}',
                          protocols='file', lock_timeout=0.3)
        self.runs = 0

    def commit(self, repo=None, **files):
        repo = repo or self.upstream
        for name, text in files.items():
            (repo / name).write_text(text)
        sh('git', 'add', '-A', cwd=repo)
        sh('git', 'commit', '-q', '--allow-empty', '-m', 'c', cwd=repo)
        return sh('git', 'rev-parse', 'HEAD', cwd=repo)

    def update(self, cfg=None, **kw):
        self.runs += 1
        run = self.root / '.tmp' / f'run-{self.runs}'
        run.mkdir(parents=True)
        kw = {'produce': fake_produce, 'verify_toolchain': fake_versions, 'plan_dependencies': fake_plan, **kw}
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return commands.update(cfg or self.cfg, run, **kw)
        finally:
            shutil.rmtree(run)

    def check(self, cfg=None, **kw):
        with contextlib.redirect_stdout(io.StringIO()):
            return commands.check(cfg or self.cfg, **kw)

    def fails(self, code, fn, *a, **kw):
        with self.assertRaises(PipelineError) as e:
            fn(*a, **kw)
        self.assertEqual(e.exception.code, code, str(e.exception))
        return str(e.exception)

    def drifts(self, text='', **kw):
        reasons = self.check(**kw)
        self.assertTrue(reasons, 'expected drift')
        self.assertIn(text, reasons[0])

    def snapshot(self):
        return {str(p.relative_to(self.root)): (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ino)
                for d in ('dist', 'sources') for p in sorted((self.root / d).rglob('*')) if p.is_file()}

    def edit_manifest(self, change):
        path = self.root / 'dist/manifest.json'
        m = json.loads(path.read_text())
        change(m)
        path.write_text(json.dumps(m))


class CheckerTest(Tree):
    def test_install_check_noop(self):
        self.drifts('dist is missing')
        self.assertEqual(self.update(), 'installed')
        self.assertEqual(self.check(), [])
        before = self.snapshot()
        self.assertEqual(self.update(), 'noop')
        self.assertEqual(self.check(), [])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(sorted(p.name for p in self.root.iterdir() if p.name.startswith('.dist')), [])

    def test_check_writes_nothing(self):
        self.update()

        def state_of():
            return sorted((str(p), p.lstat().st_mtime_ns, p.lstat().st_size) for p in self.root.rglob('*'))
        before = state_of()
        self.check()
        self.check(ref='main', jsdec=True)
        self.assertEqual(state_of(), before)

    def test_damaged_outputs_are_drift_and_get_repaired(self):
        self.update()
        dist = self.root / 'dist'
        good = {p: p.read_bytes() for p in dist.rglob('*') if p.is_file()}

        def omit(m):
            m['artifacts'] = [a for a in m['artifacts'] if a['path'] != 'LICENSE']
        cases = {
            'does not match its SHA-256': lambda: (dist / 'rizin.wasm').write_bytes(good[dist / 'rizin.wasm'].swapcase()),
            'wrong size': lambda: (dist / 'rizin.js').write_bytes(b''),
            'required file VERSION is missing': lambda: (dist / 'VERSION').unlink(),
            'unlisted file': lambda: (dist / 'extra.js').write_text('x'),
            'unexpected empty directory': lambda: (dist / 'empty').mkdir(),
            'omits required files: LICENSE': lambda: self.edit_manifest(omit),
            'twice': lambda: self.edit_manifest(lambda m: m['artifacts'].append(m['artifacts'][0])),
            'unsafe path': lambda: self.edit_manifest(lambda m: m['artifacts'][0].update(path='../js/index.mjs')),
            'gzip size': lambda: self.edit_manifest(lambda m: m['artifacts'][0].update(gzip_bytes=1)),
            'entry for': lambda: self.edit_manifest(lambda m: m['artifacts'][0].update(bytes='1')),
            'not verified': lambda: self.edit_manifest(lambda m: m['verification'].update(status='unverified')),
            'unresolved licensing obligations': lambda: self.edit_manifest(lambda m: m['licensing'].update(release_ready=False)),
            'manifest licensing fields are invalid': lambda: self.edit_manifest(lambda m: m.update(licensing={})),
            'schema': lambda: self.edit_manifest(lambda m: m.update(schema_version=2)),
            'not valid JSON': lambda: (dist / 'manifest.json').write_text('{'),
            'duplicate key': lambda: (dist / 'manifest.json').write_text('{"a":1,"a":2}'),
            'manifest.json is missing': lambda: (dist / 'manifest.json').unlink(),
        }
        for text, damage in cases.items():
            with self.subTest(text):
                damage()
                self.drifts(text)
                self.assertEqual(self.update(), 'exchanged')
                self.assertEqual(self.check(), [])

    def test_links_are_drift(self):
        self.update()
        f = self.root / 'dist/VERSION'
        data = f.read_bytes()
        f.unlink()
        (self.root / 'elsewhere').write_bytes(data)
        f.symlink_to(self.root / 'elsewhere')
        self.drifts('link')
        f.unlink()
        os.link(self.root / 'elsewhere', f)
        self.drifts('hard links')

    def test_source_package_is_checked(self):
        self.update()
        package = next((self.root / 'sources').iterdir())
        data = package.read_bytes()
        package.write_bytes(data.swapcase())
        self.drifts('source package')
        package.unlink()
        self.drifts('source package')

    def test_damaged_source_package_is_replaced(self):
        self.update()
        package = next((self.root / 'sources').iterdir())
        good = package.read_bytes()
        package.write_bytes(good.swapcase())
        self.drifts('source package')
        self.assertEqual(self.update(force=True), 'exchanged')
        self.assertEqual(package.read_bytes(), good)
        self.assertEqual(self.check(), [])

        victim = self.base / 'victim'
        victim.write_text('untouched')
        package.unlink()
        package.symlink_to(victim)
        self.drifts('source package')
        self.assertEqual(self.update(), 'exchanged')
        self.assertFalse(package.is_symlink())
        self.assertEqual(package.read_bytes(), good)
        self.assertEqual(victim.read_text(), 'untouched')

        package.unlink()
        package.mkdir()
        self.fails(Exit.UNSAFE_ROOT, self.update, force=True)

    def test_changed_local_inputs_are_drift(self):
        self.update()
        for name in ('COPYING', 'js/index.mjs', 'locks/abi.json', 'patches/0001-link-es-module-factory.patch', 'tests/file', 'scripts/file'):
            with self.subTest(name):
                path = self.root / name
                old = path.read_bytes()
                path.write_bytes(old + b'\n')
                self.drifts('fingerprint')
                path.write_bytes(old)
                self.assertEqual(self.check(), [])

    def test_selectors_are_part_of_the_state(self):
        self.update()
        self.drifts('rizin_version', rizin_version='0.9.0')
        self.drifts('fingerprint', use_wasm_opt=False)
        self.drifts('built from', ref=self.first)
        self.commit(self.rizin, a='2')
        self.drifts('jsdec', jsdec=True)

    def test_release_tag_moved(self):
        self.update()
        moved = self.commit(self.rizin, a='2')
        sh('git', 'tag', '-f', '-a', '-m', 'again', 'v0.9.1', cwd=self.rizin)
        self.drifts(moved)

    def test_operational_errors_are_not_drift(self):
        gone = replace(self.cfg, rzwasi_url=f'file://{self.base}/absent')
        self.fails(Exit.NETWORK, self.check, gone)  # even though dist is missing too
        self.update()
        self.fails(Exit.NETWORK, self.check, gone)
        self.fails(Exit.NETWORK, self.check, replace(self.cfg, rizin_url=f'file://{self.base}/absent'))
        self.fails(Exit.NETWORK, self.check, ref='no-such-branch')
        self.fails(Exit.NETWORK, self.check, rizin_version='9.9.9')
        with RootLock(self.root, exclusive=True, timeout=0):
            self.fails(Exit.LOCK, self.check)
        with RootLock(self.root, exclusive=False, timeout=0):
            self.assertEqual(self.check(), [])  # readers share
            self.fails(Exit.LOCK, self.update)
        (self.root / 'dist/manifest.json').chmod(0)
        with self.assertRaises(PermissionError):
            self.check()

    def test_network_failure_keeps_dist(self):
        self.update()
        before = self.snapshot()
        self.fails(Exit.NETWORK, self.update, replace(self.cfg, rzwasi_url=f'file://{self.base}/absent'), force=True)
        self.assertEqual(self.snapshot(), before)


class TargetTest(Tree):
    def resolve(self, ref=None):
        return targets.resolve(self.cfg, ref)

    def test_head_wins_over_tags(self):
        sh('git', 'tag', 'v9', cwd=self.upstream)
        second = self.commit(x='1')
        self.assertEqual(self.resolve(), targets.Target('refs/heads/main', second))

    def test_annotated_tags_are_peeled(self):
        sh('git', 'tag', '-a', '-m', 'm', 'rel', cwd=self.upstream)
        self.commit(x='1')
        for name in ('rel', 'tags/rel', 'refs/tags/rel'):
            self.assertEqual(self.resolve(name), targets.Target('refs/tags/rel', self.first))
        self.assertEqual(self.update(ref='rel'), 'installed')
        self.assertEqual(self.check(ref='refs/tags/rel'), [])
        self.assertEqual(targets.release_commit(self.cfg, self.cfg.rizin_url, '0.9.1'), self.rizin_commit)

    def test_names(self):
        sh('git', 'branch', 'both', cwd=self.upstream)
        sh('git', 'tag', 'both', cwd=self.upstream)
        self.fails(Exit.USAGE, self.resolve, 'both')
        self.assertEqual(self.resolve('refs/heads/both').ref, 'refs/heads/both')
        for bad in ('HEAD', 'main~1', 'main^', 'a..b', '-x', 'main@{1}', ':/x', self.first[:12], self.first.upper(), '', 'a b', 'refs/heads/', '/main'):
            with self.subTest(bad):
                self.fails(Exit.USAGE, self.resolve, bad)
        self.fails(Exit.NETWORK, self.resolve, 'refs/pull/1/head')
        for bad in ('v0.9.1', '0.9', 'nightly', '0.9.1-rc1', '00.9.1', '0.9.1\n'):
            with self.subTest(bad):
                self.fails(Exit.USAGE, targets.validate_version, bad)

    def test_tag_of_a_blob_is_refused(self):
        sh('git', 'tag', 'blob', 'HEAD:VERSION', cwd=self.upstream)
        self.fails(Exit.CHECKOUT, self.update, ref='blob')
        self.assertFalse((self.root / 'dist').exists())

    def test_full_commit(self):
        self.commit(x='1')
        self.update(ref=self.first)
        self.assertEqual(self.check(ref=self.first), [])
        self.fails(Exit.NETWORK, self.update, ref='0' * 40)
        self.assertEqual(self.check(ref=self.first), [])

    def test_new_upstream_commit(self):
        self.update()
        second = self.commit(x='1')
        self.drifts(self.first)
        self.assertEqual(self.update(), 'exchanged')
        self.assertEqual(sh('git', 'rev-parse', 'HEAD', cwd=self.root / 'rzwasi'), second)
        self.assertEqual(len(list((self.root / 'sources').iterdir())), 2)  # the older package stays

    def test_ref_moving_during_the_run(self):
        self.update()
        before = self.snapshot()

        def moving(*a, **kw):
            self.commit(x='later')
            return fake_produce(*a, **kw)
        self.fails(Exit.REF_MOVED, self.update, force=True, produce=moving)
        self.assertEqual(self.snapshot()['dist/manifest.json'], before['dist/manifest.json'])


class CheckoutTest(Tree):
    def setUp(self):
        super().setUp()
        self.update()
        self.repo = self.root / 'rzwasi'

    def refused(self):
        before = self.snapshot()
        self.drifts('checkout')
        self.fails(Exit.CHECKOUT, self.update)
        self.fails(Exit.CHECKOUT, self.update, force=True)
        self.assertEqual(self.snapshot(), before)

    def test_local_changes_are_kept_and_refused(self):
        cases = {'unstaged': lambda: (self.repo / 'VERSION').write_text('mine'), 'untracked': lambda: (self.repo / 'new').write_text('mine'),
                 'ignored': lambda: (self.repo / 'x.log').write_text('mine')}
        for name, change in cases.items():
            with self.subTest(name):
                change()
                self.refused()
                self.assertIn('mine', ''.join(p.read_text() for p in self.repo.iterdir() if p.is_file()))
                (self.repo / 'VERSION').write_text('0.9.1\n')
                for extra in ('new', 'x.log'):
                    (self.repo / extra).unlink(missing_ok=True)
        (self.repo / 'VERSION').write_text('staged')
        sh('git', 'add', 'VERSION', cwd=self.repo)
        self.refused()

    def test_hidden_changes(self):
        sh('git', 'update-index', '--assume-unchanged', 'VERSION', cwd=self.repo)
        (self.repo / 'VERSION').write_text('hidden')
        self.refused()

    def test_foreign_configuration(self):
        sh('git', 'config', 'filter.x.clean', 'touch pwned', cwd=self.repo)
        self.refused()
        sh('git', 'config', '--unset', 'filter.x.clean', cwd=self.repo)
        sh('git', 'config', 'remote.origin.url', 'file:///elsewhere', cwd=self.repo)
        self.refused()

    def test_checkout_replaced(self):
        shutil.rmtree(self.repo / '.git')
        self.refused()
        shutil.rmtree(self.repo)
        self.drifts('checkout rzwasi/ is missing')
        self.assertEqual(self.update(), 'noop')
        self.assertEqual(self.check(), [])

    def test_checkout_commit_mismatch_is_drift(self):
        second = self.commit(x='1')
        self.assertEqual(self.update(), 'exchanged')
        sh('git', 'checkout', '--quiet', '--detach', self.first, cwd=self.repo)
        self.drifts(f'checkout is at {self.first}, want {second}')
        self.assertEqual(self.update(), 'noop')
        self.assertEqual(sh('git', 'rev-parse', 'HEAD', cwd=self.repo), second)
        self.assertEqual(self.check(), [])

    def test_hooks_do_not_run(self):
        hook = self.repo / '.git/hooks/post-checkout'
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f'#!/bin/sh\ntouch {self.base}/pwned\n')
        hook.chmod(0o755)
        self.commit(x='1')
        self.update()
        self.assertFalse((self.base / 'pwned').exists())


class PublishTest(Tree):
    def setUp(self):
        super().setUp()
        self.update()
        self.good = self.snapshot()

    def assertUntouched(self):
        now = self.snapshot()
        self.assertEqual({k: v for k, v in now.items() if k in self.good}, self.good)

    def test_failed_build_and_failed_tests(self):
        for code in (Exit.BUILD, Exit.TEST):
            def broken(*a, code=code, **kw):
                fake_produce(*a, **kw)
                shutil.rmtree(a[2])
                raise PipelineError(code, 'simulated')
            self.fails(code, self.update, force=True, produce=broken)
            self.assertUntouched()
        self.assertEqual(self.check(), [])

    def test_child_exit_status_10_is_not_drift(self):
        from rzp.util import run
        self.fails(Exit.BUILD, lambda: run(['sh', '-c', 'exit 10'], code=Exit.BUILD))
        with self.assertRaises(AssertionError):
            PipelineError(Exit.DRIFT, 'reserved')

    def test_skip_never_promotes(self):
        self.assertEqual(self.update(skip_tests=True), 'unverified')
        self.assertUntouched()
        kept = next((self.root / '.unverified').iterdir())
        self.assertEqual(json.loads((kept / 'manifest.json').read_text())['verification']['status'], 'unverified')
        staging = self.root / '.dist.staging-x'
        kept.rename(staging)
        self.fails(Exit.PUBLISH, publish.promote, self.root, staging, commands.release_verifier(self.cfg))
        self.assertUntouched()

    def test_inputs_changing_during_the_run(self):
        def editing(*a, **kw):
            (self.root / 'js/index.mjs').write_text('changed')
            return fake_produce(*a, **kw)
        self.fails(Exit.CHECKOUT, self.update, force=True, produce=editing)
        self.assertUntouched()

    def test_unreleased_licensing_blocks_promotion(self):
        def blocked(cfg, run, staging, *a, **kw):
            r = fake_produce(cfg, run, staging, *a, **kw)
            path = staging / 'manifest.json'
            m = json.loads(path.read_text())
            m['licensing'] = {'release_ready': False, 'unresolved': [{'id': 'x'}], 'components': []}
            path.write_text(json.dumps(m))
            return r
        self.fails(Exit.PUBLISH, self.update, force=True, produce=blocked)
        self.assertUntouched()

        def mismatched(cfg, run, staging, *a, **kw):
            r = fake_produce(cfg, run, staging, *a, **kw)
            path = staging / 'manifest.json'
            m = json.loads(path.read_text())
            m['licensing'] = {'release_ready': True, 'unresolved': [{'id': 'x'}], 'components': []}
            path.write_text(json.dumps(m))
            return r
        self.fails(Exit.PUBLISH, self.update, force=True, produce=mismatched)
        self.assertUntouched()

    def test_tampered_staging_is_not_published(self):
        def tampering(cfg, run, staging, *a, **kw):
            r = fake_produce(cfg, run, staging, *a, **kw)
            (staging / 'rizin.js').write_text('swapped after testing')
            return r
        self.fails(Exit.PUBLISH, self.update, force=True, produce=tampering)
        self.assertUntouched()

    def test_unsupported_exchange_keeps_dist(self):
        def unsupported(*_):
            raise PipelineError(Exit.PUBLISH, 'simulated EINVAL')
        self.fails(Exit.PUBLISH, self.update, replace(self.cfg, exchange=unsupported), force=True)
        self.assertUntouched()
        self.assertFalse((self.root / publish.JOURNAL).exists())

    def swap(self, damage=None, then=None):
        """Real exchange followed by damage to the live copy or an exception."""
        calls = []

        def exchange(src, dst, flags):
            calls.append(1)
            if len(calls) == 1 or damage != 'no rollback':
                publish.renameat2(src, dst, flags)
            else:
                raise PipelineError(Exit.PUBLISH, 'simulated rollback failure')
            if len(calls) == 1:
                if damage:
                    (self.root / 'dist/rizin.js').write_text('damaged in place')
                if then:
                    raise then
        return replace(self.cfg, exchange=exchange)

    def test_post_swap_failure_rolls_back(self):
        self.assertIn('previous state restored', self.fails(Exit.PUBLISH, self.update, self.swap('yes'), force=True))
        self.assertUntouched()
        self.assertEqual(self.check(), [])

    def test_failed_rollback_keeps_everything_and_recovers(self):
        self.assertIn('Nothing was deleted', self.fails(Exit.PUBLISH, self.update, self.swap('no rollback'), force=True))
        self.assertTrue((self.root / publish.JOURNAL).exists())
        self.drifts('interrupted promotion')
        self.assertEqual(self.update(), 'noop')  # recovery restores the previous release
        self.assertUntouched()

    def test_interrupt_after_swap_keeps_journal_and_recovers(self):
        for exc, damage in ((KeyboardInterrupt(), 'yes'), (SystemExit(130), 'yes'), (KeyboardInterrupt(), None)):
            with self.subTest(exc=type(exc).__name__, damage=damage):
                with self.assertRaises(type(exc)):
                    self.update(self.swap(damage=damage, then=exc), force=True)
                journal_path = self.root / publish.JOURNAL
                self.assertTrue(journal_path.exists())
                staging = self.root / json.loads(journal_path.read_text())['staging']
                self.assertTrue(staging.is_dir())
                self.assertEqual(self.update(), 'noop')
                self.assertEqual(self.check(), [])
                self.assertEqual([p.name for p in self.root.glob('.dist*')], [])
                if damage:
                    self.assertUntouched()
                else:
                    self.good = self.snapshot()

    def test_skip_smoke_test_does_not_recover_or_touch_dist(self):
        with self.assertRaises(KeyboardInterrupt):
            self.update(self.swap(damage='yes', then=KeyboardInterrupt()), force=True)
        journal_path = self.root / publish.JOURNAL
        staging = self.root / json.loads(journal_path.read_text())['staging']

        def state_of():
            return {
                str(p.relative_to(self.root)): (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ino)
                for target in (self.root / 'dist', staging, journal_path)
                for p in ([target] if target.is_file() else sorted(target.rglob('*')))
                if p.is_file()
            }
        before = state_of()
        self.assertIn('normal run', self.fails(Exit.PUBLISH, self.update, skip_tests=True))
        self.assertEqual(state_of(), before)
        self.assertFalse((self.root / '.unverified').exists())
        self.assertEqual(self.update(), 'noop')
        self.assertUntouched()
        self.assertEqual(self.check(), [])

    def kill_during(self, when):
        """A child process that dies without cleanup, as with SIGKILL."""
        def exchange(src, dst, flags):
            if when == 'after':
                publish.renameat2(src, dst, flags)
            os._exit(77)
        cfg = replace(self.cfg, exchange=exchange)
        child = multiprocessing.get_context('fork').Process(target=self.update, args=(cfg,), kwargs={'force': True})
        child.start()
        child.join()
        self.assertEqual(child.exitcode, 77)
        shutil.rmtree(self.root / '.tmp')
        self.assertTrue((self.root / publish.JOURNAL).exists())

    def test_killed_before_and_after_the_swap(self):
        self.kill_during('before')
        self.assertUntouched()
        self.assertEqual(self.update(), 'noop')
        self.assertUntouched()
        self.kill_during('after')
        self.assertEqual(self.update(), 'noop')
        self.assertNotEqual(self.snapshot()['dist/manifest.json'], self.good['dist/manifest.json'])
        self.assertEqual(self.check(), [])
        self.assertEqual([p.name for p in self.root.glob('.dist*')], [])

    def test_recovery_refuses_to_guess(self):
        write_file(self.root / publish.JOURNAL, dump_json({'schema': 1, 'staging': '.dist.staging-gone', 'new': 'a', 'old': 'b', 'replacing': True}))
        self.fails(Exit.PUBLISH, self.update)
        self.assertUntouched()

    def test_dist_must_be_a_real_directory(self):
        (self.root / 'dist').rename(self.root / 'moved')
        (self.root / 'dist').symlink_to('moved')
        self.fails(Exit.UNSAFE_ROOT, self.update, force=True)
        self.fails(Exit.UNSAFE_ROOT, self.check)

    def test_concurrent_writers(self):
        def slow(*a, **kw):
            time.sleep(0.6)
            return fake_produce(*a, **kw)
        ctx = multiprocessing.get_context('fork')
        results = ctx.Queue()

        def attempt(number):
            self.runs = number * 10
            try:
                results.put(self.update(force=True, produce=slow))
            except PipelineError as e:
                results.put(e.code)
        children = [ctx.Process(target=attempt, args=(n,)) for n in (1, 2)]
        for c in children:
            c.start()
        got = sorted((results.get(timeout=20) for _ in children), key=str)
        for c in children:
            c.join()
        self.assertEqual(got, [Exit.LOCK, 'exchanged'])
        self.assertEqual(self.check(), [])

    def test_exchange_has_no_visibility_gap(self):
        other = self.root / '.dist.staging-other'
        shutil.copytree(self.root / 'dist', other)
        ctx = multiprocessing.get_context('fork')
        stop = ctx.Event()
        misses = ctx.Queue()

        def watch():
            count = reads = 0
            while not stop.is_set():
                reads += 1
                count += not os.path.exists(self.root / 'dist/manifest.json')
            misses.put((count, reads))
        watcher = ctx.Process(target=watch)
        watcher.start()
        for _ in range(2000):
            publish.renameat2(other, self.root / 'dist', publish.RENAME_EXCHANGE)
        stop.set()
        count, reads = misses.get(timeout=10)
        watcher.join()
        self.assertGreater(reads, 100)
        self.assertEqual(count, 0)


class BuildLogicTest(Tree):
    LINK = ("emcc -sMODULARIZE=1 -sEXPORT_ES6=1 -sEXPORT_NAME=createRizin -sENVIRONMENT=web,worker,node -sINVOKE_RUN=0 -sEXIT_RUNTIME=0 "
            "-sFORCE_FILESYSTEM=1 -sALLOW_MEMORY_GROWTH=1 -sEXPORTED_RUNTIME_METHODS=FS,callMain,ccall,cwrap")

    def test_link_settings_and_undefined_symbols(self):
        log = '[1/3] Linking target binrz/rz-asm/rz-asm.js\nwarning: undefined symbol: x (referenced by y)\n[2/3] Linking target binrz/rizin/rizin.js\n'
        self.assertEqual(build.link_facts(log, self.LINK)['undefined_symbols'], {'rizin.js': [], 'unshipped tools': ['x']})
        self.fails(Exit.BUILD, build.link_facts, log + 'warning: undefined symbol: z (referenced by y)\n', self.LINK)
        for bad in (self.LINK.replace('MODULARIZE=1', 'MODULARIZE=0'), self.LINK + ' -sMODULARIZE=0', self.LINK + ' -pthread', self.LINK.replace(',cwrap', '')):
            self.fails(Exit.UPSTREAM_CHANGED, build.link_facts, log, bad)

    def test_abi_change_is_refused(self):
        api = (PROJECT / 'rzwasi/patches/rzweb_session_api.c')
        if not api.exists():
            self.skipTest('needs the managed checkout')
        (self.upstream / 'patches').mkdir()
        text, script = api.read_text(), (PROJECT / 'rzwasi/build.sh').read_text()

        def abi(**files):
            commit = self.commit(**{'patches/rzweb_session_api.c': text, 'build.sh': script, **files})
            self.update(ref=commit)
            return build.read_abi(self.cfg, commit)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(len(abi()), 14)
            for old, new in (('int write_mode, int io_cache)', 'int io_cache, int write_mode)'), ('MAX_SESSIONS 8', 'MAX_SESSIONS 4')):
                self.fails(Exit.UPSTREAM_CHANGED, abi, **{'patches/rzweb_session_api.c': text.replace(old, new)})
            self.fails(Exit.UPSTREAM_CHANGED, abi, **{'build.sh': script.replace('_rzweb_cmd,', '')})

    def test_license_helpers(self):
        self.assertEqual(licenses.select_license('zstd', 'BSD-3-Clause OR GPL-2.0-only'), 'BSD-3-Clause')
        self.assertEqual(licenses.select_license('blake2', 'CC0-1.0 OR OpenSSL OR Apache-2.0'), 'CC0-1.0')
        self.assertEqual(licenses.select_license('blake3', 'CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception'), 'CC0-1.0')
        self.assertEqual(licenses.select_license('Emscripten JS runtime (rizin.js)', 'MIT OR NCSA'), 'MIT')
        self.assertIsNone(licenses.select_license('zlib', 'Zlib'))
        self.fails(Exit.UPSTREAM_CHANGED, licenses.select_license, 'unknown', 'MIT OR GPL-2.0-only')
        sample = (
            '// SPDX-FileCopyrightText: 2024 Example Dev <e@example.org>\r\n'
            '/* Copyright © 2024 Another Dev */\n'
            '/* Copyright 1998-2001 Karl Stenerud. All rights reserved. */\n'
            'Copyright (c) <year> <owner>\n'
        )
        self.assertEqual(
            licenses.extract_copyrights(sample),
            {'2024 Example Dev <e@example.org>', 'Copyright © 2024 Another Dev', 'Copyright 1998-2001 Karl Stenerud. All rights reserved.'},
        )
        self.assertTrue(licenses.scan_untagged_copyleft('licensed under GPL-2.0-only'))
        self.assertTrue(licenses.scan_untagged_copyleft('GNU General Public License as published by the FSF; version 2 of the License.'))
        self.assertFalse(licenses.scan_untagged_copyleft('GNU General Public License version 2 or (at your option) any later version.'))
        self.assertFalse(licenses.scan_untagged_copyleft('MIT License'))
        isc = '/* Copyright (c) 2015 Nicholas Marriott <nicm@openbsd.org>\n * Permission to use, copy, modify, and distribute this software for any\n * purpose with or without fee is hereby granted */\n'
        self.assertTrue(licenses.ISC_RE.search(isc))
        self.assertEqual(licenses.extract_copyrights('Copyright 1995-2026 Mark Adler ";'), {'Copyright 1995-2026 Mark Adler'})
        wrapped = (
            '/*\n'
            ' * Copyright 2011, 2012 The Regents of the University of\n'
            ' * California.  All rights reserved.\n'
            ' * Copyright (C) 1999-2015, International Business Machines\n'
            ' * Corporation and others.  All Rights Reserved.\n'
            ' * Copyright 2012, Samuel Neves <sneves@dei.uc.pt>.  You may use this under the\n'
            ' * terms of the CC0.\n'
            ' */\n'
            '// © 2016 and later: Unicode, Inc. and others.\n'
        )
        self.assertEqual(
            licenses.extract_copyrights(wrapped),
            {
                'Copyright 2011, 2012 The Regents of the University of California. All rights reserved.',
                'Copyright (C) 1999-2015, International Business Machines Corporation and others. All Rights Reserved.',
                'Copyright 2012, Samuel Neves <sneves@dei.uc.pt>.',
                '© 2016 and later: Unicode, Inc. and others.',
            },
        )
        musashi = '/* Copyright 1998-2001 Karl Stenerud.\n * Permission is hereby granted, free of charge, to any person obtaining\n * a copy of this software */'
        self.assertIn('MIT', licenses.detect_license_families(musashi))
        self.assertFalse(licenses.spdx_allows_family('BSD-3-Clause AND Apache-2.0 WITH LLVM-exception', 'MIT'))
        self.assertTrue(licenses.spdx_allows_family('Unicode-DFS-2016', 'Unicode'))
        self.assertEqual(licenses.embedded_match('tree-sitter', 'lib/src/unicode/utf8.h')[:2], ('tree-sitter-icu', 'Unicode-DFS-2016'))
        self.assertEqual(licenses.embedded_match('capstone-next', 'arch/M68K/M68KDisassembler.c')[:2], ('capstone-musashi', 'MIT'))
        sub = self.base / 'fake-sub'
        (sub / 'sub').mkdir(parents=True)
        (sub / 'LICENSE').write_text('top')
        (sub / 'sub/LICENSE').write_text('nested-different')
        self.assertEqual(licenses.discover_nested_licenses(sub, ['sub/a.c'], 'fake-sub', 'LICENSE'), ['sub/LICENSE'])
        (sub / 'sub/LICENSE').write_text('top')
        self.assertEqual(licenses.discover_nested_licenses(sub, ['sub/a.c'], 'fake-sub', 'LICENSE'), [])

    def test_modification_notice(self):
        plan = {'rzwasi_commit': 'a' * 40, 'rizin_commit': 'b' * 40, 'rizin_version': '0.9.1'}
        patch = 'Change a thing.\n\nDate: 2026-01-02\n\nWhy.\n\ndiff --git a/build.sh b/build.sh\n--- a/build.sh\n+++ b/build.sh\n@@ -1 +1 @@\n-a\n+b\n'
        diff = '--- package/sources/rizin/librz/x.c\n+++ work/rzwasi/.rizin-src/librz/x.c\n@@ -1 +1 @@\n-a\n+b\n'

        def notice(patches=None, original='SPDX-License-Identifier: LGPL-3.0-only', diff=diff):
            return build.modification_notice(plan, '2025-12-31', patches or {'0001-a.patch': patch}, diff, lambda _: original)
        text = notice()
        self.assertIn('### 0001-a.patch\n\nDate: 2026-01-02\n\nChange a thing.\n\n- build.sh\n', text)
        self.assertIn('dated 2025-12-31', text)
        self.assertIn('- librz/x.c\n', text)
        self.assertIn('0002-b.patch', self.fails(Exit.INTERNAL, notice, {'0002-b.patch': patch.replace('Date: ', 'On ')}))
        self.assertIn('librz/x.c', self.fails(Exit.UPSTREAM_CHANGED, notice, original='SPDX-License-Identifier: LGPL-2.1-only'))
        self.fails(Exit.UPSTREAM_CHANGED, notice, diff=diff.replace('librz/', 'subprojects/libmspack/'))
        for path in sorted((PROJECT / 'patches').glob('*.patch')):
            notice({path.name: path.read_text()})

    def test_embedded_components_are_still_audited(self):
        from unittest import mock

        def run_case(icu_text, musashi_text):
            tree = self.base / f'audit-{time.time_ns()}'
            build_dir = tree / 'build-wasm'
            sdk = tree / 'sdk'
            (tree / 'librz').mkdir(parents=True)
            (tree / 'subprojects/tree-sitter/lib/src/unicode').mkdir(parents=True)
            (tree / 'subprojects/capstone-next/LICENSES').mkdir(parents=True)
            (tree / 'subprojects/capstone-next/arch/M68K').mkdir(parents=True)
            build_dir.mkdir()
            (sdk / 'LICENSE').parent.mkdir(parents=True)
            (sdk / 'LICENSE').write_text('MIT OR NCSA\n')
            rz_c = tree / 'librz/core.c'
            rz_c.write_text('// SPDX-License-Identifier: LGPL-3.0-only\n')
            ts_root = tree / 'subprojects/tree-sitter'
            (ts_root / 'LICENSE').write_text('The MIT License\n')
            ts_c = ts_root / 'lib/src/lib.c'
            ts_c.write_text('/* tree-sitter */\n')
            icu_lic = ts_root / 'lib/src/unicode/LICENSE'
            icu_lic.write_text('COPYRIGHT AND PERMISSION NOTICE (ICU 58 and later)\n')
            icu_h = ts_root / 'lib/src/unicode/utf8.h'
            icu_h.write_text(icu_text)
            cs_root = tree / 'subprojects/capstone-next'
            (cs_root / 'LICENSES/LICENSE.TXT').write_text('Capstone disassembly framework\n')
            cs_c = cs_root / 'cs.c'
            cs_c.write_text('/* capstone */\n')
            m68k_c = cs_root / 'arch/M68K/M68KDisassembler.c'
            m68k_c.write_text(musashi_text)
            deps = [str(p) for p in (rz_c, ts_c, icu_h, cs_c, m68k_c)]
            with (
                mock.patch.object(licenses, 'linked_objects', return_value=set(deps)),
                mock.patch.object(licenses, 'object_paths', return_value=(set(deps), set(), set())),
                mock.patch.object(licenses, 'dependency_files', return_value=set(deps)),
            ):
                return licenses.audit(tree, build_dir, None, sdk)

        clean_icu = '// © 2016 and later: Unicode, Inc. and others.\n// License & terms of use: http://www.unicode.org/copyright.html\n'
        clean_musashi = '/* MUSASHI\n * Copyright 1998-2001 Karl Stenerud.\n * Permission is hereby granted, free of charge, to any person obtaining\n * a copy of this software */\n'
        self.assertEqual(run_case(clean_icu, clean_musashi)['unresolved'], [])
        self.assertEqual(run_case('// SPDX-License-Identifier: Unicode-DFS-2016\n' + clean_icu, clean_musashi)['unresolved'], [])
        self.assertEqual(run_case(clean_icu, '// SPDX-License-Identifier: MIT\n' + clean_musashi)['unresolved'], [])

        for label, icu_text, musashi_text, expected_ids, expected_file in (
            ('icu-gpl2-spdx', '// SPDX-License-Identifier: GPL-2.0-only\n' + clean_icu, clean_musashi, {'gpl-2.0-only-conflict', 'embedded-license-review'}, 'subprojects/tree-sitter/lib/src/unicode/utf8.h'),
            ('icu-gpl2-prose', clean_icu + '/* GNU General Public License version 2 of the License. */\n', clean_musashi, {'embedded-license-review'}, 'subprojects/tree-sitter/lib/src/unicode/utf8.h'),
            ('icu-apache-spdx', '// SPDX-License-Identifier: Apache-2.0\n' + clean_icu, clean_musashi, {'embedded-license-review'}, 'subprojects/tree-sitter/lib/src/unicode/utf8.h'),
            ('musashi-gpl2-spdx', clean_icu, '// SPDX-License-Identifier: GPL-2.0-only\n' + clean_musashi, {'gpl-2.0-only-conflict', 'embedded-license-review'}, 'subprojects/capstone-next/arch/M68K/M68KDisassembler.c'),
        ):
            with self.subTest(label):
                res = run_case(icu_text, musashi_text)
                self.assertEqual({u['id'] for u in res['unresolved']}, expected_ids)
                self.assertTrue(any(expected_file in f for u in res['unresolved'] for f in u['files']), res['unresolved'])

    def test_reuse_toml_and_rzwasi_attribution_and_lgpl_inventory(self):
        from unittest import mock

        anns_tree = self.base / f'reuse-{time.time_ns()}'
        build_dir = anns_tree / 'build-wasm'
        pristine = self.base / f'pristine-{time.time_ns()}'
        rzwasi = self.base / f'rzwasi-{time.time_ns()}'
        sdk = anns_tree / 'sdk'
        for d in (anns_tree / 'librz/include/rz_util', anns_tree / 'librz/hash/algorithms/sm3',
                  anns_tree / 'binrz/rizin', build_dir, pristine / 'librz/include/rz_util',
                  pristine / 'librz/hash/algorithms/sm3', rzwasi / 'patches', sdk):
            d.mkdir(parents=True, exist_ok=True)
        (sdk / 'LICENSE').write_text('MIT OR NCSA\n')
        (rzwasi / 'LICENSE').write_text('LGPL-3.0-only\n')
        (rzwasi / 'patches/rzweb_session_api.c').write_text('/* shim */\n')
        (pristine / 'REUSE.toml').write_text(
            'version = 1\n\n'
            '[[annotations]]\n'
            'path = ["librz/include/**/**.h", "librz/include/**.h"]\n'
            'precedence = "aggregate"\n'
            'SPDX-FileCopyrightText = "2021 RizinOrg <info@rizin.re>"\n'
            'SPDX-License-Identifier = "LGPL-3.0-only"\n'
        )
        inline_c = anns_tree / 'librz/core.c'
        inline_c.write_text('// SPDX-License-Identifier: LGPL-3.0-only\n')
        sm3_c = anns_tree / 'librz/hash/algorithms/sm3/sm3.c'
        sm3_c.write_text('// SPDX-License-Identifier: LGPL-2.1-only\n')
        (pristine / 'librz/hash/algorithms/sm3/sm3.c').write_text(sm3_c.read_text())
        hdr = anns_tree / 'librz/include/rz_util/rz_buf.h'
        hdr.write_text('/* plain header */\n')
        (pristine / 'librz/include/rz_util/rz_buf.h').write_text(hdr.read_text())
        shim = anns_tree / 'binrz/rizin/rzweb_session_api.c'
        shim.write_text('/* added by rzwasi */\n')
        deps = [str(p) for p in (inline_c, sm3_c, hdr, shim)]

        def run_audit(extra_deps=()):
            all_deps = set(deps) | {str(p) for p in extra_deps}
            with (
                mock.patch.object(licenses, 'linked_objects', return_value=all_deps),
                mock.patch.object(licenses, 'object_paths', return_value=(all_deps, set(), set())),
                mock.patch.object(licenses, 'dependency_files', return_value=all_deps),
            ):
                return licenses.audit(anns_tree, build_dir, None, sdk, pristine_rizin=pristine, rzwasi_tree=rzwasi)

        res = run_audit()
        self.assertEqual(res['unresolved'], [])
        self.assertEqual(res['attribution'], {
            'inline_spdx': 2, 'reuse_toml': 1, 'rzwasi_license': 1, 'subproject_reuse_toml': 0, 'unattributed': 0,
        })
        self.assertEqual(res['attribution_paths']['reuse_toml'], ['librz/include/rz_util/rz_buf.h'])
        self.assertEqual(res['attribution_paths']['rzwasi_license'], ['binrz/rizin/rzweb_session_api.c'])
        self.assertEqual(res['lgpl_files'], {'LGPL-2.1-only': ['librz/hash/algorithms/sm3/sm3.c']})
        self.assertIn('2021 RizinOrg <info@rizin.re>', res['holders']['LGPL-3.0-only'])

        stray = anns_tree / 'librz/stray.c'
        stray.write_text('/* no tag and not in REUSE.toml */\n')
        res_stray = run_audit([stray])
        self.assertEqual({u['id'] for u in res_stray['unresolved']}, {'unattributed-rizin-files'})
        self.assertEqual(res_stray['attribution_paths']['unattributed'], ['librz/stray.c'])

        # Copyleft prose inside a REUSE.toml-covered header still triggers manual review.
        hdr_bad = anns_tree / 'librz/include/rz_util/bad.h'
        hdr_bad.write_text('/* GNU General Public License version 2 of the License. */\n')
        res_bad = run_audit([hdr_bad])
        self.assertIn('untagged-copyleft-review', {u['id'] for u in res_bad['unresolved']})

        # Precedence check: override beats closest and aggregate.
        ov = self.base / f'ov-{time.time_ns()}'
        ov.mkdir()
        (ov / 'REUSE.toml').write_text(
            'version = 1\n'
            '[[annotations]]\npath = "a/**"\nprecedence = "aggregate"\nSPDX-License-Identifier = "MIT"\nSPDX-FileCopyrightText = "A"\n'
            '[[annotations]]\npath = "a/b.c"\nprecedence = "override"\nSPDX-License-Identifier = "BSD-2-Clause"\nSPDX-FileCopyrightText = "B"\n'
        )
        self.assertEqual(licenses.match_reuse(licenses.load_reuse_annotations(ov), 'a/b.c'), (['BSD-2-Clause'], ['B']))
        self.assertEqual(licenses.match_reuse(licenses.load_reuse_annotations(ov), 'a/c.c'), (['MIT'], ['A']))

    def test_digest_is_unambiguous(self):
        self.assertNotEqual(Digest('d').add('ab').add('c').hexdigest(), Digest('d').add('a').add('bc').hexdigest())
        for bad in ('/a', '../a', 'a/../b', 'a//b', './a', 'a/', '', 'a\nb', None, 3):
            self.assertFalse(is_safe_relpath(bad), bad)


class ScriptTest(unittest.TestCase):
    script = PROJECT / 'update-rzwasi.sh'

    def call(self, *args, script=None):
        return subprocess.run([script or self.script, *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)

    def test_arguments_are_rejected_before_anything_runs(self):
        for args in (['--nope'], ['extra'], ['--ref'], ['--ref', ''], ['--ref', '--check'], ['--rizin-version', 'v0.9.1'], ['--rizin-version', 'nightly'],
                     ['--check', '--force'], ['--skip-smoke-test', '--check'], ['--ref', 'a^b'], ['--ref', '$(id)'], ['--force', '--force'], ['--ref=main']):
            with self.subTest(args):
                r = self.call(*args)
                self.assertEqual((r.returncode, r.stdout), (Exit.USAGE, ''), r.stderr)
                self.assertTrue(r.stderr.startswith('error: '))

    def test_help(self):
        for flag in ('-h', '--help'):
            r = self.call(flag)
            self.assertEqual((r.returncode, r.stderr), (0, ''))
            for option in ('--ref', '--rizin-version', '--jsdec', '--no-opt', '--force', '--skip-smoke-test', '--check'):
                self.assertIn(option, r.stdout)

    def test_a_complete_checkout_runs_anywhere(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
            root = Path(d).resolve() / 'moved'
            root.mkdir()
            for name in ('scripts', 'patches', 'locks', 'js', 'examples', 'tests'):
                shutil.copytree(PROJECT / name, root / name, ignore=shutil.ignore_patterns('__pycache__'))
            for name in ('LICENSE', 'COPYING'):
                shutil.copy(PROJECT / name, root)
            script = root / 'update-rzwasi.sh'
            text = self.script.read_text()
            self.assertTrue(text.endswith('\nmain "$@"\n'))
            script.write_text(text.removesuffix('main "$@"\n') + 'check_root\necho "$PROJECT_ROOT"\n')
            script.chmod(0o755)
            r = self.call(script=script)
            self.assertEqual((r.returncode, r.stdout), (0, f'{root}\n'), r.stderr)
            (root / 'locks/abi.json').unlink()
            r = self.call(script=script)
            self.assertEqual(r.returncode, Exit.UNSAFE_ROOT)
            self.assertIn('locks/abi.json is missing', r.stderr)

    def test_locations_that_cannot_be_confined(self):
        code = 'source <(sed "/^main /d" "$0"); location_problem "$1"'
        for path, fine in (('/home/me/rzwasi-wasm', True), ('/srv/x', True), ('/home/사용자/rz', True), ('/tmpfiles/rz', True), ('/nix/work/rz', True),
                           ('/', False), ('/rzwasi-wasm', False), ('/tmp/rz', False), ('/build/rz', False), ('/opt/rz', False), ('/usr/src/rz', False),
                           ('/nix/store/rz', False), ('/home/me/a b', False), ('/home/me/a:b', False), ('/home/me/a\nb', False), ("/home/me/a'b", False),
                           ('/home/me/a"b', False), ('/home/me/a\\b', False), ('/home/me/$x', False), ('/home/me/`x`', False)):
            with self.subTest(path):
                r = subprocess.run(['bash', '-c', code, self.script, path], capture_output=True, text=True)
                self.assertEqual((r.returncode, r.stderr, not r.stdout), (0, '', fine), r.stdout)

    def test_stray_copies_and_links_are_refused(self):
        with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
            copy = Path(d) / 'update-rzwasi.sh'
            shutil.copy(self.script, copy)
            r = self.call('--check', script=copy)
            self.assertEqual(r.returncode, Exit.UNSAFE_ROOT)
            self.assertIn('not a complete rzwasi-wasm checkout', r.stderr)
            link = Path(d) / 'link.sh'
            link.symlink_to(self.script)
            self.assertEqual(self.call('--check', script=link).returncode, Exit.UNSAFE_ROOT)

    def test_child_statuses_do_not_leak(self):
        code = 'source <(sed "/^main /d" "$0"); MODE=$1; status=0; finish "$2" || status=$?; echo "$status"'
        for mode, status, want in (('update', 10, 11), ('check', 10, 10), ('check', 1, 11), ('update', 137, 11), ('update', 9, 9), ('check', 0, 0)):
            r = subprocess.run(['bash', '-c', code, self.script, mode, str(status)], capture_output=True, text=True)
            self.assertEqual(r.stdout.strip(), str(want), (mode, status, r.stderr))

    def test_readme_examples_are_the_tested_files(self):
        readme = (PROJECT / 'README.md').read_text()
        for name in ('rzwasi-worker.mjs', 'rzwasi-client.mjs'):
            self.assertIn((PROJECT / 'examples' / name).read_text().strip(), readme, name)


if __name__ == '__main__':
    unittest.main()
