#!/usr/bin/env python3
"""Internal entry point of update-rzwasi.sh. Runs inside the sandbox only."""
import argparse
import os
import signal
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))

from rzp import commands, licenses, targets, toolchain  # noqa: E402
from rzp.config import Config  # noqa: E402
from rzp.util import Exit, PipelineError, RootLock, dump_json, write_file  # noqa: E402


def main(argv):
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('mode', choices=['preflight', 'check', 'update', 'bootstrap', 'toolchain', 'digests', 'audit'])
    p.add_argument('--run-dir', type=Path)
    p.add_argument('--ref')
    p.add_argument('--rizin-version')
    p.add_argument('--jsdec', action='store_true')
    p.add_argument('--no-opt', action='store_true')
    p.add_argument('--force', action='store_true')
    p.add_argument('--skip-smoke-test', action='store_true')
    p.add_argument('rest', nargs='*')
    a = p.parse_args(argv)
    cfg = Config(root=ROOT, lock_timeout=float(os.environ.get('RZWASI_LOCK_TIMEOUT', 20)))
    if a.mode == 'audit':  # inside the nested build sandbox
        tree, result = Path(a.rest[0]), Path(a.rest[1])
        write_file(result, dump_json(licenses.audit(
            tree, tree / 'build-wasm', tree.parent / '.jsdec-src', Path('/build/package/sources/emscripten'),
            pristine_rizin=Path('/build/package/sources/rizin'),
            rzwasi_tree=Path('/build/package/sources/rzwasi'))))
        return Exit.OK
    commands.confinement(cfg, 'rw' if a.mode in ('update', 'bootstrap') else 'ro')
    selectors = {'ref': a.ref, 'rizin_version': a.rizin_version, 'jsdec': a.jsdec}
    if a.rizin_version is not None:
        targets.validate_version(a.rizin_version)
    if a.mode == 'preflight':
        targets.resolve(cfg, a.ref)
        if a.rizin_version:
            targets.release_commit(cfg, cfg.rizin_url, a.rizin_version)
        if not a.skip_smoke_test and not os.environ.get('RZWASI_BROWSER'):
            raise PipelineError(Exit.PREREQUISITE, 'no Firefox or Chromium found: the browser gate is mandatory (see --skip-smoke-test for a diagnostic build)')
        toolchain.verify(cfg)
    elif a.mode == 'check':
        if reasons := commands.check(cfg, use_wasm_opt=not a.no_opt, **selectors):
            for reason in reasons:
                print(f'drift: {reason}')
            return Exit.DRIFT
        print('current: dist matches the target, the pins and its manifest')
    elif a.mode == 'update':
        commands.update(cfg, a.run_dir, use_wasm_opt=not a.no_opt, force=a.force, skip_tests=a.skip_smoke_test, **selectors)
    elif a.mode == 'bootstrap':
        with RootLock(ROOT, exclusive=True, timeout=cfg.lock_timeout):
            toolchain.bootstrap(cfg, a.run_dir)
    elif a.mode == 'toolchain':
        for name, version in toolchain.verify(cfg).items():
            print(f'{name}: {version}')
    elif a.mode == 'digests':
        toolchain.print_digests(cfg)
    return Exit.OK


if __name__ == '__main__':
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        code = main(sys.argv[1:])
    except PipelineError as e:
        print(f'error: {e}', file=sys.stderr)
        code = e.code
    except Exception:  # a defect here must never look like success or drift
        traceback.print_exc()
        code = Exit.INTERNAL
    sys.stdout.flush()
    sys.exit(code)
