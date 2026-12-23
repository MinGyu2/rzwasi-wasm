"""From pinned sources to a tested staging directory."""
import json
import os
import re
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import licenses, source, state, toolchain
from .config import REPOSITORY, SCHEMA
from .util import Exit, PipelineError, dump_json, log, out, read_json, run, sha256_file, tail, write_file

# Exactly what emcc 3.1.50 enables by default; wasm-opt rejects input using more.
WASM_FEATURES = ('--mvp-features', '--enable-mutable-globals', '--enable-sign-ext')
# Exported by the upstream build and used by js/index.mjs.
WRAPPED_ABI = ('rzweb_create_session', 'rzweb_close_session', 'rzweb_open_file', 'rzweb_cmd', 'rzweb_get_last_error')


def now():
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())


def confined(cfg, run_dir, argv, **kw):
    """
    Runs a program with no network and everything read-only except `run_dir`,
    whose build/ appears at the fixed path /build so that paths compiled into
    the output do not depend on where the project lives.
    """
    return run(['bwrap', '--unshare-all', '--die-with-parent', '--new-session', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc',
                '--bind', run_dir, run_dir, '--bind', run_dir / 'tmp', '/tmp', '--bind', run_dir / 'build', '/build',
                '--chdir', cfg.root, '--', *argv], **kw)


def read_abi(cfg, commit):
    """Compares the C declarations with locks/abi.json."""
    text = source.commit_file(cfg, commit, 'patches/rzweb_session_api.c')
    found = {}
    for m in re.finditer(r'^EMSCRIPTEN_KEEPALIVE\s+(.+?)\b(rzweb_\w+)\(([^)]*)\)', text, re.M):
        found[m.group(2)] = f'{m.group(1).strip()} ({" ".join(m.group(3).split())})'
    slots = re.search(r'#define RZWEB_MAX_SESSIONS (\d+)', text)
    build_sh = source.commit_file(cfg, commit, 'build.sh')
    exported = re.search(r'^RZWEB_EXPORTED_FUNCTIONS="([^"]+)"', build_sh, re.M)
    if not slots or not exported:
        raise PipelineError(Exit.UPSTREAM_CHANGED, 'cannot find the session limit or the export list in the rzwasi sources')
    names = [n[1:] for n in exported.group(1).split(',') if n.startswith('_rzweb_')]
    lock = read_json(cfg.root / 'locks' / 'abi.json')
    for name in WRAPPED_ABI:
        if found.get(name) != lock['functions'][name]['signature'] or name not in names:
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'ABI of {name} changed: {found.get(name)}; review js/index.mjs and locks/abi.json')
    if int(slots.group(1)) != lock['max_sessions']:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'session limit changed to {slots.group(1)}')
    for name in sorted(set(names) ^ set(lock['functions'])):
        log(f'note: unwrapped export {name} was added or removed upstream')
    return names


def link_facts(log_text, command):
    """Checks the real final link of rizin.js and returns evidence for the manifest."""
    settings = {}
    for word in command.split():
        if m := re.fullmatch(r"-s([A-Z0-9_]+)=(.*)", word.strip("'\"")):
            settings.setdefault(m.group(1), []).append(m.group(2))
    want = {'MODULARIZE': ['1'], 'EXPORT_ES6': ['1'], 'EXPORT_NAME': ['createRizin'], 'ENVIRONMENT': ['web,worker,node'],
            'INVOKE_RUN': ['0'], 'EXIT_RUNTIME': ['0'], 'FORCE_FILESYSTEM': ['1'], 'ALLOW_MEMORY_GROWTH': ['1']}
    for key, value in want.items():
        if settings.get(key) != value:
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'final link has {key}={settings.get(key)}, expected {value}')
    methods = set(settings.get('EXPORTED_RUNTIME_METHODS', [''])[-1].split(','))
    if not {'FS', 'callMain', 'ccall', 'cwrap'} <= methods:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'final link exports only runtime methods {sorted(methods)}')
    if re.search(r'pthread|shared-memory|SHARED_MEMORY|PROXY_TO', command, re.I):
        raise PipelineError(Exit.UPSTREAM_CHANGED, 'final link uses threads or shared memory')
    undefined, target = {}, None
    for line in log_text.splitlines():
        if m := re.match(r'\[\d+/\d+\] (.*)', line):
            target = m.group(1).rpartition(' ')[2]
        elif m := re.search(r'undefined symbol: (\S+)', line):
            undefined.setdefault(target, set()).add(m.group(1))
    if bad := undefined.get('binrz/rizin/rizin.js'):
        raise PipelineError(Exit.BUILD, f'rizin.wasm links with undefined symbols that would trap: {", ".join(sorted(bad))}')
    return {'settings': {k: v[-1] for k, v in settings.items()},
            'undefined_symbols': {'rizin.js': [], 'unshipped tools': sorted({s for v in undefined.values() for s in v})}}


def modification_notice(plan, rzwasi_date, patches, diff, original):
    """
    The dated notice that GPL-3.0 section 5(a) asks for. `patches` maps names to texts, `diff` holds
    the changes to the Rizin tree and `original(path)` returns the pristine text of one of its files.
    """
    lines = ['# Modifications', '', 'The engine in this release is not the original rzwasi or Rizin. The source archive named in',
             'SOURCE.md holds the original sources, the patches and, in `modifications/`, the complete diff of',
             'the Rizin tree as it was compiled.', '', '## rzwasi, modified by rzwasi-wasm', '',
             f'Original: {REPOSITORY}, commit {plan["rzwasi_commit"]}', '']
    for name, text in sorted(patches.items()):
        head, _, body = text.partition('\ndiff --git ')
        summary, _, rest = head.partition('\n')
        dated = re.search(r'^Date: (\d{4}-\d{2}-\d{2})$', rest, re.M)
        if not dated:
            raise PipelineError(Exit.INTERNAL, f'patches/{name} has no "Date: YYYY-MM-DD" line')
        files = re.findall(r'^\+\+\+ b/(\S+)$', body, re.M)
        lines += [f'### {name}', '', f'Date: {dated.group(1)}', '', summary, '', *(f'- {f}' for f in files), '']
    changed = [f.partition('/.rizin-src/')[2] for f in re.findall(r'^\+\+\+ (\S+)', diff, re.M)]
    # LGPL-2.1 section 2(b) wants a notice inside each changed file, which nothing here adds.
    if bad := [f for f in changed if '/libmspack/' in f or 'LGPL-2.1' in original(f)]:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'the build now modifies LGPL-2.1 files: {", ".join(bad)}; add dated notices to them')
    return '\n'.join([
        *lines, '## Rizin and its subprojects, modified by the rzwasi build', '',
        f'Original: https://github.com/rizinorg/rizin, version {plan["rizin_version"]}, commit {plan["rizin_commit"]}', '',
        'Rizin is modified while it is built, by the build script and patches of the rzwasi commit above,',
        f'dated {rzwasi_date}, with the changes of rzwasi-wasm listed above. Changed or added files:', '',
        *(f'- {f}' for f in changed), '',
        'The parts under LGPL-2.1, namely libmspack and the SM3 code of Rizin, are not modified.', ''])


def compile_engine(cfg, run_dir, plan):
    """Assembles the source package and builds from it, offline."""
    build = run_dir / 'build'
    package = build / 'package'
    source.assemble_package(cfg, plan, package, run_dir)
    toolchain.writable_copy(cfg.sdk / 'emscripten/emscripten/cache', build / 'emcache')
    (build / 'work').mkdir()
    build_log = run_dir / 'build.log'
    log('compiling (about 5 minutes)')
    started = time.monotonic()
    confined(cfg, run_dir, ['env', 'EM_CACHE=/build/emcache', 'bash', '/build/package/rebuild.sh', '/build/work', '/build/out'],
             code=Exit.BUILD, log_file=build_log, what='upstream build')
    seconds = round(time.monotonic() - started)
    log(f'compiled in {seconds}s')
    tree = Path('/build/work/rzwasi/.rizin-src')
    command = confined(cfg, run_dir, ['ninja', '-C', tree / 'build-wasm', '-t', 'commands', 'binrz/rizin/rizin.js'],
                       code=Exit.BUILD).stdout.decode().rstrip().splitlines()[-1]
    facts = link_facts(build_log.read_text(errors='replace'), command)
    userconf = confined(cfg, run_dir, ['cat', tree / 'build-wasm/rz_userconf.h'], code=Exit.UPSTREAM_CHANGED).stdout.decode(errors='replace')
    if not re.search(r'^#define\s+WITH_GPL\s+0$', userconf, re.M):
        raise PipelineError(Exit.UPSTREAM_CHANGED, 'build did not disable GPL plugins (WITH_GPL is not 0 in rz_userconf.h)')
    facts['use_gpl'] = False
    confined(cfg, run_dir, ['python3', '-I', '-B', cfg.root / 'scripts/pipeline.py', 'audit', tree, run_dir / 'audit.json'],
             code=Exit.UPSTREAM_CHANGED, what='licence audit')
    changes = package / 'modifications'
    changes.mkdir()
    write_file(changes / 'link-command.txt', command + '\n')
    # The exact changes build.sh made to the pristine Rizin tree.
    p = run(['diff', '-ruN', '--no-dereference', '-x', '.git', '-x', 'build-wasm', '-x', '.meson-subproject-wrap-hash.txt',
             'package/sources/rizin', 'work/rzwasi/.rizin-src'], cwd=build, ok=(0, 1))
    text = re.sub(rb'^(---|\+\+\+) (\S+)\t.*$', rb'\1 \2', p.stdout, flags=re.M)
    write_file(changes / 'rizin-as-built.diff', text)

    def original(name):
        path = package / 'sources/rizin' / name
        return path.read_text(errors='replace') if path.exists() else ''
    date = source.git(cfg, cfg.checkout, 'show', '-s', '--format=%cs', plan['rzwasi_commit'])
    patches = {p.name: p.read_text() for p in (package / 'packaging/patches').glob('*.patch')}
    write_file(changes / 'MODIFICATIONS.md', modification_notice(plan, date, patches, text.decode(errors='replace'), original))
    return build / 'out', facts, seconds


def wasm_interface(path):
    script = ("const m=new WebAssembly.Module(require('fs').readFileSync(process.argv[1]));"
              "const k=x=>x.map(e=>[e.module??'',e.name,e.kind].join(' ')).sort();"
              "console.log(JSON.stringify({imports:k(WebAssembly.Module.imports(m)),exports:k(WebAssembly.Module.exports(m))}))")
    return json.loads(out(['node', '-e', script, path], code=Exit.BUILD))


def optimize(cfg, run_dir, wasm):
    """Returns (candidate path or None, result record)."""
    candidate = run_dir / 'optimized.wasm'
    argv = [cfg.sdk / 'emscripten/bin/wasm-opt', '-Oz', *WASM_FEATURES]
    record = {'tool': 'wasm-opt', 'arguments': [str(a) for a in argv[1:]], 'input_bytes': wasm.stat().st_size}
    log('running the additional wasm-opt -Oz pass (about 1 minute)')
    try:
        confined(cfg, run_dir, [*argv, wasm, '-o', candidate], code=Exit.BUILD, what='wasm-opt')
    except PipelineError as e:
        return None, {**record, 'status': 'rejected', 'reason': str(e)[:500]}
    record['output_bytes'] = candidate.stat().st_size
    if wasm_interface(wasm) != wasm_interface(candidate):
        return None, {**record, 'status': 'rejected', 'reason': 'imports or exports changed'}
    if record['output_bytes'] >= record['input_bytes']:
        return None, {**record, 'status': 'rejected', 'reason': 'output is not smaller'}
    return candidate, {**record, 'status': 'applied', 'reason': 'smaller, same interface'}


# ---------------------------------------------------------------------------
# Staging

def license_payload(cfg, staging, package, audit):
    """Copies full licence texts and writes the combined notice file."""
    sources = package / 'sources'
    rizin = sources / 'rizin'

    def local(p):  # the audit ran on /build paths
        return package.parent / Path(p).relative_to('/build')
    lic = staging / 'licenses'
    (lic / 'components').mkdir(parents=True)
    (lic / 'spdx').mkdir()
    shutil.copyfile(package / 'packaging/LICENSE', staging / 'LICENSE')
    shutil.copyfile(rizin / 'COPYING', lic / 'GPL-3.0.txt')
    shutil.copyfile(rizin / 'COPYING.LESSER', lic / 'LGPL-3.0.txt')
    for f, needle in (('GPL-3.0.txt', 'END OF TERMS AND CONDITIONS'), ('LGPL-3.0.txt', 'GNU LESSER GENERAL PUBLIC LICENSE')):
        if needle not in (lic / f).read_text():
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'Rizin no longer ships the full text of {f}')
    used = {t for c in audit['components'] for t in re.split(r' AND | OR | WITH |[()]', c.get('selected_spdx') or c['spdx'])}
    for f in sorted((rizin / 'LICENSES').glob('*.txt')):
        if f.stem in used:
            shutil.copyfile(f, lic / 'spdx' / f.name)
    notices = ['Third-party components inside rizin.wasm and rizin.js', '=' * 53, '',
               'Determined from the linker map of this exact build. Machine-readable', 'version: licenses/components.json', '',
               'Upstream rzwasi is licensed under LGPL-3.0-only (as is this rzwasi-wasm',
               'repository; see LICENSE and licenses/LGPL-3.0.txt).', '']
    for c in audit['components']:
        line = f'- {c["name"]}: {c["spdx"]}'
        if c.get('selected_spdx'):
            line += f'\n    selected: {c["selected_spdx"]}'
        notices.append(f'{line}\n    evidence: {c["evidence"]}')
    notices += ['', 'License obligations and template note', '-' * 35,
                'LGPL-3.0-only (Section 4) and LGPL-2.1-only (Section 6, e.g. libmspack and',
                'librz/hash/algorithms/sm3) allow use in larger applications provided you:',
                '  - disclose the use of those libraries and include these license notices,',
                '  - offer the corresponding source (including modifications) at no extra charge,',
                '  - keep the engine replaceable/relinkable (e.g. via initRzwasi({ glueUrl })),',
                '  - do not prohibit reverse engineering needed to debug library modifications.',
                'Generic SPDX texts in licenses/spdx/ are unmodified reference texts from Rizin.',
                'Where an upstream REUSE license file retains template placeholders (<year>,',
                '<owner>, <copyright holders>), the file is preserved verbatim below and actual',
                'copyright notices extracted from linked source files are listed in this notice.']
    attr = audit.get('attribution')
    if attr:
        notices += ['', 'Rizin file license attribution', '-' * 30,
                    f'  inline SPDX tags:      {attr.get("inline_spdx", 0)}',
                    f'  upstream REUSE.toml:   {attr.get("reuse_toml", 0)}',
                    f'  rzwasi/LICENSE:        {attr.get("rzwasi_license", 0)}',
                    f'  subproject REUSE.toml: {attr.get("subproject_reuse_toml", 0)}',
                    f'  unattributed:          {attr.get("unattributed", 0)}',
                    'Exact paths are recorded under attribution_paths in licenses/components.json.']
    lgpl_files = audit.get('lgpl_files', {})
    if lgpl_files:
        notices += ['', 'LGPL-2.1 version-mixing inventory (review item, not legal advice)', '-' * 64,
                    'LGPL-2.1-only files lack an "or later" clause. Unlike LGPL-2.1-or-later',
                    'files, they cannot be used under LGPL-3.0 instead. Separately, LGPL-2.1',
                    'Section 3 lets a recipient apply the ordinary GPL, version 2 or a newer',
                    'published version such as GPL-3.0, to a given copy by altering its license',
                    'notices. This project does not use that option: the files stay under',
                    'LGPL-2.1-only, unmodified and uncombined in their source directories.',
                    'Legal review is recommended for combining LGPL-2.1-only and LGPL-3.0-only',
                    'code in one static WASM binary.']
        for spdx_id in sorted(lgpl_files):
            notices += ['', f'[{spdx_id}] ({len(lgpl_files[spdx_id])} linked files)'] + [f'  {p}' for p in lgpl_files[spdx_id]]
    if audit['unresolved']:
        notices += ['', 'UNRESOLVED OBLIGATIONS', '-' * 22, 'This build must not be distributed until these are resolved:', '']
        notices += [f'* {u["problem"]}\n  Remedy: {u["remedy"]}\n  Files: {", ".join(u["files"])}' for u in audit['unresolved']]
    notices += ['', 'Copyright holders named in linked Rizin files, by licence', '-' * 57]
    for spdx, names in audit['holders'].items():
        if names:
            notices += ['', f'[{spdx}]'] + [f'  {n}' for n in names]
    component_holders = audit.get('component_holders', {})
    template_components = [n for n in sorted(component_holders) if n != 'rizin' and component_holders[n]]
    if template_components:
        notices += ['', 'Copyright notices extracted from linked subproject files', '-' * 56]
        for comp in template_components:
            notices += ['', f'[{comp}]'] + [f'  {h}' for h in component_holders[comp]]
    for name, path in audit['license_texts'].items():
        path = local(path)
        files = sorted(p for p in path.iterdir() if p.is_file()) if path.is_dir() else [path]
        for f in files:
            text = f.read_text(errors='replace')
            if f.suffix == '.c':  # no separate licence file upstream: keep the notice block
                start = text.index('/***') if '/***' in text else text.rindex('/*', 0, text.index('Copyright'))
                text = text[start:text.index('*/', start) + 2] + '\n'
            safe = re.sub(r'[^A-Za-z0-9._-]+', '-', name).strip('-') + ('' if len(files) == 1 else f'-{re.sub(r"[^A-Za-z0-9._-]+", "-", f.stem)}')
            write_file(lic / 'components' / f'{safe}.txt', text)
            notices += ['', '=' * 78, f'{name} ({f.name})', '=' * 78, '']
            if any(marker in text.lower() for marker in licenses.TEMPLATE_MARKERS):
                notices += ['[Note: Upstream text retained verbatim with placeholder(s). See extracted',
                            'copyright notices above for the actual copyright holders in linked files.]', '']
            notices.append(text.rstrip())
    write_file(staging / 'THIRD_PARTY_LICENSES.txt', '\n'.join(notices) + '\n')
    rizin_spdx = next(c['spdx'] for c in audit['components'] if c['name'] == 'rizin')
    write_file(staging / 'RIZIN_LICENSE', (
        'Rizin is licensed under the GNU Lesser General Public License, version 3\n'
        '(LGPL-3.0-only), with parts under other licences. The files linked into this\n'
        f'build carry: {rizin_spdx}.\nSee THIRD_PARTY_LICENSES.txt.\n\n{"=" * 78}\nCOPYING.LESSER\n{"=" * 78}\n\n'
        + (rizin / 'COPYING.LESSER').read_text() + f'\n{"=" * 78}\nCOPYING\n{"=" * 78}\n\n' + (rizin / 'COPYING').read_text()))
    write_file(lic / 'components.json', dump_json({
        k: audit.get(k, {} if k in ('untagged_paths', 'component_holders', 'attribution', 'attribution_paths', 'lgpl_files') else [])
        for k in ('components', 'unresolved', 'linked_objects', 'untagged_files', 'untagged_paths', 'attribution', 'attribution_paths', 'lgpl_files', 'component_holders')}))


def write_stage(cfg, staging, engine, wasm, plan, exports, audit, package, archive_name):
    staging.mkdir()
    shutil.copyfile(engine / 'rizin.js', staging / 'rizin.js')
    shutil.copyfile(wasm, staging / 'rizin.wasm')
    shutil.copyfile(engine / 'VERSION', staging / 'VERSION')
    if (staging / 'VERSION').read_text().strip() != plan['rizin_version']:
        raise PipelineError(Exit.BUILD, 'the build reports another Rizin version')
    shutil.copyfile(cfg.root / 'js/index.mjs', staging / 'index.mjs')
    for name in ('index.d.ts', 'index.d.mts'):
        shutil.copyfile(cfg.root / 'js/index.d.ts', staging / name)
    info = {
        'component': 'rzwasi-wasm', 'repository': REPOSITORY, 'rzwasiRef': plan['rzwasi_ref'], 'rzwasiCommit': plan['rzwasi_commit'],
        'upstreamRizinVersion': plan['upstream_rizin_version'], 'rizinVersion': plan['rizin_version'], 'rizinCommit': plan['rizin_commit'],
        'emscriptenVersion': plan['emscripten'],
        'jsdec': {'enabled': plan['jsdec'], 'version': plan['jsdec_version'], 'commit': plan['jsdec_commit']},
        'maxSessions': read_json(cfg.root / 'locks/abi.json')['max_sessions'], 'exportedFunctions': exports}
    write_file(staging / 'build-info.mjs', '// Generated by update-rzwasi.sh. Holds no hashes, so manifest.json can cover it.\n'
               f'export const BUILD_INFO = {json.dumps(info, indent=2)}\n')
    write_file(staging / 'package.json', dump_json({
        'name': 'rzwasi-wasm', 'version': f'{plan["rizin_version"]}-rzwasi.{plan["rzwasi_commit"][:12]}', 'private': True,
        'type': 'module', 'license': 'SEE LICENSE IN THIRD_PARTY_LICENSES.txt', 'sideEffects': False,
        'types': './index.d.ts', 'exports': {
            '.': {'types': './index.d.ts', 'default': './index.mjs'}, './index.mjs': {'types': './index.d.mts', 'default': './index.mjs'},
            './rizin.js': './rizin.js', './rizin.wasm': './rizin.wasm', './manifest.json': './manifest.json', './package.json': './package.json'}}))
    text = (cfg.root / 'scripts/SOURCE.template.md').read_text()
    for key, value in {**plan['settings'], 'ARCHIVE': archive_name, 'ARCHIVE_BASENAME': Path(archive_name).name,
                       'RZWASI_COMMIT': plan['rzwasi_commit'], 'RIZIN_COMMIT': plan['rizin_commit'], 'REPOSITORY': REPOSITORY}.items():
        text = text.replace(f'@{key}@', str(value))
    if left := re.search(r'@[A-Z_]+@', text):
        raise PipelineError(Exit.INTERNAL, f'SOURCE.template.md has an unknown placeholder {left.group()}')
    write_file(staging / 'SOURCE.md', text)
    shutil.copyfile(package / 'modifications/MODIFICATIONS.md', staging / 'MODIFICATIONS.md')
    license_payload(cfg, staging, package, audit)


def run_suites(cfg, run_dir, staging, label):
    """All mandatory suites against the exact staged bytes, in parallel."""
    results = run_dir / f'results-{label}'
    results.mkdir()
    jsdec = '1' if 'enabled": true' in (staging / 'build-info.mjs').read_text() else '0'
    suites = {
        'node': ['node', cfg.root / 'tests/smoke-rzwasi.mjs', staging],
        'browser': ['node', cfg.root / 'tests/browser-worker.test.mjs', staging],
        'types': ['node', cfg.root / 'tests/types.test.mjs', staging],
    }

    def one(item):
        name, argv = item
        path, start = results / f'{name}.json', time.monotonic()
        # 5 minutes is far above the normal 20 seconds; it only stops hangs.
        confined(cfg, run_dir, ['env', f'RZWASI_RESULT={path}', f'RZWASI_EXPECT_JSDEC={jsdec}', f'RZWASI_SCRATCH={run_dir / "tmp"}',
                                'timeout', '--kill-after=10', '300', *argv], code=Exit.TEST, log_file=results / f'{name}.log', what=f'{name} suite')
        r = read_json(path)
        if r.get('ok') is not True or not r.get('passed') or r.get('failed') != 0:
            raise PipelineError(Exit.TEST, f'{name} suite wrote no valid passing result')
        return name, {k: r[k] for k in ('passed', 'engine') if k in r} | {'seconds': round(time.monotonic() - start, 1)}
    log(f'testing {label} candidate: {", ".join(suites)}')
    with ThreadPoolExecutor(len(suites)) as pool:
        done = dict(pool.map(one, suites.items()))
    for name in suites:
        print(f'--- {name}\n{tail(results / f"{name}.log", 60)}', flush=True)
    return done


def write_manifest(cfg, staging, plan, exports, facts, audit, versions, optimization, archive, archive_path, fingerprint, verification, seconds):
    manifest = {
        'schema_version': SCHEMA, 'component': 'rzwasi-wasm', 'repository': REPOSITORY, 'upstream_license': 'LGPL-3.0-only',
        'rzwasi_ref': plan['rzwasi_ref'], 'rzwasi_commit': plan['rzwasi_commit'],
        'upstream_rizin_version': plan['upstream_rizin_version'], 'rizin_version': plan['rizin_version'], 'rizin_commit': plan['rizin_commit'],
        'jsdec_enabled': plan['jsdec'],
        'dependencies': {
            'rizin_subprojects': plan['locks']['rizin']['subprojects'],
            **({'jsdec': {'version': plan['jsdec_version'], 'commit': plan['jsdec_commit'], 'subprojects': plan['locks']['jsdec']['subprojects']}} if plan['jsdec'] else {})},
        'wrapper_source_sha256': state.wrapper_sha256(cfg.root), 'build_fingerprint': fingerprint, 'built_at': now(),
        'toolchain': {'pins': {t['name']: {'version': t['version'], 'sha256': t['sha256']} for t in toolchain.load_lock(cfg)['tools']}, 'observed': versions},
        'build': {'compile_seconds': seconds, 'patches': sorted(p.name for p in (cfg.root / 'patches').glob('*.patch')), **facts},
        'optimization': optimization, 'exported_rzweb_functions': exports,
        'licensing': {'release_ready': not audit['unresolved'], 'unresolved': audit['unresolved'], 'components': audit['components']},
        'source_package': {'path': archive, 'bytes': archive_path.stat().st_size, 'sha256': sha256_file(archive_path)},
        'verification': verification, 'artifacts': state.inventory(staging)}
    write_file(staging / 'manifest.json', dump_json(manifest))
    return manifest


def produce(cfg, run_dir, staging, plan, fingerprint, versions, *, use_wasm_opt, skip_tests):
    """Builds and tests a release in `staging`. Returns (manifest, finished source archive)."""
    for d in ('tmp', 'build/out'):
        (run_dir / d).mkdir(parents=True, exist_ok=True)
    exports = read_abi(cfg, plan['rzwasi_commit'])
    engine, facts, seconds = compile_engine(cfg, run_dir, plan)
    audit = read_json(run_dir / 'audit.json')
    if not skip_tests and audit['unresolved']:
        problems = '; '.join(u['problem'] for u in audit['unresolved'])
        raise PipelineError(Exit.PUBLISH, f'refusing to publish build with unresolved licensing obligations: {problems}')
    package = run_dir / 'build/package'

    # Name the package after its content, so older releases keep theirs.
    named = run_dir / 'build' / f'rzwasi-wasm-source-{fingerprint[:12]}'
    archive = run_dir / f'{named.name}.tar.xz'
    with ThreadPoolExecutor(2) as pool:
        def pack():
            os.rename(package, named)
            source.pack(named, archive, plan['settings']['SOURCE_DATE_EPOCH'])
            os.rename(named, package)
        packing = pool.submit(pack)
        candidate, optimization = (pool.submit(optimize, cfg, run_dir, engine / 'rizin.wasm').result() if use_wasm_opt
                                   else (None, {'status': 'skipped', 'reason': '--no-opt'}))
        packing.result()
    archive_name = f'sources/{named.name}-{sha256_file(archive)[:12]}.tar.xz'

    def stage(wasm):
        if staging.exists():
            shutil.rmtree(staging)
        write_stage(cfg, staging, engine, wasm, plan, exports, audit, package, archive_name)

    def manifest(verification):
        return write_manifest(cfg, staging, plan, exports, facts, audit, versions, optimization, archive_name, archive, fingerprint, verification, seconds)

    stage(candidate or engine / 'rizin.wasm')
    if skip_tests:
        return manifest({'status': 'unverified', 'reason': '--skip-smoke-test'}), archive, archive_name
    manifest({'status': 'pending'})
    try:
        suites = run_suites(cfg, run_dir, staging, 'optimized' if candidate else 'baseline')
        if candidate:
            optimization['reason'] += ', passed every suite'
    except PipelineError as e:
        if not candidate or e.code != Exit.TEST:
            raise
        log(f'optimized candidate rejected: {e}')
        optimization |= {'status': 'rejected', 'reason': f'failed the test suites: {str(e)[:300]}'}
        stage(engine / 'rizin.wasm')
        manifest({'status': 'pending'})
        suites = run_suites(cfg, run_dir, staging, 'baseline')
    return manifest({'status': 'verified', 'completed_at': now(), 'suites': suites}), archive, archive_name
