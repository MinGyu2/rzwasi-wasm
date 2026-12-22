"""
Licence audit of what is really inside rizin.wasm.

linker map -> object files -> sources and headers (ninja's dependency log) ->
SPDX tags. Component directories without tags are covered by a table whose every
row is re-checked against the component's own licence text.
"""
import os
import re
from collections import defaultdict
from pathlib import Path

from .util import Exit, PipelineError, out

# directory -> (SPDX expression, licence file, text that must occur in it)
COMPONENTS = {
    'blake2': ('CC0-1.0 OR OpenSSL OR Apache-2.0', 'ref/blake2s-ref.c', 'terms of the CC0, the OpenSSL Licence, or the Apache Public License 2.0', 'COPYING'),
    'blake3': ('CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception', 'LICENSE_CC0', 'CC0 1.0 Universal', 'LICENSE_CC0'),
    'capstone-next': ('BSD-3-Clause AND Apache-2.0 WITH LLVM-exception', 'LICENSES/LICENSE.TXT', 'Capstone disassembly framework', 'LICENSES'),
    'libdemangle': ('LGPL-3.0-only AND MIT', 'LICENSES/LGPL-3.0-only.txt', 'GNU LESSER GENERAL PUBLIC LICENSE', 'LICENSES'),
    'libmspack': ('LGPL-2.1-only', 'libmspack/mspack/system.c', '(LGPL) version 2.1', 'libmspack/COPYING.LIB'),
    'libzip': ('BSD-3-Clause', 'LICENSE', 'Dieter Baron and Thomas Klausner', 'LICENSE'),
    'lz4': ('BSD-2-Clause', 'lib/lz4.h', 'BSD 2-Clause License', 'lib/LICENSE'),
    'nettle': ('LGPL-3.0-only', None, None, None),
    'pcre2': ('BSD-3-Clause WITH PCRE2-exception', 'LICENCE.md', 'EXEMPTION FOR BINARY LIBRARY-LIKE PACKAGES', 'LICENCE.md'),
    'rizin-grammar-c': ('MIT', 'LICENSE', 'The MIT License', 'LICENSE'),
    'rizin-shell-parser': ('LGPL-3.0-only', 'src/scanner.c', 'LGPL-3.0-only', None),
    'rzar': ('LGPL-3.0-only', None, None, None),
    'rzgdb': ('LGPL-3.0-only', None, None, None),
    'rzheap': ('LGPL-3.0-only', None, None, None),
    'rzqnx': ('GPL-2.0-only AND GPL-2.0-or-later AND GPL-3.0-or-later', None, None, None),
    'rzspp': ('MIT', 'LICENSE', 'The MIT License', 'LICENSE'),
    'rzwinkd': ('LGPL-3.0-only', None, None, None),
    'softfloat': ('BSD-3-Clause', 'LICENSE', 'Berkeley SoftFloat Release 3e', 'LICENSE'),
    'tree-sitter': ('MIT', 'LICENSE', 'The MIT License', 'LICENSE'),
    'xxhash': ('BSD-2-Clause', 'LICENSE', 'xxHash Library', 'LICENSE'),
    'yxml': ('MIT', 'COPYING', 'Permission is hereby granted, free of charge', 'COPYING'),
    'zlib': ('Zlib', 'LICENSE', 'Jean-loup Gailly and Mark Adler', 'LICENSE'),
    'zstd': ('BSD-3-Clause OR GPL-2.0-only', 'LICENSE', 'For Zstandard software', 'LICENSE'),
    'zydis': ('MIT', 'amalgamated-dist/Zydis.c', 'Permission is hereby granted, free of charge', None),
    # jsdec variant only
    'jsdec': ('BSD-3-Clause AND MIT', 'LICENSES/BSD-3-Clause.txt', 'Redistribution and use in source and binary forms', 'LICENSES'),
    'libquickjs': ('MIT', 'LICENSE', 'Permission is hereby granted, free of charge', 'LICENSE'),
}
# archive in the Emscripten sysroot -> (component, SPDX, licence file relative to the SDK sources)
SYSROOT = {
    'libc': ('musl (Emscripten libc)', 'MIT', 'system/lib/libc/musl/COPYRIGHT'),
    'libc_optz': ('musl (Emscripten libc)', 'MIT', 'system/lib/libc/musl/COPYRIGHT'),
    'libsockets': ('musl (Emscripten libc)', 'MIT', 'system/lib/libc/musl/COPYRIGHT'),
    'libstubs': ('musl (Emscripten libc)', 'MIT', 'system/lib/libc/musl/COPYRIGHT'),
    'libcompiler_rt': ('compiler-rt', 'Apache-2.0 WITH LLVM-exception', 'system/lib/compiler-rt/LICENSE.TXT'),
    'libdlmalloc': ('dlmalloc', 'CC0-1.0', None),
}
# Explicit license elections for upstream components offered under OR terms.
SELECTED_LICENSES = {
    'blake2': 'CC0-1.0',
    'blake3': 'CC0-1.0',
    'zstd': 'BSD-3-Clause',
    'Emscripten JS runtime (rizin.js)': 'MIT',
}
TAG = re.compile(r'SPDX-License-Identifier:\s*([A-Za-z0-9.+ ()-]+?)\s*(?:\*/|//|$)', re.M)
HOLDER = re.compile(r'SPDX-FileCopyrightText:\s*(.+?)\s*(?:\*/)?$', re.M)
COPYRIGHT_LINE = re.compile(
    r'(?:^|[\s*/#;])(Copyright(?:\s*\(c\)|\s*©|\s*,)?\s+\d{4}[^\r\n*]*|Copyright(?:\s*\(c\)|\s*©)\s+[^\r\n*]*\d{4}[^\r\n*]*)',
    re.I | re.M,
)
TEMPLATE_MARKERS = ('<year>', '<owner>', '<copyright holders>', '<name of author>', '<program>')
ISC_RE = re.compile(
    r'Permission to use, copy, modify, and distribute this software for any[\s*]+purpose with or without fee is hereby granted',
    re.I | re.S,
)
UNTAGGED_COPYLEFT_RE = re.compile(
    r'GPL-2\.0-only|GPL-3\.0-only|\bAGPL-'
    r'|GNU General Public License[^.]{0,120}\bversion 2\b(?!.*any later version)',
    re.I | re.S,
)
MAP_OBJECT = re.compile(r'\s+\S+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S.*\.o\)?):\(')


def normalize_notice(text):
    text = re.sub(r'\s*";$', '', text.replace('\r', '').rstrip('*/ '))
    return re.sub(r'\s+', ' ', text).strip()


def extract_copyrights(text):
    """Extracts SPDX and traditional Copyright lines, skipping template placeholders."""
    found = set()
    for raw in (*HOLDER.findall(text), *COPYRIGHT_LINE.findall(text)):
        line = normalize_notice(raw)
        if not line or any(marker in line.lower() for marker in TEMPLATE_MARKERS):
            continue
        if len(line) > 200:
            continue
        found.add(line)
    return found


def select_license(name, spdx):
    """Validates and returns the elected license for an OR expression, else None."""
    if ' OR ' not in spdx:
        return None
    choice = SELECTED_LICENSES.get(name)
    options = [opt.strip() for opt in spdx.split(' OR ')]
    if choice not in options:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'{name}: multi-license expression {spdx!r} has no valid election ({choice!r})')
    return choice


def scan_untagged_copyleft(text):
    """Returns True if an untagged file contains copyleft text needing manual review."""
    return bool(UNTAGGED_COPYLEFT_RE.search(text))


def linked_objects(link_map):
    found = set()
    with open(link_map, errors='replace') as f:
        for line in f:
            if m := MAP_OBJECT.match(line):
                found.add(m.group(1))
    if len(found) < 100:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'linker map lists only {len(found)} objects')
    return found


def object_paths(build, objects):
    """Archive members to object paths. Ambiguous basenames keep every candidate."""
    archives = {}
    text = (build / 'build.ninja').read_text().replace('$\n', '')
    for m in re.finditer(r'^build (\S+\.a): \S+ ([^\n|]*)', text, re.M):
        archives[m.group(1)] = [x for x in m.group(2).split() if x.endswith('.o')]
    paths, sysroot, extra = set(), set(), set()
    for o in objects:
        m = re.fullmatch(r'(.*\.a)\((.*)\)', o)
        if not m:
            paths.add(o)
        elif '/sysroot/lib/' in m.group(1):
            sysroot.add(Path(m.group(1)).stem)
        elif m.group(1).endswith('libjsdec.a'):
            extra.add(m.group(2))
        else:
            members = [p for p in archives.get(m.group(1), []) if os.path.basename(p) == m.group(2)]
            if not members:
                raise PipelineError(Exit.UPSTREAM_CHANGED, f'cannot trace linked object {o}')
            paths.update(members)
    return paths, sysroot, extra


def dependency_files(build, paths):
    deps, current = {}, None
    for line in out(['ninja', '-C', build, '-t', 'deps'], code=Exit.BUILD).splitlines():
        if line.startswith('    '):
            current.append(line.strip())
        elif ': #deps' in line:
            current = deps.setdefault(line.split(': #deps')[0], [])
    if missing := [p for p in paths if p not in deps]:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'no dependency record for {missing[0]}')
    return {os.path.normpath(build / f) for p in paths for f in deps[p]}


def audit(tree, build, jsdec_tree, sdk_sources):
    """Returns the component inventory and unresolved obligations as plain data."""
    objects = linked_objects(build / 'rizin.link-map.txt')
    paths, sysroot, extra = object_paths(build, objects)
    ids, untagged, counts, holders = defaultdict(set), defaultdict(int), defaultdict(int), defaultdict(set)
    untagged_paths, component_holders, suspicious_untagged = defaultdict(list), defaultdict(set), []
    witnesses = defaultdict(list)
    for f in sorted(dependency_files(build, paths)):
        rel = os.path.relpath(f, tree)
        if rel.startswith('..'):
            continue  # SDK headers; the SDK is covered through SYSROOT
        parts = rel.split('/')
        if parts[0] == build.name:
            name = 'generated'
        elif parts[0] == 'subprojects':
            name = parts[1]
        else:
            name = 'rizin'
        text = Path(f).read_text(errors='replace')
        tags = {t.strip() for t in TAG.findall(text)}
        tags = {{'BSD-3': 'BSD-3-Clause'}.get(t, t) for t in tags}
        if not tags and ISC_RE.search(text):
            tags = {'ISC'}
        counts[name] += 1
        ids[name] |= tags
        file_holders = extract_copyrights(text)
        component_holders[name].update(file_holders)
        for t in tags:
            witnesses[name, t].append(rel)
            if t == 'ISC':
                holders[t].update(file_holders)
            else:
                holders[t].update(normalize_notice(h) for h in HOLDER.findall(text))
        if not tags:
            untagged[name] += 1
            key = name if name in COMPONENTS else re.sub(r'-[0-9][0-9.]*$', '', name)
            if name in ('rizin', 'generated') or (key in COMPONENTS and COMPONENTS[key][1] is None):
                untagged_paths[name].append(rel)
                if scan_untagged_copyleft(text):
                    suspicious_untagged.append(rel)

    components, texts = [], {}

    def add(name, spdx, evidence, license_path=None, selected_spdx=None):
        entry = {'name': name, 'spdx': spdx, 'evidence': evidence}
        if selected_spdx:
            entry['selected_spdx'] = selected_spdx
        components.append(entry)
        if license_path:
            texts[name] = str(license_path)

    rizin_tags = sorted(ids['rizin'] | ids['generated'])
    if odd := [t for t in rizin_tags if ' OR ' in t]:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'rizin has un-elected multi-license tag {odd[0]!r}')
    add('rizin', ' AND '.join(rizin_tags),
        f'{counts["rizin"]} linked sources and headers, {untagged["rizin"]} without a tag (assumed to follow the repository licence; paths listed in licenses/components.json)')
    if isc_files := witnesses.get(('rizin', 'ISC')):
        texts['rizin-ISC'] = str(tree / sorted(isc_files)[0])
    directories = {n: tree / 'subprojects' / n for n in counts if n not in ('rizin', 'generated')}
    if extra:
        directories |= {'jsdec': jsdec_tree, 'libquickjs': jsdec_tree / 'subprojects/libquickjs'}
        # build.sh names these objects qjs_*.o and jsdec_*.o; Ninja does not know them.
        counts['libquickjs'] = sum(o.startswith('qjs_') for o in extra)
        counts['jsdec'] = sum(o.startswith('jsdec_') for o in extra)
        if not counts['jsdec'] or counts['jsdec'] + counts['libquickjs'] != len(extra):
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'unknown objects in libjsdec.a: {sorted(extra)}')
    for name, directory in sorted(directories.items()):
        key = name if name in COMPONENTS else re.sub(r'-[0-9][0-9.]*$', '', name)
        if key not in COMPONENTS:
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'linked component {name} has no licence record')
        spdx, file, needle, license_file = COMPONENTS[key]
        if file and needle not in (directory / file).read_text(errors='replace'):
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'{name}: {file} no longer contains {needle!r}')
        known = set(re.split(r' AND | OR ', spdx))
        if surprise := ids[name] - known:
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'{name}: files carry unrecorded licence {sorted(surprise)[0]}')
        if file is None and ids[name] != known:
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'{name}: tags changed to {sorted(ids[name])}')
        how = f'{counts[name]} linked files, SPDX tags' if file is None else f'{counts[name]} linked files, {file}'
        add(name, spdx, how, directory / (license_file or file) if license_file or key == 'zydis' else None,
            selected_spdx=select_license(key, spdx))
    for lib in sorted(sysroot):
        if lib not in SYSROOT:
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'linked SDK library {lib} has no licence record')
        name, spdx, file = SYSROOT[lib]
        if all(c['name'] != name for c in components):
            add(name, spdx, f'{lib}.a in the linker map', sdk_sources / file if file else None,
                selected_spdx=select_license(name, spdx))
    add('Emscripten JS runtime (rizin.js)', 'MIT OR NCSA', 'generated by emcc from src/', sdk_sources / 'LICENSE',
        selected_spdx=select_license('Emscripten JS runtime (rizin.js)', 'MIT OR NCSA'))

    # GPL-2.0-only cannot be combined with (L)GPL-3.0 or Apache-2.0 code. "OR"
    # choices are resolved via SELECTED_LICENSES above.
    unresolved = []
    binding = {(n, t) for (n, t) in witnesses if ' OR ' not in t}
    v2only = sorted({(n, f) for (n, t) in binding if t == 'GPL-2.0-only' for f in witnesses[n, t]})
    against = sorted({t for (_, t) in binding if t.startswith(('GPL-3.0', 'LGPL-3.0', 'Apache-2.0'))})
    if v2only and against:
        unresolved.append({
            'id': 'gpl-2.0-only-conflict',
            'problem': f'rizin.wasm combines GPL-2.0-only code with {", ".join(against)}; no single licence permits conveying that combination',
            'files': [f for _, f in v2only],
            'remedy': 'Build Rizin with -Duse_gpl=false (drops the QNX remote IO/debug plugins, the binutils-derived ARC, CRIS, Lanai and Z80 plugins), or obtain relicensing from the copyright holders.'})
    if suspicious_untagged:
        unresolved.append({
            'id': 'untagged-copyleft-review',
            'problem': 'untagged linked files contain copyleft text requiring manual review',
            'files': sorted(set(suspicious_untagged)),
            'remedy': 'Inspect each file and confirm its license is compatible with the combined binary.'})
    return {'components': components, 'license_texts': texts, 'unresolved': unresolved, 'linked_objects': len(objects),
            'untagged_files': dict(sorted(untagged.items())),
            'untagged_paths': dict(sorted(untagged_paths.items())),
            'holders': {k: sorted(v) for k, v in sorted(holders.items())},
            'component_holders': {k: sorted(v) for k, v in sorted(component_holders.items()) if v}}
