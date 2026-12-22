"""
Licence audit of what is really inside rizin.wasm.

linker map -> object files -> sources and headers (ninja's dependency log) ->
SPDX tags. Component directories without tags are covered by a table whose every
row is re-checked against the component's own licence text.
"""
import os
import re
import tomllib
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
# Embedded third-party code inside a subproject whose license differs from (or
# adds required notices beyond) the parent subproject's top-level license.
# (parent_key, relative_path_prefix) -> (component_name, spdx, license_rel, needle)
EMBEDDED_COMPONENTS = {
    ('tree-sitter', 'lib/src/unicode/'): (
        'tree-sitter-icu',
        'Unicode-DFS-2016',
        'lib/src/unicode/LICENSE',
        'COPYRIGHT AND PERMISSION NOTICE (ICU 58 and later)',
    ),
    ('capstone-next', 'arch/M68K/M68KDisassembler.c'): (
        'capstone-musashi',
        'MIT',
        'arch/M68K/M68KDisassembler.c',
        'MUSASHI',
    ),
}
TAG = re.compile(r'SPDX-License-Identifier:\s*([A-Za-z0-9.+ ()-]+?)\s*(?:\*/|//|$)', re.M)
HOLDER = re.compile(r'SPDX-FileCopyrightText:\s*(.+?)\s*(?:\*/)?$', re.M)
COPYRIGHT_START = re.compile(r'^(?:Copyright(?:\s*\(c\)|\s*©|\s*,)?|©)\s+.*\d{4}', re.I)
COMMENT_PREFIX = re.compile(r'^(?:/\*+|//+|[*#;]+)\s*')
CONTINUATION_STOP = re.compile(
    r'^(?:permission\b|redistribution\b|licensed\b|distributed\b|this\b|the software\b|'
    r'all other\b|terms of\b|you may\b|http[s]?://|spdx-|copyright\b|©|file name:|'
    r'encoding:|tab size:|see\s+http|\*+\s*$|=+\s*$|-+\s*$)',
    re.I,
)
TEMPLATE_MARKERS = ('<year>', '<owner>', '<copyright holders>', '<name of author>', '<program>')
NESTED_LICENSE_RE = re.compile(r'^(?:license|licence|copying|notice|copyright)(?:[._-].*)?$', re.I)
def _phrase(text):
    return re.compile(r'[\s*]+'.join(re.escape(w) for w in text.split()), re.I | re.S)


ISC_RE = _phrase('Permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted')
LICENSE_FAMILY_PATTERNS = (
    ('Unicode', re.compile(
        r'www\.unicode\.org/copyright\.html|Unicode-DFS|'
        + _phrase('Permission is hereby granted, free of charge, to any person obtaining a copy of the Unicode data files').pattern,
        re.I | re.S,
    )),
    ('ISC', ISC_RE),
    ('MIT', _phrase('Permission is hereby granted, free of charge, to any person obtaining a copy of this software')),
    ('BSD', _phrase('Redistribution and use in source and binary forms, with or without modification, are permitted provided that')),
    ('Apache', _phrase('Licensed under the Apache License, Version 2.0')),
    ('MPL', _phrase('Mozilla Public License, v. 2.0')),
    ('LGPL', _phrase('GNU Lesser General Public License')),
    ('GPL-2.0-only', re.compile(r'GPL-2\.0-only|GNU[\s*]+General[\s*]+Public[\s*]+License[^.]{0,120}\bversion[\s*]+2\b(?!.*any[\s*]+later[\s*]+version)', re.I | re.S)),
    ('GPL-3.0-only', re.compile(r'GPL-3\.0-only', re.I)),
    ('AGPL', re.compile(r'\bAGPL-|' + _phrase('Affero General Public License').pattern, re.I | re.S)),
    ('GPL', _phrase('GNU General Public License')),
)
UNTAGGED_COPYLEFT_RE = re.compile(
    r'GPL-2\.0-only|GPL-3\.0-only|\bAGPL-'
    r'|GNU General Public License[^.]{0,120}\bversion 2\b(?!.*any later version)',
    re.I | re.S,
)
MAP_OBJECT = re.compile(r'\s+\S+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S.*\.o\)?):\(')


def normalize_notice(text):
    text = re.sub(r'\s*";$', '', text.replace('\r', '').rstrip('*/ '))
    text = re.sub(r'\.\s+You may use\b.*$', '.', text, flags=re.I)
    return re.sub(r'\s+', ' ', text).strip()


def clean_comment_line(raw):
    line = raw.replace('\r', '').strip()
    if line.endswith('*/'):
        line = line[:-2].rstrip()
    line = COMMENT_PREFIX.sub('', line)
    return line.strip()


def is_incomplete_copyright(line):
    return bool(re.search(r'(?:,|(?:\b(?:of|the|and|or|for|in|at|by|university|machines|regents|business|international|institute)))\s*$', line, re.I))


def extract_copyrights(text):
    """Extracts SPDX and (multi-line) traditional Copyright lines, skipping templates."""
    found = set()
    for raw in HOLDER.findall(text):
        line = normalize_notice(raw)
        if line and len(line) <= 200 and not any(marker in line.lower() for marker in TEMPLATE_MARKERS):
            found.add(line)
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = clean_comment_line(raw)
        if 'SPDX-FileCopyrightText:' not in raw and COPYRIGHT_START.match(stripped):
            parts = [stripped]
            j = i + 1
            while j < len(lines) and is_incomplete_copyright(parts[-1]) and len(' '.join(parts)) < 180:
                nxt_raw = lines[j]
                if '*/' in lines[j - 1] and not nxt_raw.lstrip().startswith(('/*', '//', '*', '#')):
                    break
                nxt = clean_comment_line(nxt_raw)
                if not nxt or CONTINUATION_STOP.match(nxt):
                    break
                parts.append(nxt)
                j += 1
                if re.search(r'(?:all rights reserved\.?|\.\s*$)', nxt, re.I) and not is_incomplete_copyright(nxt):
                    break
            notice = normalize_notice(' '.join(parts))
            if notice and len(notice) <= 240 and not any(marker in notice.lower() for marker in TEMPLATE_MARKERS):
                found.add(notice)
            i = j
            continue
        i += 1
    return found


def detect_license_families(text):
    """Detects inline license permission grant families in source or header text."""
    families = set()
    for family, pattern in LICENSE_FAMILY_PATTERNS:
        if pattern.search(text):
            # Suppress generic GPL when a more specific GPL/LGPL/AGPL match fired.
            if family == 'GPL' and families & {'GPL-2.0-only', 'GPL-3.0-only', 'LGPL', 'AGPL'}:
                continue
            families.add(family)
    return families


def spdx_allows_family(spdx, family):
    """Checks whether a component's SPDX expression covers an inline license family."""
    tokens = set(re.split(r' AND | OR | WITH |[()]', spdx))
    if family == 'BSD':
        return any(t.startswith('BSD-') for t in tokens)
    if family == 'Apache':
        return any(t.startswith('Apache-') for t in tokens)
    if family == 'LGPL':
        return any(t.startswith('LGPL-') for t in tokens)
    if family == 'GPL':
        return any(t.startswith('GPL-') for t in tokens)
    if family == 'Unicode':
        return any(t.startswith('Unicode-') for t in tokens)
    if family == 'GPL-2.0-only':
        return 'GPL-2.0-only' in tokens or 'GPL-2.0-or-later' in tokens
    return family in tokens


def embedded_match(parent_key, rel_to_parent):
    """Returns matching EMBEDDED_COMPONENTS record for a file inside a subproject, or None."""
    for (pk, prefix), meta in EMBEDDED_COMPONENTS.items():
        if pk != parent_key:
            continue
        if (prefix.endswith('/') and rel_to_parent.startswith(prefix)) or rel_to_parent == prefix:
            return meta
    return None


def discover_nested_licenses(directory, rel_files, parent_key, parent_license_rel):
    """Finds unregistered nested LICENSE/COPYING/NOTICE files along linked file directories."""
    root = Path(directory).resolve()
    top_hashes = set()
    for entry in root.iterdir():
        if entry.is_file() and NESTED_LICENSE_RE.match(entry.name):
            top_hashes.add(entry.read_bytes())
    allowed = set()
    if parent_license_rel:
        allowed.add(parent_license_rel.rstrip('/'))
    for (pk, _), (_, _, lic_rel, _) in EMBEDDED_COMPONENTS.items():
        if pk == parent_key:
            allowed.add(lic_rel.rstrip('/'))
    dirs = set()
    for rel in rel_files:
        cur = Path(rel).parent
        while cur != Path('.') and str(cur) != '':
            dirs.add(cur)
            cur = cur.parent
    found = set()
    for d in sorted(dirs):
        full_dir = root / d
        if not full_dir.is_dir():
            continue
        for entry in sorted(full_dir.iterdir()):
            if not entry.is_file() or not NESTED_LICENSE_RE.match(entry.name):
                continue
            rel = entry.relative_to(root).as_posix()
            if rel in allowed or any(rel.startswith(a + '/') for a in allowed):
                continue
            if entry.read_bytes() in top_hashes:
                continue
            found.add(rel)
    return sorted(found)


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


def reuse_glob_to_regex(pattern):
    """Translates a REUSE.toml glob pattern into a compiled regular expression."""
    out_re = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i:i + 3] == '**/':
            out_re.append('(?:.*/)?')
            i += 3
        elif pattern[i:i + 2] == '**':
            out_re.append('.*')
            i += 2
        elif pattern[i] == '*':
            out_re.append('[^/]*')
            i += 1
        elif pattern[i] == '?':
            out_re.append('[^/]')
            i += 1
        else:
            out_re.append(re.escape(pattern[i]))
            i += 1
    return re.compile('^' + ''.join(out_re) + '$')


def load_reuse_annotations(root_dir):
    """Loads version-1 REUSE.toml annotations from `root_dir`, if present."""
    if not root_dir:
        return []
    path = Path(root_dir) / 'REUSE.toml'
    if not path.is_file():
        return []
    data = tomllib.loads(path.read_text(encoding='utf-8'))
    if data.get('version') != 1:
        raise PipelineError(Exit.UPSTREAM_CHANGED, f'{path}: unsupported REUSE.toml version {data.get("version")!r}')
    annotations = []
    for ann in data.get('annotations', []):
        raw_paths = ann.get('path', [])
        patterns = [raw_paths] if isinstance(raw_paths, str) else list(raw_paths)
        precedence = ann.get('precedence', 'closest')
        if precedence not in ('closest', 'aggregate', 'override'):
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'{path}: unsupported precedence {precedence!r}')
        spdx = ann.get('SPDX-License-Identifier')
        raw_holders = ann.get('SPDX-FileCopyrightText', [])
        holders = [raw_holders] if isinstance(raw_holders, str) else list(raw_holders)
        annotations.append({
            'regexes': [reuse_glob_to_regex(p) for p in patterns],
            'patterns': patterns,
            'precedence': precedence,
            'spdx': spdx.strip() if isinstance(spdx, str) and spdx.strip() else None,
            'holders': [normalize_notice(h) for h in holders if normalize_notice(h)],
        })
    return annotations


def match_reuse(annotations, rel_posix):
    """
    Returns (spdx_list, holders_list) from matching REUSE.toml annotations for
    a file without inline SPDX tags, honoring override > closest > aggregate.
    """
    matched = [ann for ann in annotations if any(rx.match(rel_posix) for rx in ann['regexes'])]
    if not matched:
        return [], []
    overrides = [ann for ann in matched if ann['precedence'] == 'override']
    if overrides:
        chosen = [overrides[-1]]
    else:
        closest = [ann for ann in matched if ann['precedence'] == 'closest']
        aggregates = [ann for ann in matched if ann['precedence'] == 'aggregate']
        chosen = aggregates + ([closest[-1]] if closest else [])
    spdx = []
    holders = []
    for ann in chosen:
        if ann['spdx'] and ann['spdx'] not in spdx:
            spdx.append(ann['spdx'])
        for h in ann['holders']:
            if h not in holders:
                holders.append(h)
    return spdx, holders


def rzwasi_patch_license(rzwasi_tree):
    """Returns the license declared by rzwasi/LICENSE if recognized, else None."""
    if not rzwasi_tree:
        return None
    lic = Path(rzwasi_tree) / 'LICENSE'
    if not lic.is_file():
        return None
    first = lic.read_text(encoding='utf-8', errors='replace').strip().splitlines()
    if first and re.fullmatch(r'[A-Za-z0-9.+-]+', first[0].strip()):
        return first[0].strip()
    return None


def rzwasi_added_basenames(rzwasi_tree):
    """Lists regular C/H files shipped directly in rzwasi/patches/."""
    if not rzwasi_tree:
        return set()
    pdir = Path(rzwasi_tree) / 'patches'
    if not pdir.is_dir():
        return set()
    return {p.name for p in pdir.iterdir() if p.is_file() and p.suffix in ('.c', '.h')}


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


def audit(tree, build, jsdec_tree, sdk_sources, pristine_rizin=None, rzwasi_tree=None):
    """Returns the component inventory and unresolved obligations as plain data."""
    objects = linked_objects(build / 'rizin.link-map.txt')
    paths, sysroot, extra = object_paths(build, objects)
    reuse_root = Path(pristine_rizin) if pristine_rizin and Path(pristine_rizin).is_dir() else tree
    reuse_annotations = load_reuse_annotations(reuse_root)
    rzwasi_spdx = rzwasi_patch_license(rzwasi_tree)
    rzwasi_added = rzwasi_added_basenames(rzwasi_tree)
    pristine_path = Path(pristine_rizin) if pristine_rizin and Path(pristine_rizin).is_dir() else None
    ids, untagged, counts, holders = defaultdict(set), defaultdict(int), defaultdict(int), defaultdict(set)
    untagged_paths, component_holders, suspicious_untagged = defaultdict(list), defaultdict(set), []
    attribution_paths = {'reuse_toml': [], 'rzwasi_license': [], 'unattributed': []}
    inline_rizin_count = 0
    lgpl_files = defaultdict(set)
    subproject_files = defaultdict(list)
    embedded_counts, embedded_holders, embedded_meta = defaultdict(int), defaultdict(set), {}
    embedded_license_hits, unregistered_nested = [], []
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
            subproject_files[name].append('/'.join(parts[2:]))
        else:
            name = 'rizin'
        key = name if name in COMPONENTS else re.sub(r'-[0-9][0-9.]*$', '', name)
        text = Path(f).read_text(errors='replace')
        tags = {t.strip() for t in TAG.findall(text)}
        tags = {{'BSD-3': 'BSD-3-Clause'}.get(t, t) for t in tags}
        if not tags and ISC_RE.search(text):
            tags = {'ISC'}
        file_holders = extract_copyrights(text)
        emb = embedded_match(key, '/'.join(parts[2:])) if parts[0] == 'subprojects' else None
        if emb:
            emb_name, emb_spdx, emb_lic_rel, emb_needle = emb
            embedded_counts[emb_name] += 1
            embedded_holders[emb_name].update(file_holders)
            embedded_meta[emb_name] = (name, key, emb_spdx, emb_lic_rel, emb_needle)
            ids[emb_name] |= tags
            for t in tags:
                witnesses[emb_name, t].append(rel)
                if t == 'ISC':
                    holders[t].update(file_holders)
                else:
                    holders[t].update(normalize_notice(h) for h in HOLDER.findall(text))
            known_emb = set(re.split(r' AND | OR ', emb_spdx))
            if unexpected_tags := sorted(tags - known_emb):
                embedded_license_hits.append(f'{rel} (SPDX: {", ".join(unexpected_tags)})')
            unexpected = sorted(fam for fam in detect_license_families(text) if not spdx_allows_family(emb_spdx, fam))
            if unexpected:
                embedded_license_hits.append(f'{rel} ({", ".join(unexpected)})')
            continue
        counts[name] += 1
        ids[name] |= tags
        component_holders[name].update(file_holders)
        for t in tags:
            witnesses[name, t].append(rel)
            if t.startswith('LGPL-2.1'):
                lgpl_files[t].add(rel)
            if t == 'ISC':
                holders[t].update(file_holders)
            else:
                holders[t].update(normalize_notice(h) for h in HOLDER.findall(text))
        if tags and name == 'rizin':
            inline_rizin_count += 1
        if not tags:
            untagged[name] += 1
            if name in ('rizin', 'generated') or (key in COMPONENTS and COMPONENTS[key][1] is None):
                untagged_paths[name].append(rel)
                if scan_untagged_copyleft(text):
                    suspicious_untagged.append(rel)
                if name == 'rizin':
                    # Files added from IndAlok/rzwasi do not exist in pristine Rizin;
                    # attribute them to rzwasi/LICENSE rather than Rizin's REUSE.toml.
                    is_rzwasi_file = (
                        pristine_path is not None
                        and not (pristine_path / rel).exists()
                        and os.path.basename(rel) in rzwasi_added
                        and rzwasi_spdx is not None
                    )
                    if is_rzwasi_file:
                        ids[name].add(rzwasi_spdx)
                        witnesses[name, rzwasi_spdx].append(rel)
                        attribution_paths['rzwasi_license'].append(rel)
                        component_holders[name].add('IndAlok/rzwasi contributors (see LICENSE)')
                    else:
                        reuse_spdx, reuse_holders = match_reuse(reuse_annotations, rel)
                        if reuse_spdx:
                            for t in reuse_spdx:
                                ids[name].add(t)
                                witnesses[name, t].append(rel)
                                if t.startswith('LGPL-2.1'):
                                    lgpl_files[t].add(rel)
                                holders[t].update(reuse_holders)
                            component_holders[name].update(reuse_holders)
                            attribution_paths['reuse_toml'].append(rel)
                        else:
                            attribution_paths['unattributed'].append(rel)
                elif key in COMPONENTS and COMPONENTS[key][1] is None:
                    reuse_spdx, reuse_holders = match_reuse(reuse_annotations, rel)
                    if reuse_spdx:
                        for t in reuse_spdx:
                            ids[name].add(t)
                            witnesses[name, t].append(rel)
                            holders[t].update(reuse_holders)
                        component_holders[name].update(reuse_holders)
                        attribution_paths['reuse_toml'].append(rel)
            elif key in COMPONENTS:
                parent_spdx = COMPONENTS[key][0]
                if parent_spdx == 'LGPL-2.1-only':
                    lgpl_files['LGPL-2.1-only'].add(rel)
                elif parent_spdx == 'LGPL-2.1-or-later':
                    lgpl_files['LGPL-2.1-or-later'].add(rel)
                fams = detect_license_families(text)
                if key in SELECTED_LICENSES and 'GPL-2.0-only' in fams and not spdx_allows_family(SELECTED_LICENSES[key], 'GPL-2.0-only'):
                    # Dual-licensed files must still offer the elected alternative.
                    if not (fams & {'BSD', 'MIT', 'Apache', 'ISC'}):
                        embedded_license_hits.append(f'{rel} (GPL-2.0-only)')
                        continue
                unexpected = sorted(fam for fam in fams if not spdx_allows_family(parent_spdx, fam))
                if unexpected:
                    embedded_license_hits.append(f'{rel} ({", ".join(unexpected)})')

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
    n_reuse = sum(1 for p in attribution_paths['reuse_toml'] if not p.startswith('subprojects/'))
    n_rzwasi = len(attribution_paths['rzwasi_license'])
    n_unattr = len(attribution_paths['unattributed'])
    rizin_evidence = (
        f'{counts["rizin"]} linked sources and headers '
        f'({inline_rizin_count} inline SPDX, {n_reuse} REUSE.toml, {n_rzwasi} rzwasi/LICENSE, '
        f'{n_unattr} unattributed)'
    )
    add('rizin', ' AND '.join(rizin_tags), rizin_evidence)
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
        for nested in discover_nested_licenses(directory, subproject_files.get(name, ()), key, license_file):
            unregistered_nested.append(f'subprojects/{name}/{nested}')
    for emb_name in sorted(embedded_meta):
        parent_name, _, emb_spdx, emb_lic_rel, emb_needle = embedded_meta[emb_name]
        lic_path = directories[parent_name] / emb_lic_rel
        if emb_needle not in lic_path.read_text(errors='replace'):
            raise PipelineError(Exit.UPSTREAM_CHANGED, f'{emb_name}: {emb_lic_rel} no longer contains {emb_needle!r}')
        add(emb_name, emb_spdx, f'{embedded_counts[emb_name]} linked file(s) inside {parent_name}, {emb_lic_rel}', lic_path)
        if embedded_holders[emb_name]:
            component_holders[emb_name].update(embedded_holders[emb_name])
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
    if unregistered_nested:
        unresolved.append({
            'id': 'unregistered-nested-license',
            'problem': 'linked subproject directories contain unregistered nested LICENSE/COPYING/NOTICE files',
            'files': sorted(set(unregistered_nested)),
            'remedy': 'Register the nested license as an embedded component (and ship its full text) or confirm it is already covered.'})
    if embedded_license_hits:
        unresolved.append({
            'id': 'embedded-license-review',
            'problem': 'linked files in external subprojects carry SPDX tags or inline license text not covered by their declared component license',
            'files': sorted(set(embedded_license_hits)),
            'remedy': 'Register an embedded component with its verbatim notice text or verify compatibility with the declared component license.'})
    if attribution_paths['unattributed']:
        unresolved.append({
            'id': 'unattributed-rizin-files',
            'problem': 'linked Rizin files have neither an inline SPDX tag, a REUSE.toml entry, nor a rzwasi/LICENSE attribution',
            'files': sorted(set(attribution_paths['unattributed'])),
            'remedy': 'Inspect each file and confirm its license via upstream REUSE.toml, inline SPDX tags, or rzwasi/LICENSE.'})
    return {'components': components, 'license_texts': texts, 'unresolved': unresolved, 'linked_objects': len(objects),
            'untagged_files': dict(sorted(untagged.items())),
            'untagged_paths': dict(sorted(untagged_paths.items())),
            'attribution': {
                'inline_spdx': inline_rizin_count,
                'reuse_toml': n_reuse,
                'rzwasi_license': n_rzwasi,
                'subproject_reuse_toml': sum(1 for p in attribution_paths['reuse_toml'] if p.startswith('subprojects/')),
                'unattributed': n_unattr,
            },
            'attribution_paths': {k: sorted(v) for k, v in attribution_paths.items()},
            'lgpl_files': {k: sorted(v) for k, v in sorted(lgpl_files.items())},
            'holders': {k: sorted(v) for k, v in sorted(holders.items())},
            'component_holders': {k: sorted(v) for k, v in sorted(component_holders.items()) if v}}
