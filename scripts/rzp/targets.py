"""Turns user selectors into exact commits without evaluating Git revision syntax."""
import re
from dataclasses import dataclass

from .util import Exit, PipelineError, run

SHA = re.compile(r'^[0-9a-f]{40}$')
REF_NAME = re.compile(r'^(?![-/.])(?!.*(?:\.\.|//|@\{|\.lock(?:/|$)|/\.|[./]$))[A-Za-z0-9._/@+-]{1,200}$')
VERSION = re.compile(r'^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$')


@dataclass(frozen=True)
class Target:
    ref: str  # refs/heads/..., refs/tags/... or commit:<sha>
    commit: str
    note: str = ''


def validate_ref(ref):
    if SHA.fullmatch(ref):
        return
    if re.fullmatch(r'[0-9a-fA-F]{7,64}', ref):
        raise PipelineError(Exit.USAGE, f'--ref {ref}: abbreviated or non-canonical commit ids are ambiguous; give all 40 lower-case digits')
    if ref == 'HEAD' or not REF_NAME.fullmatch(ref):
        raise PipelineError(Exit.USAGE, f'--ref {ref!r} is not a valid branch, tag or full commit id')


def validate_version(version):
    if not VERSION.fullmatch(version):
        raise PipelineError(Exit.USAGE, f'--rizin-version {version!r}: expected X.Y.Z without a leading v; moving versions are not supported')


def ls_remote(cfg, url, *patterns):
    p = run(['git', 'ls-remote', '--symref', '--', url, *patterns], code=Exit.NETWORK,
            env={'GIT_ALLOW_PROTOCOL': cfg.protocols, **cfg.git_env}, what=f'git ls-remote {url}')
    refs, head = {}, None
    for line in p.stdout.decode().splitlines():
        value, _, name = line.partition('\t')
        if value.startswith('ref: ') and name == 'HEAD':
            head = value[5:]
        elif SHA.fullmatch(value):
            refs[name] = value
        else:
            raise PipelineError(Exit.NETWORK, f'unexpected ls-remote output from {url}: {line[:200]!r}')
    return refs, head


def resolve(cfg, ref):
    """ref None follows the remote's symbolic HEAD, even if tags exist."""
    if ref is not None:
        validate_ref(ref)
        if SHA.fullmatch(ref):
            return Target(f'commit:{ref}', ref, 'remote reachability is not verified for an explicit commit until it is fetched')
    refs, head = ls_remote(cfg, cfg.rzwasi_url, 'HEAD', 'refs/heads/*', 'refs/tags/*')
    if ref is None:
        if not head or not head.startswith('refs/heads/') or refs.get(head) != refs.get('HEAD') or head not in refs:
            raise PipelineError(Exit.NETWORK, 'the remote HEAD is not a symbolic reference to a branch')
        return Target(head, refs[head])
    if ref.startswith('refs/'):
        candidates = [ref]
    elif ref.startswith(('heads/', 'tags/')):
        candidates = [f'refs/{ref}', f'refs/heads/{ref}', f'refs/tags/{ref}']
    else:
        candidates = [f'refs/heads/{ref}', f'refs/tags/{ref}']
    found = [c for c in candidates if c in refs and c.startswith(('refs/heads/', 'refs/tags/'))]
    if len(found) > 1:
        raise PipelineError(Exit.USAGE, f'--ref {ref} is ambiguous: {", ".join(found)}; use the qualified name')
    if not found:
        raise PipelineError(Exit.NETWORK, f'--ref {ref} does not exist on the remote')
    name = found[0]
    return Target(name, refs.get(f'{name}^{{}}', refs[name]))  # peel annotated tags


def assert_unmoved(cfg, target, requested):
    if target.ref.startswith('commit:'):
        return
    now = resolve(cfg, requested)
    if now != target:
        raise PipelineError(Exit.REF_MOVED, f'{target.ref} moved during this run ({target.commit} -> {now.ref} {now.commit}); run again')


def release_commit(cfg, url, version):
    tag = f'refs/tags/v{version}'
    refs, _ = ls_remote(cfg, url, tag, f'{tag}^{{}}')
    if tag not in refs:
        raise PipelineError(Exit.NETWORK, f'{url} has no release tag v{version}')
    return refs.get(f'{tag}^{{}}', refs[tag])
