"""Atomic local promotion of a verified staging directory to dist/."""
import ctypes
import errno
import os
import shutil
from pathlib import Path

from .util import Exit, PipelineError, dump_json, fsync_dir, log, read_json, real_dir, sha256_file, warn, write_file

RENAME_NOREPLACE = 1
RENAME_EXCHANGE = 2
AT_FDCWD = -100
JOURNAL = '.dist.journal.json'


def renameat2(src, dst, flags):
    libc = ctypes.CDLL(None, use_errno=True)
    if not hasattr(libc, 'renameat2'):
        raise PipelineError(Exit.PUBLISH, 'this C library has no renameat2; refusing a non-atomic replacement')
    libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if libc.renameat2(AT_FDCWD, os.fsencode(src), AT_FDCWD, os.fsencode(dst), flags) != 0:
        e = ctypes.get_errno()
        if e in (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
            raise PipelineError(Exit.PUBLISH, f'the filesystem does not support this atomic rename ({os.strerror(e)}); dist is unchanged')
        raise PipelineError(Exit.PUBLISH, f'renameat2 {src} -> {dst}: {os.strerror(e)}')


def manifest_id(directory):
    try:
        return sha256_file(Path(directory) / 'manifest.json')
    except OSError:
        return None


def promote(root, staging, verify, *, exchange=renameat2):
    """
    Moves `staging` to dist/. `verify(dir)` must raise if dir is not a complete
    verified release; it runs before the swap and again on the live path.
    Returns 'installed' or 'exchanged'.
    """
    root, staging = Path(root), Path(staging)
    dist, journal = root / 'dist', root / JOURNAL
    if staging.parent != root or not staging.name.startswith('.dist.staging-') or not real_dir(staging):
        raise PipelineError(Exit.PUBLISH, f'not a staging directory: {staging}')
    verify(staging)
    replacing = real_dir(dist)
    write_file(journal, dump_json({
        'schema': 1, 'staging': staging.name, 'new': manifest_id(staging),
        'old': manifest_id(dist) if replacing else None, 'replacing': replacing}))
    fsync_dir(root)
    try:
        exchange(staging, dist, RENAME_EXCHANGE if replacing else RENAME_NOREPLACE)
    except PipelineError:
        # renameat2 raises PipelineError only when the swap itself failed.
        # Keep the journal on interrupts or unexpected errors so recover() decides.
        journal.unlink()
        fsync_dir(root)
        raise
    fsync_dir(root)
    try:
        verify(dist)
    except Exception as error:
        try:
            exchange(dist, staging, RENAME_EXCHANGE if replacing else RENAME_NOREPLACE)
        except Exception as second:
            raise PipelineError(Exit.PUBLISH, (
                f'post-swap check failed ({error}) and rollback failed ({second}). '
                f'Nothing was deleted: the previous release is in {staging}, see {journal}')) from second
        journal.unlink()
        raise PipelineError(Exit.PUBLISH, f'post-swap check failed, previous state restored: {error}') from error
    # The previous release is deleted only here, after the new one checked out
    # at its final path. Signal handlers never reach this code.
    if replacing:
        shutil.rmtree(staging)
    journal.unlink()
    fsync_dir(root)
    return 'exchanged' if replacing else 'installed'


def recover(root, verify, *, exchange=renameat2):
    """Finishes or undoes a promotion that was interrupted. Requires the exclusive lock."""
    root = Path(root)
    dist, journal = root / 'dist', root / JOURNAL
    if not journal.exists():
        return None
    try:
        j = read_json(journal)
        staging = root / j['staging']
        if j['schema'] != 1 or not j['staging'].startswith('.dist.staging-') or '/' in j['staging']:
            raise ValueError('unknown journal content')
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise PipelineError(Exit.PUBLISH, f'{journal} is unreadable ({e}); inspect dist and .dist.staging-* by hand') from e
    live, aside = manifest_id(dist), manifest_id(staging)
    if live == j['new']:
        try:
            verify(dist)
        except Exception as error:
            if j['replacing'] and real_dir(staging) and aside == j['old']:
                exchange(dist, staging, RENAME_EXCHANGE)
                warn(f'interrupted promotion undone: {error}')
            else:
                raise PipelineError(Exit.PUBLISH, f'interrupted promotion left an invalid dist and no previous release: {error}') from error
        else:
            log('interrupted promotion had completed; finishing cleanup')
        if real_dir(staging):
            shutil.rmtree(staging)
    elif live == j['old'] and (aside == j['new'] or not real_dir(staging)):
        log('interrupted promotion had not swapped yet; discarding its staging directory')
        if real_dir(staging):
            shutil.rmtree(staging)
    else:
        raise PipelineError(Exit.PUBLISH, f'{journal} matches neither dist nor {staging}; nothing was changed, inspect by hand')
    journal.unlink()
    fsync_dir(root)
    return 'recovered'
