"""Shared primitives: exit codes, processes, hashing, safe file access."""
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


class Exit:
    OK = 0
    USAGE = 2
    UNSAFE_ROOT = 3
    PREREQUISITE = 4
    NETWORK = 5
    LOCK = 6
    CHECKOUT = 7
    BUILD = 8
    TEST = 9
    DRIFT = 10  # reserved: a successful --check that found drift
    INTERNAL = 11
    PUBLISH = 12
    CONFINEMENT = 13
    UPSTREAM_CHANGED = 14
    REF_MOVED = 15


class PipelineError(Exception):
    def __init__(self, code, message):
        assert code not in (Exit.OK, Exit.DRIFT)
        super().__init__(message)
        self.code = code


def log(message):
    print(f'==> {message}', flush=True)


def run(argv, *, cwd=None, env=None, code=Exit.INTERNAL, capture=True, log_file=None, ok=(0,), what=None):
    """Runs a child. Its exit status never becomes ours: failures map to `code`."""
    merged = {**os.environ, **env} if env else None
    argv = [str(a) for a in argv]
    try:
        if log_file:
            with open(log_file, 'ab') as out:
                p = subprocess.run(argv, cwd=cwd, env=merged, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
        else:
            p = subprocess.run(argv, cwd=cwd, env=merged, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE if capture else None,
                               stderr=subprocess.PIPE if capture else None)
    except FileNotFoundError as e:
        raise PipelineError(Exit.PREREQUISITE, f'{argv[0]} is not available') from e
    if p.returncode not in ok:
        detail = ''
        if log_file:
            detail = f'\n{tail(log_file)}\n(full log: {log_file})'
        elif capture:
            detail = '\n' + p.stderr.decode(errors='replace').strip()[-2000:]
        raise PipelineError(code, f'{what or argv[0]} failed with status {p.returncode}{detail}')
    return p


def out(argv, **kw):
    return run(argv, **kw).stdout.decode().rstrip('\n')


def tail(path, lines=25):
    try:
        data = Path(path).read_bytes()[-20000:].decode(errors='replace')
    except OSError:
        return ''
    return '\n'.join(data.splitlines()[-lines:])


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    with open(path, 'rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def gzip_size(path):
    """Size of `gzip -n -9` output: no name, no timestamp, fixed level."""
    size = 0
    with subprocess.Popen(['gzip', '-n', '-9', '-c', '--', str(path)], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as p:
        while chunk := p.stdout.read(1 << 20):
            size += len(chunk)
    if p.returncode != 0:
        raise PipelineError(Exit.PREREQUISITE, f'gzip failed on {path}')
    return size


class Digest:
    """Unambiguous digest over labelled, length-delimited records."""

    def __init__(self, domain):
        self._h = hashlib.sha256()
        self.add(domain)

    def add(self, data):
        if isinstance(data, str):
            data = data.encode()
        self._h.update(len(data).to_bytes(8, 'big'))
        self._h.update(data)
        return self

    def hexdigest(self):
        return self._h.hexdigest()


def walk_files(root, *, skip=()):
    """Sorted relative POSIX paths of files and symlinks below root."""
    root = str(root)
    found = []
    for base, dirs, files in os.walk(root, followlinks=False):
        rel = os.path.relpath(base, root)
        dirs[:] = [d for d in dirs if d not in skip]
        for d in list(dirs):
            if os.path.islink(os.path.join(base, d)):
                dirs.remove(d)
                files.append(d)
        found += [(f if rel == '.' else f'{rel}/{f}') for f in files if f not in skip]
    return sorted(found, key=lambda s: s.encode('utf-8', 'surrogateescape'))


def tree_digest(root, *, skip=()):
    """Digest of names, types, executable bits and contents. Ignores timestamps."""
    d = Digest('tree-v1')
    root = Path(root)
    entries = [(rel, root / rel, (root / rel).lstat()) for rel in walk_files(root, skip=skip)]
    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        hashes = pool.map(lambda e: sha256_file(e[1]) if stat.S_ISREG(e[2].st_mode) else None, entries)
        for (rel, p, st), digest in zip(entries, hashes):
            d.add(os.fsencode(rel))
            if stat.S_ISLNK(st.st_mode):
                d.add('link').add(os.fsencode(os.readlink(p)))
            elif digest:
                d.add('exec' if st.st_mode & 0o100 else 'file').add(bytes.fromhex(digest))
            else:
                raise PipelineError(Exit.CHECKOUT, f'unexpected file type: {p}')
    return d.hexdigest()


def read_json(path):
    def no_duplicates(pairs):
        keys = [k for k, _ in pairs]
        if len(keys) != len(set(keys)):
            raise ValueError('duplicate key in JSON object')
        return dict(pairs)
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=no_duplicates)


def dump_json(value):
    return json.dumps(value, indent=2, sort_keys=False, ensure_ascii=False) + '\n'


def write_file(path, data, mode=0o644):
    """Creates or atomically replaces a regular file."""
    path = Path(path)
    if isinstance(data, str):
        data = data.encode()
    tmp = path.with_name(f'.{path.name}.tmp-{os.getpid()}')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def real_dir(path):
    """True for a directory that is not a symlink; False if absent; error otherwise."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        raise PipelineError(Exit.UNSAFE_ROOT, f'{path} exists but is not a real directory')
    return True


SAFE_REL = re.compile(r'^(?!/)(?!.*(?:^|/)\.{1,2}(?:/|$))(?!.*//)[A-Za-z0-9._+@-]+(?:/[A-Za-z0-9._+@-]+)*$')


def is_safe_relpath(rel):
    return isinstance(rel, str) and len(rel) < 512 and bool(SAFE_REL.fullmatch(rel))


class RootLock:
    """flock on the project directory itself, so no lock file is ever created."""

    def __init__(self, root, *, exclusive, timeout):
        self.root, self.exclusive, self.timeout = root, exclusive, timeout
        self.fd = None

    def __enter__(self):
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        op = (fcntl.LOCK_EX if self.exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fcntl.flock(self.fd, op)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(self.fd)
                    self.fd = None
                    raise PipelineError(Exit.LOCK, f'another run holds the lock on {self.root} (waited {self.timeout}s)') from None
                time.sleep(0.1)

    def __exit__(self, *_):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


def warn(message):
    print(f'warning: {message}', file=sys.stderr, flush=True)
