"""Paths and fixed identities. Only the test-suite builds a Config with other values."""
from dataclasses import dataclass, field
from pathlib import Path

REPOSITORY = 'https://github.com/IndAlok/rzwasi'
SCHEMA = 1

# Everything whose content decides what a build produces or how it is judged.
INPUT_PATHS = ('LICENSE', 'COPYING', 'update-rzwasi.sh', 'scripts', 'patches', 'locks', 'js', 'examples', 'tests')
WRAPPER_PATHS = ('js',)


@dataclass(frozen=True)
class Config:
    root: Path
    rzwasi_url: str = 'https://github.com/IndAlok/rzwasi.git'
    rizin_url: str = 'https://github.com/rizinorg/rizin.git'
    jsdec_url: str = 'https://github.com/rizinorg/jsdec.git'
    protocols: str = 'https'
    lock_timeout: float = 20.0
    exchange: object = None  # test hook for the rename primitive
    git_env: dict = field(default_factory=dict)

    @property
    def dist(self):
        return self.root / 'dist'

    @property
    def checkout(self):
        return self.root / 'rzwasi'

    @property
    def cache(self):
        return self.root / '.cache'

    @property
    def sdk(self):
        return self.root / '.emsdk'
