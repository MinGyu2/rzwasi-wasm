# Emscripten configuration for the pinned project-local SDK. Read via EM_CONFIG.
import os
_sdk = os.path.join(os.environ['RZWASI_ROOT'], '.emsdk', 'emscripten')
LLVM_ROOT = os.path.join(_sdk, 'bin')
BINARYEN_ROOT = _sdk
NODE_JS = os.environ.get('RZWASI_NODE') or 'node'
COMPILER_ENGINE = NODE_JS
JS_ENGINES = [NODE_JS]
