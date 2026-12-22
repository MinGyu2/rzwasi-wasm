// SPDX-License-Identifier: LGPL-3.0-only
// TypeScript 5.2 or newer. The reference below supplies Symbol.dispose typings,
// so consumers do not have to add "esnext.disposable" to `lib` themselves.
/// <reference lib="es2022" />
/// <reference lib="esnext.disposable" />

/**
 * Unsigned 64-bit address: a safe nonnegative integer, a bigint, or a string
 * that is strictly decimal or `0x`-prefixed hex.
 */
export type Address = number | bigint | string

export interface InitOptions {
  /**
   * URL of a replacement for rizin.js, such as a user's own build of the engine. Relative values
   * resolve against index.mjs. rizin.wasm is then taken from the same directory unless another
   * option names it. It runs as code of the page, so take it from the user, never from a link.
   */
  glueUrl?: string | URL
  /** Exact WASM bytes. Wins over every URL option. Views keep offset and length. */
  wasmBinary?: Uint8Array | ArrayBuffer
  /** Explicit WASM URL. Relative values resolve against index.mjs. */
  wasmUrl?: string | URL
  /** Emscripten-style locator. Used for rizin.wasm when wasmUrl is absent, and for any other sidecar. */
  locateFile?: (path: string, prefix: string) => string
  /** Receives engine output lines. Output is dropped when omitted. */
  onStdout?: (line: string) => void
  onStderr?: (line: string) => void
}

export type RzwasiErrorCode =
  | 'ABI_MISMATCH' | 'ABORTED' | 'CLI_CONSUMED' | 'EMPTY_INPUT' | 'ENGINE_CRASHED'
  | 'FILESYSTEM' | 'INPUT_TOO_LARGE' | 'INVALID_ADDRESS' | 'INVALID_ARGUMENT'
  | 'INVALID_JSON' | 'INVALID_OPTION' | 'INVALID_PATH' | 'LOAD_FAILED' | 'MIXED_USE'
  | 'NO_FILE' | 'NO_FUNCTION' | 'OPEN_FAILED' | 'REENTRANT' | 'RUNTIME_DEAD'
  | 'SESSION_CLOSED' | 'SESSION_LIMIT' | 'UNEXPECTED_SHAPE'

export class RzwasiError extends Error {
  constructor(code: RzwasiErrorCode, message: string, options?: { cause?: unknown })
  readonly code: RzwasiErrorCode
}

export const LIMITS: Readonly<{
  sessions: number
  inputBytes: number
  commandChars: number
  virtualPathChars: number
  pathComponentBytes: number
}>

export interface RuntimeInfo {
  readonly component: 'rzwasi-wasm'
  readonly repository: string
  readonly rzwasiRef: string
  readonly rzwasiCommit: string
  /** VERSION file of the rzwasi commit. */
  readonly upstreamRizinVersion: string
  /** Version actually built. */
  readonly rizinVersion: string
  readonly rizinCommit: string
  readonly emscriptenVersion: string
  readonly jsdec: { readonly enabled: boolean; readonly version: string | null; readonly commit: string | null }
  readonly maxSessions: number
  /** rzweb_* functions the build was configured to export. */
  readonly exportedFunctions: readonly string[]
  /** C exports found on the loaded module. */
  readonly runtimeExports: readonly string[]
}

export interface FunctionInfo {
  address: bigint
  name: string
  /** Linear size: last byte minus first byte. */
  size: number
  /** Sum of basic block sizes. */
  realSize: number
  minAddress: bigint
  maxAddress: bigint
  basicBlocks: number
  edges: number
  cyclomaticComplexity: number
  bits: number
  noReturn: boolean
  /** Rizin function type, for example "fcn" or "sym". */
  type: string
  callingConvention: string | undefined
  signature: string | undefined
}

export interface Xref {
  from: bigint
  to: bigint
  /** Rizin xref type: "CALL", "CODE", "DATA", "STRING" or "UNKNOWN". */
  type: string
}

export type CfgEdgeKind =
  /** Conditional branch taken. */ | 'true'
  /** Conditional branch not taken. */ | 'false'
  /** Only successor. */ | 'jump'
  /** Jump table case. */ | 'switch'
  /** Present in the graph without a role in the block list. */ | 'other'

export interface CfgEdge {
  from: bigint
  to: bigint
  kind: CfgEdgeKind
}

export interface CfgBlock {
  address: bigint
  size: number
  instructions: number
  /** Branch target, which may lie outside this function. */
  jump: bigint | undefined
  /** Fall-through of a conditional branch. */
  fail: bigint | undefined
  switchCases: { value: bigint; target: bigint }[]
  /** Successors inside this function. */
  successors: bigint[]
  /** Rizin's textual disassembly of the block. */
  disassembly: string
}

export interface FunctionCfg {
  /** Entry of the function containing the requested address. */
  address: bigint
  name: string
  blocks: CfgBlock[]
  edges: CfgEdge[]
}

export interface RzwasiSession {
  /**
   * Copies `bytes` into a private in-memory file and opens it. Read-only with
   * the I/O cache on by default. Replaces the previously opened file; if this
   * throws OPEN_FAILED the session holds no file until the next success.
   */
  openBytes(virtualPath: string, bytes: Uint8Array,
    options?: { writeMode?: boolean; ioCache?: boolean }): void
  /** Runs a raw Rizin command. Trusted callers only. Empty output is not an error. */
  cmd(command: string): string
  /**
   * Runs a raw command and parses its JSON. Integers that a double cannot hold
   * exactly are returned as bigint. `T` is an unchecked assertion by the caller.
   */
  cmdJson<T = unknown>(command: string): T
  analyzeAll(): void
  listFunctions(): FunctionInfo[]
  getXrefsTo(addr: Address): Xref[]
  getXrefsFrom(addr: Address): Xref[]
  getFunctionCfg(addr: Address): FunctionCfg
  /** Idempotent. Every other method throws SESSION_CLOSED afterwards. */
  close(): void
  /** Alias of close(). */
  free(): void
  /** Installed only if Symbol.dispose exists when index.mjs is evaluated. */
  [Symbol.dispose](): void
}

export interface RzwasiRuntime {
  info(): RuntimeInfo
  createSession(): RzwasiSession
  /**
   * One-shot CLI run; returns the exit status. A runtime can be used either for
   * sessions or for a single callMain run. Trusted callers only.
   */
  callMain(args: string[]): number
}

/** Loads a new, independent engine instance. Nothing is fetched before this call. */
export function initRzwasi(options?: InitOptions): Promise<RzwasiRuntime>
