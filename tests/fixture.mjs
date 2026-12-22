// Synthetic ELF64 x86-64 executable, assembled in memory. It is only ever
// parsed; nothing in this project executes it.
//
// EXPECTED offsets are written down by hand from the instruction encodings and
// are deliberately not derived from the engine under test.

const TEXT_OFFSET = 0x1000

// Offsets are relative to the start of .text.
const CODE = [
  // entry:
  [0x00, '48 8b 3c 24'], //            mov  rdi, [rsp]       argc: not a constant
  [0x04, 'e8 17 00 00 00'], //         call 0x20
  [0x09, '89 c7'], //                  mov  edi, eax
  [0x0b, 'b8 3c 00 00 00'], //         mov  eax, 60
  [0x10, '0f 05'], //                  syscall
  [0x12, 'c3'], //                     ret
  // padding: nop
  [0x13, '90 90 90 90 90 90 90 90 90 90 90 90 90'],
  // classify:
  [0x20, '48 83 ff 01'], //            cmp  rdi, 1
  [0x24, '7f 07'], //                  jg   0x2d
  [0x26, 'b8 0a 00 00 00'], //         mov  eax, 10
  [0x2b, 'eb 05'], //                  jmp  0x32
  [0x2d, 'b8 14 00 00 00'], //         mov  eax, 20
  [0x32, 'c3'], //                     ret
]

const OFFSETS = {
  entry: 0x00,
  entrySize: 0x13,
  callSite: 0x04,
  callee: 0x20,
  calleeSize: 0x13,
  branchBlock: 0x20,
  taken: 0x2d,
  notTaken: 0x26,
  join: 0x32,
}

function assembleText() {
  const bytes = []
  for (const [offset, hex] of CODE) {
    if (bytes.length !== offset) throw new Error(`fixture: expected offset ${offset}, have ${bytes.length}`)
    for (const byte of hex.split(' ')) bytes.push(parseInt(byte, 16))
  }
  const view = new DataView(Uint8Array.from(bytes).buffer)
  // Branch displacements must agree with the hand-written expectations.
  const checks = [
    [OFFSETS.callSite + 5 + view.getInt32(OFFSETS.callSite + 1, true), OFFSETS.callee],
    [0x24 + 2 + view.getInt8(0x25), OFFSETS.taken],
    [0x24 + 2, OFFSETS.notTaken],
    [0x2b + 2 + view.getInt8(0x2c), OFFSETS.join],
  ]
  for (const [got, want] of checks) if (got !== want) throw new Error(`fixture: branch goes to ${got}, not ${want}`)
  return Uint8Array.from(bytes)
}

/** Builds the fixture at the given image base (page aligned bigint). */
export function buildElf(base = 0x400000n) {
  const text = assembleText()
  const names = '\0.text\0.shstrtab\0'
  const namesOffset = TEXT_OFFSET + text.length
  const sectionsOffset = (namesOffset + names.length + 7) & ~7
  const bytes = new Uint8Array(sectionsOffset + 3 * 64)
  const v = new DataView(bytes.buffer)
  const textAddress = base + BigInt(TEXT_OFFSET)
  const u16 = (o, x) => v.setUint16(o, x, true)
  const u32 = (o, x) => v.setUint32(o, x, true)
  const u64 = (o, x) => v.setBigUint64(o, BigInt(x), true)

  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]) // ELFCLASS64, little endian, SysV
  u16(16, 2) // ET_EXEC
  u16(18, 62) // EM_X86_64
  u32(20, 1)
  u64(24, textAddress + BigInt(OFFSETS.entry))
  u64(32, 64) // program headers
  u64(40, sectionsOffset)
  u16(52, 64)
  u16(54, 56)
  u16(56, 1)
  u16(58, 64)
  u16(60, 3)
  u16(62, 2) // .shstrtab index

  u32(64, 1) // PT_LOAD
  u32(68, 5) // R+X
  u64(72, TEXT_OFFSET)
  u64(80, textAddress)
  u64(88, textAddress)
  u64(96, text.length)
  u64(104, text.length)
  u64(112, 0x1000)

  bytes.set(text, TEXT_OFFSET)
  bytes.set(new TextEncoder().encode(names), namesOffset)

  const section = (index, name, type, flags, addr, offset, size, align) => {
    const o = sectionsOffset + index * 64
    u32(o, name)
    u32(o + 4, type)
    u64(o + 8, flags)
    u64(o + 16, addr)
    u64(o + 24, offset)
    u64(o + 32, size)
    u64(o + 48, align)
  }
  section(1, 1, 1, 6, textAddress, TEXT_OFFSET, text.length, 16) // PROGBITS, ALLOC|EXEC
  section(2, 7, 3, 0, 0, namesOffset, names.length, 1) // STRTAB

  const at = (offset) => textAddress + BigInt(offset)
  return {
    bytes,
    expected: {
      entry: at(OFFSETS.entry),
      entrySize: OFFSETS.entrySize,
      callSite: at(OFFSETS.callSite),
      callee: at(OFFSETS.callee),
      calleeSize: OFFSETS.calleeSize,
      cfg: [
        { from: at(OFFSETS.branchBlock), to: at(OFFSETS.taken), kind: 'true' },
        { from: at(OFFSETS.branchBlock), to: at(OFFSETS.notTaken), kind: 'false' },
        { from: at(OFFSETS.notTaken), to: at(OFFSETS.join), kind: 'jump' },
        { from: at(OFFSETS.taken), to: at(OFFSETS.join), kind: 'jump' },
      ],
    },
  }
}
