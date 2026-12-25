"""gd test fixture: two builds of a kernelcache, arm64e MH_FILESETs of a
kernel and three kexts. For `diff images`, `com.test.one` has a function for
each way to differ, or not to, `com.test.two` is the same code elsewhere,
and each build has a kext of its own. For `open --kext` and `sym copy`,
`com.test.one` has pointers in the cache's chains, signed as Apple's are: the
slots of its stubs, and a vtable, `Foo`'s, whose second method is the
kernel's `OSObject::release`; and `_direct` calls the kernel with no stub.
`com.test.new` has a user client, `Client`: a class it registers with the
kernel, whose vtable holds a method of the kernel's, and whose call of the
kernel's `dispatchExternalMethod`, with a table of two entries, has no stub
either.

Built with: python tests/fixtures/kcs.py tests/fixtures/kc_old tests/fixtures/kc_new
"""

import functools
import hashlib
import struct
import sys

BASE = 0xFFFFFE0007004000
RET, NOP, BR_X9 = 0xD65F03C0, 0xD503201F, 0xD61F0120
VTABLE = 0x200  # Foo's, in com.test.one's data
METHODS, NAME, META, INIT = 0x300, 0x3C0, 0x3E0, 0xF00  # Client's, in com.test.new's
REGISTER = "__ZN11OSMetaClassC2EPKcPKS_j"
DISPATCH = "__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv"


def bl(at, to):
    return 0x94000000 | (to - at) // 4 & 0x3FFFFFF


def adrp(reg, at, to):
    pages = (to >> 12) - (at >> 12)
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 | reg


def ldr(reg, base, offset):  # LDR X
    return 0xF9400000 | offset // 8 << 10 | base << 5 | reg


def movz(reg, value):
    return 0x52800000 | value << 5 | reg


def cbz(reg, words):
    return 0xB4000000 | (words & 0x7FFFF) << 5 | reg


def one(new, panic, data, stub):
    """`com.test.one`'s functions: (symbol, words) in order."""
    glob = data + (0x128 if new else 0x40)  # a global the link placed

    def paged(a):  # X20 holds its page in one block, and is read in others
        return [adrp(20, a, glob), cbz(0, 3), ldr(1, 20, glob & 0xFFF), RET, movz(20, 5), RET, NOP]

    def switched(a):  # the page crosses a jump table's BR
        return [adrp(19, a, glob), BR_X9, ldr(1, 19, glob & 0xFFF), RET, ldr(2, 19, glob & 0xFFF), RET]

    out = [("_paged", paged), ("_switched", switched)]
    if not new:
        out.append(("_gone", lambda a: [movz(3, 7), movz(4, 8), RET]))
    out += [
        ("_line", lambda a: [movz(0, 103 if new else 100), bl(a + 4, stub), RET]),
        ("_field", lambda a: [ldr(0, 0, 0x48 if new else 0x40), RET]),  # an object's, not an address
        ("_callee", lambda a: [bl(a, stub + (16 if new else 0)), RET]),
        ("_copy.40" if new else "_copy.12", lambda a: [movz(5, 1), RET]),
        (None, lambda a: [movz(6, 2), movz(7, 3), RET]),
        ("__ZN3Foo3barEi", lambda a: [movz(0, 1), RET, *([movz(1, 1)] if new else [])]),
        ("_f.cold.1", lambda a: [movz(0, 11), bl(a + 4, stub), RET]),
        ("_f.cold.2", lambda a: [movz(0, 24 if new else 22), bl(a + 4, stub), RET]),
    ]
    if new:
        out.append(("__ZN3Foo5addedEv", lambda a: [movz(8, 9), RET]))
    out.append(("_direct", lambda a: [movz(9, 1), bl(a + 4, panic), RET]))
    return out


def image(at, functions, imports, vtable, client=False) -> tuple[bytes, dict[str, int], int]:
    """An image at file offset `at`: a header page, a page of data (its
    stubs' slots first), a page of code (its stubs first). `imports` are
    those stubs' functions, `vtable` a name and its slots (a function of the
    image by name, or an address); with `client`, its first function is an
    initializer, and its last two the external methods. And its symbols, and where in the file its
    first pointer is, past `at`."""
    slots = [address for _, address in imports]
    data, code = BASE + at + 0x1000, BASE + at + 0x2000
    words, symbols, starts = [], [], []
    for i in range(len(slots)):  # ADRP X17; ADD X17, X17, #slot; LDR X16, [X17]; BRAA X16, X17
        words += [adrp(17, code + 16 * i, data), 0x91000000 | 8 * i << 10 | 17 << 5 | 17, 0xF9400230, 0xD71F0A11]
    stubs = 4 * len(words)
    for name, make in functions(data, code):
        a = code + 4 * len(words)
        starts.append(a)
        if name:
            symbols.append((name, a))
        words += make(a)
    code_bytes = struct.pack(f"<{len(words)}I", *words)

    pointers = {8 * i: a for i, a in enumerate(slots)}
    defined = [(n, 3 if client else 2, a) for n, a in symbols]  # and which section it is in
    if vtable:
        name, methods = vtable
        defined.append((name, 1, data + VTABLE))
        for i, m in enumerate(methods):
            pointers[VTABLE + 16 + 8 * i] = dict(symbols)[m] if isinstance(m, str) else m
    if client:
        pointers |= {METHODS: starts[-2], METHODS + 0x28: starts[-1], INIT: starts[0]}
        defined.append(("__ZN6Client10gMetaClassE", 1, data + META))
    strtab, nlist = b"\0", b""
    for name, section, a in defined + [(n, 0, 0) for n, _ in imports]:
        kind = 0x0F if section else 1  # external: in a section, or undefined
        nlist += struct.pack("<IBBHQ", len(strtab), kind, section, 0, a)
        strtab += name.encode() + b"\0"
    indirect = struct.pack(f"<{len(imports)}I", *range(len(defined), len(defined) + len(imports)))
    uleb, last = b"", BASE + at
    for a in starts:
        v, last = a - last, a
        while v > 0x7F:
            uleb += bytes([v & 0x7F | 0x80])
            v >>= 7
        uleb += bytes([v])
    uleb += b"\0"
    linkedit = nlist + strtab

    def segment(name, address, offset, sections=()):
        body = b"".join(
            struct.pack(
                "<16s16sQQIIIIIIII", s.encode(), name.encode(), a, n, o, 2, 0, 0, flags, 0, 16 * (flags & 0xFF == 8), 0
            )
            for s, a, n, o, flags in sections
        )
        head = struct.pack(
            "<II16sQQQQiiII",
            0x19,
            72 + len(body),
            name.encode(),
            address,
            0x1000,
            offset,
            0x1000,
            7,
            {"__TEXT_EXEC": 5, "__DATA_CONST": 3}.get(name, 1),
            len(sections),
            0,
        )
        return head + body

    text = [("__text", code + stubs, len(code_bytes) - stubs, at + 0x2000 + stubs, 0x80000400)]
    if stubs:
        text.append(("__auth_stubs", code, stubs, at + 0x2000, 0x80000408))
    consts = [("__const", data, INIT if client else 0x1000, at + 0x1000, 0)]
    if client:
        consts.append(("__mod_init_func", data + INIT, 8, at + 0x1000 + INIT, 9))
    link = at + 0x3000
    commands = [
        segment("__TEXT", BASE + at, at),
        segment("__DATA_CONST", data, at + 0x1000, consts),
        segment("__TEXT_EXEC", code, at + 0x2000, text),
        segment("__LINKEDIT", BASE + link, link),
        struct.pack("<IIIIII", 0x2, 24, link, len(nlist) // 16, link + len(nlist), len(strtab)),
        struct.pack(
            "<20I",
            *(0xB, 80, 0, 0, 0, len(defined), len(defined), len(imports)),
            *(0, 0, 0, 0, 0, 0, link + 0x800, len(imports), 0, 0, 0, 0),
        ),
        struct.pack("<IIII", 0x26, 16, link + 0xC00, len(uleb)),
        struct.pack("<II16s", 0x1B, 24, hashlib.sha256(code_bytes).digest()),  # the build's id
    ]
    out = bytearray(0x4000)
    head = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 2, 0xB, len(commands), sum(map(len, commands)), 0, 0)
    out[: len(head)] = head
    out[len(head) : len(head) + sum(map(len, commands))] = b"".join(commands)
    places = sorted(pointers)
    for i, place in enumerate(places):
        # a chained pointer: 30 bits past the base, how far the next is in
        # words, signed (here with the address it is at and the IA key)
        after = (places[i + 1] - place) // 4 if i + 1 < len(places) else 0
        struct.pack_into(
            "<Q", out, 0x1000 + place, 1 << 63 | after << 51 | 1 << 48 | 0xABCD << 32 | pointers[place] - BASE
        )
    if client:  # an IOExternalMethodDispatch2022's checks: the second takes a scalar
        struct.pack_into("<I", out, 0x1000 + METHODS + 0x28 + 8, 1)
        struct.pack_into("8s", out, 0x1000 + NAME, b"Client")
    out[0x2000 : 0x2000 + len(code_bytes)] = code_bytes
    assert len(linkedit) <= 0x800
    out[0x3000 : 0x3000 + len(linkedit)] = linkedit
    out[0x3800 : 0x3800 + len(indirect)] = indirect
    out[0x3C00 : 0x3C00 + len(uleb)] = uleb
    return bytes(out), dict(symbols), 0x1000 + places[0] if places else 0xFFFF


def kernel(data, code):
    return [
        ("_panic", lambda a: [movz(0, 1), RET]),
        ("_IOLog", lambda a: [movz(0, 2), RET]),
        ("__ZNK8OSObject7releaseEv", lambda a: [movz(0, 3), RET]),
        (DISPATCH, lambda a: [movz(0, 4), RET]),
        (REGISTER, lambda a: [movz(0, 5), RET]),
    ]


def two(data, code):
    return [("_two", lambda a: [adrp(0, a, data), ldr(0, 0, 0x80), RET])]


def own(data, code):
    return [("_own", lambda a: [RET])]


def client(register, dispatch, data, code):
    """A user client; the handlers it dispatches to have no symbols."""

    def address(reg, at, to):
        return [adrp(reg, at, to), 0x91000000 | (to & 0xFFF) << 10 | reg << 5 | reg]

    def b(at, to, link=0):  # a tail call; with `link`, a call
        return 0x14000000 | link << 31 | (to - at) // 4 & 0x3FFFFFF

    def method(a):
        return [*address(3, a, data + METHODS), movz(4, 2), 0xAA0003E5, movz(6, 0), b(a + 20, dispatch)]  # MOV X5, X0

    def registers(a):  # OSMetaClass(&Client::gMetaClass, "Client", 0, 0x140)
        args = [*address(0, a, data + META), *address(1, a + 8, data + NAME), movz(2, 0), movz(3, 0x140)]
        # STR X30, [SP, #-16]!; BL; LDR X30, [SP], #16; RET
        return [*args, 0xF81F0FFE, b(a + 28, register, 1), 0xF84107FE, RET]

    return [
        ("__GLOBAL__sub_I_Client.cpp", registers),
        ("_own", lambda a: [RET]),
        ("__ZN6Client14externalMethodEjP31IOExternalMethodArgumentsOpaque", method),
        (None, lambda a: [movz(0, 5), RET]),
        (None, lambda a: [movz(0, 6), RET]),
    ]


def build(new) -> bytes:
    order = ["com.apple.kernel", "com.test.one", "com.test.two", "com.test.new" if new else "com.test.old"]
    if new:
        order[1:3] = order[2:0:-1]  # another place for each
    images, starts, at, known = [], [], 0x4000, {}
    for name in order:
        imports, vtable, make = [], None, {"com.apple.kernel": kernel, "com.test.two": two}.get(name, own)
        if name == "com.test.one":
            imports, make = [(n, known[n]) for n in ("_IOLog", "_panic")], functools.partial(one, new, known["_panic"])
            vtable = "__ZTV3Foo", ["__ZN3Foo3barEi", known["__ZNK8OSObject7releaseEv"]]
        if name == "com.test.new":
            make = functools.partial(client, known[REGISTER], known[DISPATCH])
            method = "__ZN6Client14externalMethodEjP31IOExternalMethodArgumentsOpaque"
            vtable = "__ZTV6Client", [method, known["__ZNK8OSObject7releaseEv"]]
        body, symbols, first = image(at, make, imports, vtable, name == "com.test.new")
        known |= symbols
        images.append((name, at, body))
        starts.append(first)
        at += len(body)
    # The cache's chains: of the second segment, a page an image.
    chains = struct.pack("<IHHQIH", 22 + 2 * len(starts), 0x4000, 8, 0x4000, 0, len(starts))
    chains += struct.pack(f"<{len(starts)}H", *starts)
    fixups = struct.pack("<7I", 0, 28, 28, 28, 0, 1, 0) + struct.pack("<4I", 3, 0, 16, 0) + chains
    commands = [
        struct.pack("<II16sQQQQiiII", 0x19, 72, name, BASE + start, end - start, start, end - start, 7, 5, 0, 0)
        for name, start, end in [
            (b"__TEXT", 0, 0x4000),
            (b"__DATA_CONST", 0x4000, at),
            (b"__LINKEDIT", at, at + len(fixups)),
        ]
    ]
    commands.append(struct.pack("<IIII", 0x80000034, 16, at, len(fixups)))
    for name, offset, _ in images:
        entry = name.encode() + b"\0"
        entry += b"\0" * (-len(entry) % 8)
        commands.append(struct.pack("<IIQQII", 0x80000035, 32 + len(entry), BASE + offset, offset, 32, 0) + entry)
    out = struct.pack("<IiIIIIII", 0xFEEDFACF, 0x0100000C, 2, 0xC, len(commands), sum(map(len, commands)), 0, 0)
    out += b"".join(commands)
    return out.ljust(0x4000, b"\0") + b"".join(body for _, _, body in images) + fixups


if __name__ == "__main__":
    for path, new in ((sys.argv[1], False), (sys.argv[2], True)):
        with open(path, "wb") as f:
            f.write(build(new))
