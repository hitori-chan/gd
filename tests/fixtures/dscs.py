"""gd test fixture: a dyld shared cache as macOS 27 splits one, made up, of
three arm64e images of a page each. `libfoo.dylib` reaches the others in the
ways a cache's images do, for `open --image` and `sym copy`:

- `_bar` through a stub the cache's builder put between subcaches, which
  jumps to what a slot of the shared `__auth_got` holds (a function with
  another name too, `_bar$alias`);
- `_bar_data` through a slot of the shared `__got`;
- `_bar2` through a branch island, for a `B` that doesn't reach;
- `greet:` through an Objective-C stub, whose selector is with every
  image's in libobjc's `__OBJC_RO`;
- `_objc_autoreleaseReturnValue`, which gives back what it takes, through
  an island.

`libbar`'s `_bar_resolved` has a resolver, as libsystem's `strcmp`: only the
table of exports names where calls of it go.

Its `_table` has pointers of each kind (signed, tagged, into another image),
and its local functions' names are in the `.symbols` file alone. Its class
`Foo` is as a cache has one: the name, the selector and the types of its
method are among those strings of libobjc's, its superclass `Base` is
`libbar`'s. `Base` has a category here, which the linker made of two and
calls by the first.

Built with: python tests/fixtures/dscs.py tests/fixtures/dsc
"""

import hashlib
import struct
import sys

PAGE = 0x1000
BASE = 0x180000000
TEXT = BASE + 0x4000  # .01: a page of its header, then one an image
FOO, BAR, OBJC = (TEXT + PAGE * n for n in (1, 2, 3))
STUBS = BASE + 0x10000  # .02: a page of its header, then the stubs
DATA = BASE + 0x20000  # .03.dylddata: the shared slots, then each image's
FOO_DATA, BAR_DATA = DATA + 0x100, DATA + PAGE
CLASSES, FOO_CLASS, FOO_RO = FOO_DATA + 0x30, FOO_DATA + 0x38, FOO_DATA + 0x60
CATEGORY, CATEGORIES = FOO_DATA + 0xA8, FOO_DATA + 0xD8
FOO_METHODS, MORE_METHODS, BASE_CLASS = FOO + 0xC10, FOO + 0xC24, BAR_DATA + 0x10
NAMES = OBJC + 0xC00  # what images share
STRINGS = b"greet:\0" + b"Foo\0" + b"run\0" + b"v16@0:8\0" + b"stop\0"
LINK = BASE + 0x30000  # .04.dyldlinkedit
CODE = 0x800  # each image's, past its header
RET = 0xD65F03C0
SECT, EXT = 0x0E, 1  # an nlist's type: in a section; external


def adrp(reg, at, to):
    pages = (to >> 12) - (at >> 12)
    return 0x90000000 | (pages & 3) << 29 | (pages >> 2 & 0x7FFFF) << 5 | reg


def add(reg, base, to):
    return 0x91000000 | (to & 0xFFF) << 10 | base << 5 | reg


def ldr(reg, base, to):  # LDR X
    return 0xF9400000 | (to & 0xFFF) // 8 << 10 | base << 5 | reg


def movz(reg, value):
    return 0x52800000 | value << 5 | reg


def b(at, to, link=0):
    return 0x14000000 | link << 31 | (to - at) // 4 & 0x3FFFFFF


def words(*w):
    return struct.pack(f"<{len(w)}I", *w)


def code_of(at):
    """`libfoo`'s functions."""
    foo = at + CODE
    w = [
        0xA9BF7BFD,  # STP X29, X30, [SP, #-16]!
        b(foo + 4, STUBS + PAGE, 1),
        b(foo + 8, STUBS + PAGE + 0x20, 1),
        adrp(8, foo + 12, DATA + 8),
        ldr(8, 8, DATA + 8),
        0xB9400100,  # LDR W0, [X8]
        0xA8C17BFD,  # LDP X29, X30, [SP], #16
        b(foo + 28, STUBS + PAGE + 0x10),
        movz(0, 7),  # _helper
        RET,
    ]
    return words(*w, movz(0, 8), b(foo + 44, STUBS + PAGE + 0x30), movz(0, 9), RET), foo, foo + 32, foo + 40, foo + 48


def methods(at, selector, code):
    """A list of one method: small entries, whose selector and types count
    from the first of the shared strings."""
    return words(0xE000000C, 1, STRINGS.index(selector), STRINGS.index(b"v16"), code - (at + 16) & 0xFFFFFFFF)


def stubs():
    """Where the images' far calls go: `_bar`'s stub, `_bar2`'s island,
    `greet:`'s, and `_objc_autoreleaseReturnValue`'s island."""
    at = STUBS + PAGE
    selector, send = NAMES, OBJC + CODE
    return words(
        # ADRP X17; ADD X17; LDR X16, [X17]; BRAA X16, X17
        *(adrp(17, at, DATA), add(17, 17, DATA), 0xF9400230, 0xD71F0A11),
        # ADRP X16; ADD X16; BR X16
        *(adrp(16, at + 0x10, BAR + CODE + 8), add(16, 16, BAR + CODE + 8), 0xD61F0200, 0xD4200020),
        # ADRP X1; ADD X1; B; BRK
        *(adrp(1, at + 0x20, selector), add(1, 1, selector), b(at + 0x28, send), 0xD4200020),
        *(adrp(16, at + 0x30, send + 4), add(16, 16, send + 4), 0xD61F0200, 0xD4200020),
    )


def segment(name, address, size, offset, prot, sections=()):
    body = b"".join(
        struct.pack("<16s16sQQIIIIIIII", s.encode(), name.encode(), a, n, offset + a - address, 2, 0, 0, flags, 0, 0, 0)
        for s, a, n, flags in sections
    )
    head = struct.pack(
        "<II16sQQQQiiII", 0x19, 72 + len(body), name.encode(), address, size, offset, size, prot, prot, len(sections), 0
    )
    return head + body


class Linkedit:
    """The `__LINKEDIT` the images share, whose offsets are its file's."""

    def __init__(self):
        self.data = b""

    def put(self, b):
        self.data += b"\0" * (-len(self.data) % 8)
        at = PAGE + len(self.data)
        self.data += b
        return at


def nlists(symbols, strings):
    out = b""
    for name, kind, section, value in symbols:
        out += struct.pack("<IBBHQ", len(strings), kind, section, 0, value)
        strings += name.encode() + b"\0"
    return out


def uleb(v):
    out = b""
    while v > 0x7F:
        out += bytes([v & 0x7F | 0x80])
        v >>= 7
    return out + bytes([v])


def image(path, at, segments, tables, own):
    """A Mach-O header page: its segments, its tables' commands."""
    symtab, dysymtab, starts, exports = tables
    ident = path.encode() + b"\0"
    ident += b"\0" * (-len(ident) % 8)
    commands = [
        *segments,
        segment("__LINKEDIT", LINK, PAGE, PAGE, 1),
        struct.pack("<IIIIII", 0xD, 24 + len(ident), 24, 2, 0x10000, 0x10000) + ident,
        struct.pack("<IIII", 0x80000033, 16, *exports),
        struct.pack("<6I", 0x2, 24, *symtab),
        struct.pack("<20I", 0xB, 80, *([0] * 12), *dysymtab, *([0] * 4)),
        struct.pack("<II16s", 0x1B, 24, hashlib.sha256(ident + own).digest()),
        struct.pack("<IIII", 0x26, 16, *starts),
    ]
    size = sum(map(len, commands))
    head = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0x80000002, 6, len(commands), size, 0x80000085, 0)
    out = head + b"".join(commands)
    assert len(out) <= CODE
    return (out.ljust(CODE, b"\0") + own).ljust(PAGE, b"\0")


def header(uuid, maps, *, subcaches=(), symbols=bytes(16), images=(), local=(0, 0)):
    """A file's first page: the header, its mappings, the subcaches, the
    images. `maps`: (address, size, file offset, slide info's offset and
    size, flags, protection)."""
    size = 0x200
    plain = b"".join(struct.pack("<QQQII", a, n, o, p, p) for a, n, o, _, _, _, p in maps)
    slid = b"".join(struct.pack("<QQQQQQII", *m[:6], m[6], m[6]) for m in maps)
    subs = b"".join(struct.pack("<16sQ32s", u, start - BASE, s.encode()) for u, start, s in subcaches)
    at = {}
    body = b""
    for name, part in (("maps", plain), ("slid", slid), ("subs", subs)):
        at[name] = size + len(body)
        body += part
    at["images"] = size + len(body)
    paths = at["images"] + 32 * len(images)
    text = b""
    for path, address in images:
        body += struct.pack("<QQQII", address, 0, 0, paths + len(text), 0)
        text += path.encode() + b"\0"
    out = bytearray((bytes(size) + body + text).ljust(PAGE, b"\0"))
    assert len(out) == PAGE
    out[:16] = b"dyld_v1  arm64e\0"
    put = lambda o, f, *v: struct.pack_into("<" + f, out, o, *v)  # noqa: E731
    put(0x10, "II", at["maps"], len(maps))
    put(0x48, "QQ", *local)
    put(0x58, "16s", uuid)
    put(0xE0, "QQ", BASE, 0x100000)
    put(0x138, "II", at["slid"], len(maps))
    put(0x188, "II", at["subs"], len(subcaches))
    put(0x190, "16s", symbols)
    if images:
        put(0x1C0, "II", at["images"], len(images))
    return bytes(out)


def chained(pointers, numbers):
    """Two pages of data and their slide info, version 5. `pointers`: each
    one's place, target, and what is with it: "auth", or a tag. `numbers`:
    the data that is none, by its place."""
    data, starts = bytearray(2 * PAGE), []
    for at, b in numbers.items():
        data[at : at + len(b)] = b
    for page in range(2):
        here = sorted(p for p in pointers if p // PAGE == page)
        starts.append(here[0] % PAGE if here else 0xFFFF)
        for at, after in zip(here, here[1:] + here[-1:], strict=True):
            target, more = pointers[at]
            v = target - BASE | (after - at) // 8 << 52
            v |= 1 << 63 | 0xABCD << 34 if more == "auth" else more << 34
            struct.pack_into("<Q", data, at, v)
    return bytes(data), struct.pack("<IIIIQ2H", 5, PAGE, 2, 0, BASE, *starts)


def build(path):
    link, strings = Linkedit(), bytearray(b"\0")
    code, foo, helper, run, stop = code_of(FOO)
    bar, bar2, bar_local, resolved = (BAR + CODE + n for n in (0, 8, 16, 24))
    send, table = OBJC + CODE, FOO_DATA + 0x10
    text = 0x80000400

    def tables(symbols, starts, indirect, at, resolved=()):
        """Of one image: (symbols, strings), indirect symbols, starts,
        exports: its external symbols, and `resolved`, (name, stub,
        resolver)."""
        leaves = [(name, b"\0" + uleb(value - at)) for name, kind, _, value in symbols if kind == SECT | EXT]
        leaves += [(name, b"\x10" + uleb(stub - at) + uleb(by - at)) for name, stub, by in resolved]
        node = 2 + sum(len(name) + 2 for name, _ in leaves)
        trie, ends = b"\0" + bytes([len(leaves)]), b""  # the root: an edge each
        for name, info in leaves:
            trie += name.encode() + b"\0" + bytes([node + len(ends)])
            ends += bytes([len(info)]) + info + b"\0"
        trie += ends
        assert len(trie) < 0x80  # so that an edge's node is a byte
        deltas, last = b"", at
        for s in starts:
            deltas, last = deltas + uleb(s - last), s
        deltas += b"\0"
        nl = nlists(symbols, strings)
        ind = link.put(words(*indirect)) if indirect else 0
        return (
            [link.put(nl), len(symbols)],
            [ind, len(indirect)],
            [link.put(deltas), len(deltas)],
            [link.put(trie), len(trie)],
        )

    foo_tables = tables(
        [
            ("_foo", SECT | EXT, 1, foo),
            ("<redacted>", SECT, 1, helper),
            ("<redacted>", SECT, 1, run),
            ("<redacted>", SECT, 1, stop),
            ("_OBJC_CLASS_$_Foo", SECT | EXT, 6, FOO_CLASS),
            ("_table", SECT | EXT, 4, table),
            ("_bar", EXT, 0, 0),
            ("_bar_data", EXT, 0, 0),
        ],
        [foo, helper, run, stop],
        [7],
        FOO,
    )
    bar_tables = tables(
        [
            ("_bar$alias", SECT | EXT, 1, bar),
            ("_bar", SECT | EXT, 1, bar),
            ("_bar2", SECT | EXT, 1, bar2),
            ("_bar_data", SECT | EXT, 2, BAR_DATA),
            ("_OBJC_CLASS_$_Base", SECT, 2, BASE_CLASS),
        ],
        [bar, bar2, bar_local, resolved],
        [],
        BAR,
        [("_bar_resolved", resolved, bar_local)],
    )
    objc_tables = tables(
        [("_objc_msgSend", SECT | EXT, 1, send), ("_objc_autoreleaseReturnValue", SECT | EXT, 1, send + 4)],
        [send, send + 4],
        [],
        OBJC,
    )
    names = link.put(bytes(strings))
    foo_t, bar_t, objc_t = (
        ([*s, names, len(strings)], i, f, e) for s, i, f, e in (foo_tables, bar_tables, objc_tables)
    )

    def text_segment(at, size, *more):
        return segment("__TEXT", at, PAGE, at - TEXT, 5, [("__text", at + CODE, size, text), *more])

    def data_segment(at, *sections):
        return segment("__DATA_CONST", at, 0x100, at - DATA + PAGE, 3, sections)

    paths = [
        ("/usr/lib/libfoo.dylib", FOO),
        ("/usr/lib/system/libbar.1.dylib", BAR),
        ("/usr/lib/libobjc.A.dylib", OBJC),
    ]
    pages = [
        image(
            paths[0][0],
            FOO,
            [
                text_segment(FOO, len(code), ("__cstring", FOO + 0xC00, 4, 2)),
                data_segment(
                    FOO_DATA,
                    ("__got", FOO_DATA, 8, 6),
                    ("__const", table, 0x20, 0),
                    ("__objc_classlist", CLASSES, 8, 0),
                    ("__objc_data", FOO_CLASS, 40, 0),
                    ("__objc_const", FOO_RO, 0x78, 0),
                    ("__objc_catlist", CATEGORIES, 8, 0),
                ),
            ],
            foo_t,
            code.ljust(0x400, b"\0")
            + b"foo\0".ljust(0x10, b"\0")
            + methods(FOO_METHODS, b"run", run)
            + methods(MORE_METHODS, b"stop", stop),
        ),
        image(
            paths[1][0],
            BAR,
            [text_segment(BAR, 32), data_segment(BAR_DATA, ("__data", BAR_DATA, 0x40, 0))],
            bar_t,
            words(movz(0, 1), RET, movz(0, 2), RET, movz(0, 3), RET, movz(0, 4), RET),
        ),
        image(
            paths[2][0],
            OBJC,
            [text_segment(OBJC, 8), segment("__OBJC_RO", OBJC + 0xC00, 0x100, OBJC - TEXT + 0xC00, 1)],
            objc_t,
            words(0xD61F0200, RET).ljust(0x400, b"\0") + STRINGS,
        ),
    ]
    data, slide = chained(
        {
            0: (bar, "auth"),
            8: (BAR_DATA, 0),
            FOO_DATA - DATA: (BAR_DATA, 0),
            table - DATA: (helper, "auth"),
            table - DATA + 8: (FOO + 0xC00, 0x80),
            table - DATA + 0x10: (BAR_DATA + 8, 0),
            table - DATA + 0x18: (foo, 0),
            CLASSES - DATA: (FOO_CLASS, 0),
            FOO_CLASS - DATA + 8: (BASE_CLASS, 0),
            FOO_CLASS - DATA + 32: (FOO_RO, 0),
            FOO_RO - DATA + 24: (NAMES + STRINGS.index(b"Foo"), 0),
            FOO_RO - DATA + 32: (FOO_METHODS, 0),
            CATEGORY - DATA: (NAMES + STRINGS.index(b"stop"), 0),
            CATEGORY - DATA + 8: (BASE_CLASS, 0),
            CATEGORY - DATA + 16: (MORE_METHODS, 0),
            CATEGORIES - DATA: (CATEGORY, 0),
            BAR_DATA - DATA + 8: (bar_local, 0),
        },
        {FOO_RO - DATA: words(0x80, 8, 16)},  # flags, and an instance from 8 to 16
    )
    # the .symbols file's: what each image calls its own
    local = bytearray(b"\0")
    own = [
        ("_helper", SECT, 1, helper),
        ("-[Foo run]", SECT, 1, run),
        ("-[Base(Rest) stop]", SECT, 1, stop),
        ("__OBJC_$_CATEGORY_Base_$_More", SECT, 7, CATEGORY),
    ]
    nl = nlists([*own, ("_bar_local", SECT, 1, bar_local)], local)
    entries = struct.pack("<QIIQII", FOO - BASE, 0, len(own), BAR - BASE, len(own), 1)
    info = struct.pack("<6I", 24, len(own) + 1, 24 + len(nl), len(local), 24 + len(nl) + len(local), 2)
    info += nl + bytes(local) + entries

    def uuid(suffix):
        return hashlib.sha256(b"gd " + suffix.encode()).digest()[:16]

    files = {
        ".01": header(uuid(".01"), [(TEXT, 4 * PAGE, 0, 0, 0, 0, 5)]) + b"".join(pages),
        ".02": header(uuid(".02"), [(STUBS, 2 * PAGE, 0, 0, 0, 8, 5)]) + stubs(),
        ".03.dylddata": header(uuid(".03.dylddata"), [(DATA, 2 * PAGE, PAGE, 3 * PAGE, len(slide), 4, 3)])
        + data
        + slide,
        ".04.dyldlinkedit": header(uuid(".04.dyldlinkedit"), [(LINK, PAGE, PAGE, 0, 0, 0, 1)])
        + link.data.ljust(PAGE, b"\0"),
        ".symbols": header(uuid(".symbols"), [], local=(PAGE, len(info))) + info,
    }
    files[".02"] = files[".02"].ljust(2 * PAGE, b"\0")
    starts = {".01": TEXT, ".02": STUBS, ".03.dylddata": DATA, ".04.dyldlinkedit": LINK}
    files[""] = header(
        uuid(""),
        [(BASE, PAGE, 0, 0, 0, 0, 5)],
        subcaches=[(uuid(s), at, s) for s, at in starts.items()],
        symbols=uuid(".symbols"),
        images=paths,
    )
    for suffix, d in files.items():
        with open(path + suffix, "wb") as f:
            f.write(d)


if __name__ == "__main__":
    build(sys.argv[1])
