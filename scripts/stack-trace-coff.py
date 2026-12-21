"""Check a mixed StackTraceElement ROM replacement in two unlinked ML64 objects.

This owner's readonly section is a single directory followed by its payloads.
Read its ordered AMD64 relocations once, without building a map of all pointers.
The old object's rows can move when original methods fill holes in UID order.
"""
import re
from struct import Struct, pack


POOL = 'boom_stack_trace_elements_pool'
HEADER = Struct('<4I10Q')
ROW = Struct('<4I4Q4I')
SERVICES = ('boom_heap_ptr', 'boom_trace_pool', 'boom_java_class_pool',
            'boom_runtime_type_map', 'boom_java_platform_properties_pool')


def require(ok, message):
    if not ok:
        raise ValueError(message)


class _Directory:
    def __init__(self, coff):
        pool = coff.public.get(POOL)
        require(pool and pool[:2] == (POOL, 0) and pool[3:] == (0, 2),
                'Expected standalone stack trace pool')
        section = coff.sections[pool[2]]
        require(section['name'] == '.rdata' and section['flags'] & 0xe0000040 == 0x40000040
                and section['size'] >= HEADER.size, 'Expected immutable stack trace data')
        self.sid = section['id']
        self.data = coff.bytes(section, 0, section['size'])
        require(len(self.data) == section['size'], 'Truncated stack trace section')
        header = HEADER.unpack_from(self.data)
        self.count = header[2]
        self.payload = HEADER.size + self.count * ROW.size
        require(header[:2] == (0x50455453, 1) and header[3] == 128 and not any(header[4:])
                and 0 < self.count <= 1048576 and self.payload <= len(self.data),
                'Invalid stack trace header or pointer addend')
        self.refs = iter(coff.relocations(section))
        self.next_ref = next(self.refs, None)
        for i, name in enumerate(SERVICES):
            require(self.external(16 + 8 * i) == name, 'Wrong stack trace service')
        require(self.pointer(56) == ('ste_methods', HEADER.size, self.sid, 0, 3),
                'Detached stack trace directory')
        self.types = (self.external(64), self.external(72))
        require(re.fullmatch(r'boom_layout\d+', self.types[0]) and re.fullmatch(r'boom_t\d+', self.types[1]),
                'Invalid stack trace layout or class')

    def pointer(self, offset):
        require(self.next_ref and self.next_ref[:3] == (offset, 1, 8),
                'Missing, duplicate or misdirected AMD64 ADDR64 relocation')
        symbol = self.next_ref[3]
        self.next_ref = next(self.refs, None)
        return symbol

    def external(self, offset):
        symbol = self.pointer(offset)
        require(symbol[1:] == (0, 0, 0, 2), 'Expected an external stack trace dependency')
        return symbol[0]

    def local(self, offset, size, alignment):
        symbol = self.pointer(offset)
        at = symbol[1]
        require(symbol[2:] == (self.sid, 0, 3) and at % alignment == 0
                and self.payload <= at and at + size <= len(self.data),
                'Invalid stack trace payload range or storage')
        return self.data[at:at + size]

    def rows(self):
        last = -1
        for at in range(HEADER.size, self.payload, ROW.size):
            row = ROW.unpack_from(self.data, at)
            uid, _, _, length = row[:4]
            names, files, lines, reserved = row[8:]
            require(uid > last and not any(row[4:8]) and 0 < names <= 65535 and files <= 65535
                    and lines <= length <= 65535 and reserved == 0, 'Invalid stack trace row or UID order')
            last = uid
            require(self.external(at + 16) == f'boom_trace_method{uid}', 'Wrong trace method relocation')
            name = self.local(at + 24, names * 2, 2)
            table = self.local(at + 32, lines * 8, 4) if lines else b''
            # An empty but present SourceFile uses one zero WORD and its own relocation.
            present = files or (self.next_ref and self.next_ref[0] == at + 40)
            source = self.local(at + 40, max(files, 1) * 2, 2) if present else None
            require(files or source in (None, b'\0\0'), 'Invalid empty source file')
            yield row, name, source, table
        require(self.next_ref is None, 'Unconsumed stack trace relocation')


def _expected(record):
    def encode(s):
        return s.encode('utf-16le', 'surrogatepass')

    name = encode(record['method_name'])
    source = None if record['file_name'] is None else encode(record['file_name'])
    uid, cid, flags, length = (record[key] for key in ('uid', 'class_id', 'flags', 'code_length'))
    require(0 < length <= 65535, 'Expected a method with Code')
    last = -1
    table = bytearray()
    for line in record['lines']:
        require(last < line['pc'] < length and 0 <= line['line'] <= 65535, 'Invalid Java line table')
        last = line['pc']
        table.extend(pack('<II', last, line['line']))
    return ((uid, cid, flags, length, 0, 0, 0, 0, len(name) // 2, len(source or b'') // 2,
             len(record['lines']), 0), name, b'\0\0' if source == b'' else source, bytes(table))


def verify(previous, candidate, records):
    """Require the exact frame delta, including the data behind every retained pointer."""
    old, new = _Directory(previous), _Directory(candidate)
    by_uid = {record['uid']: record for record in records}
    require(old.types == new.types and by_uid and len(records) == len(by_uid) == new.count - old.count,
            'Unexpected stack trace types, duplicate IDs or incomplete batch')
    retained = old.rows()
    for row in new.rows():
        item = by_uid.pop(row[0][0], None)
        if item is None:
            require(next(retained, None) == row, 'Changed retained stack trace frame')
        else:
            require(row == _expected(item), 'Stack trace frame differs from method source')
    require(next(retained, None) is None and not by_uid, 'Missing retained or selected method')
    return dict(verified=True, retained=old.count, added=len(records), total=new.count)
