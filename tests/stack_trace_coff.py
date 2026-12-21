"""Pre-link checks of readonly frame payloads and ordered ADDR64 references."""
from struct import pack, pack_into
import unittest

from management_library import load


M = load('stack-trace-coff')


def method(uid, name='map', filename='Test.java'):
    return dict(uid=uid, class_id=12, flags=1, code_length=5, method_name=name, file_name=filename,
                lines=[dict(pc=0, line=21), dict(pc=3, line=22)])


class Object:
    def __init__(self, records):
        self.public = {M.POOL: (M.POOL, 0, 3, 0, 2)}
        self.refs = []
        self.data = bytearray(96 + 64 * len(records))
        pack_into('<4I', self.data, 0, 0x50455453, 1, len(records), 128)
        services = ['boom_heap_ptr', 'boom_trace_pool', 'boom_java_class_pool', 'boom_runtime_type_map',
                    'boom_java_platform_properties_pool', 'ste_methods', 'boom_layout4', 'boom_t6']
        for i, name in enumerate(services):
            self.add(16 + 8 * i, name, 96 if i == 5 else None)
        for i, record in enumerate(records):
            at = 96 + i * 64
            name = record['method_name'].encode('utf-16le')
            source = (record['file_name'] or '').encode('utf-16le')
            lines = record['lines']
            pack_into('<4I4Q4I', self.data, at, record['uid'], record['class_id'], record['flags'],
                      record['code_length'], 0, 0, 0, 0, len(name) // 2, len(source) // 2, len(lines), 0)
            self.add(at + 16, 'boom_trace_method' + str(record['uid']))
            self.add(at + 24, f'name{i}', len(self.data))
            self.data.extend(name)
            if lines:
                self.data.extend(bytes(-len(self.data) % 4))
                self.add(at + 32, f'lines{i}', len(self.data))
                for line in lines:
                    self.data.extend(pack('<II', line['pc'], line['line']))
            if record['file_name'] is not None:
                self.add(at + 40, f'file{i}', len(self.data))
                self.data.extend(source or b'\0\0')
        self.sections = {3: dict(id=3, flags=0x40000040, name='.rdata', size=len(self.data))}

    def add(self, at, name, offset=None):
        symbol = (name, 0, 0, 0, 2) if offset is None else (name, offset, 3, 0, 3)
        self.refs.append((at, 1, 8, symbol))

    def bytes(self, section, at, size):
        return bytes(self.data[at:at + size])

    def relocations(self, section):
        return iter(self.refs)


class StackTraceCoffTests(unittest.TestCase):
    def setUp(self):
        self.old = [method(2), method(19)]
        self.added = [method(13, 'open\U0001f680', ''), dict(method(24, 'compare', None), lines=[], flags=21)]
        self.records = [self.old[0], self.added[0], self.old[1], self.added[1]]
        self.previous = Object(self.old)
        self.new = Object(self.records)

    def reject(self, candidate=None):
        self.assertRaises(ValueError, M.verify, self.previous, candidate or self.new, self.added)

    def test_mixed_insertions_and_utf16(self):
        self.assertEqual(M.verify(self.previous, self.new, self.added[::-1]),
                         dict(verified=True, retained=2, added=2, total=4))

    def test_retained_name_and_file_content(self):
        for i in (9, 11):
            obj = Object(self.records)
            obj.data[obj.refs[i][3][1]] ^= 1
            self.reject(obj)

    def test_missing_extra_and_duplicate_relocations(self):
        self.new.refs.insert(10, self.new.refs[9])
        self.reject()
        self.new.refs.pop(10)
        self.new.add(len(self.new.data) - 8, 'tail')
        self.reject()
        self.new.refs.pop()
        self.new.refs.pop()
        self.reject()

    def test_wrong_width_slot_and_trace_swap(self):
        for ref in [(112, 2, 4, self.new.refs[8][3]), (113, 1, 8, self.new.refs[8][3]),
                    (112, 1, 8, self.new.refs[12][3])]:
            obj = Object(self.records)
            obj.refs[8] = ref
            self.reject(obj)

    def test_out_of_range_local_or_nonzero_addend(self):
        for offset in (96, len(self.new.data), len(self.new.data) - 1):
            obj = Object(self.records)
            obj.refs[9] = (120, 1, 8, ('name', offset, 3, 0, 3))
            self.reject(obj)
        self.new.data[112] = 8
        self.reject()

    def test_unexpected_owner_and_layout(self):
        self.new.sections[3]['flags'] |= 0x80000000
        self.reject()
        self.new = Object(self.records)
        self.new.refs[6] = (64, 1, 8, ('boom_layout8', 0, 0, 0, 2))
        self.reject()

    def test_bad_metadata_or_payload(self):
        for attrs in [dict(method_name='open'), dict(file_name=None), dict(flags=2),
                      dict(lines=[dict(pc=5, line=12)]), dict(lines=[dict(pc=3, line=40)])]:
            with self.subTest(attrs=attrs):
                self.assertRaises(ValueError, M.verify, self.previous, self.new,
                                  [dict(self.added[0], **attrs), self.added[1]])

    def test_incomplete_duplicate_and_unsorted(self):
        self.assertRaises(ValueError, M.verify, self.previous, self.new, self.added[:1])
        self.assertRaises(ValueError, M.verify, self.previous, self.new, self.added[:1] * 2)
        self.reject(Object(self.records[::-1]))
        self.reject(Object(self.records[:-1] + self.records[:1]))
