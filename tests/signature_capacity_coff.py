"""Exercise normal type growth across signature consumers and pool objects."""
from struct import pack, pack_into
import unittest

from management_library import load


C = load('signature-capacity-coff')
OLD = bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 1, 1])
NEW = OLD + b'\1\1'
DOMAINS = dict(old_sorts=OLD, sorts=NEW)


def signature(sorts, abi):
    count = 1 if abi == 1 else 0
    return (pack('<8I2Q2IQ', 0x4e475342, abi, 64, 64 + count * 4,
                 2 if count else 6, count, count, 0, 123, 321, len(sorts), 1, 0)
            + (pack('<I', 10) if count else b''))


class Object:
    def __init__(self, kind, sorts):
        self.symbols = {}
        self.public = {}
        self.refs = []
        self.records = {}
        if kind in C.POOLS:
            name, magic, version, size, offsets = C.POOLS[kind]
            self.data = bytearray(size)
            pack_into('<4sII', self.data, 0, magic, version, size)
            for offset in offsets:
                pack_into('<I', self.data, offset, len(sorts))
            self.public[name] = self.symbols[0] = (name, 0, 2, 0, 2)
            if kind == 'BSPC':
                table = ('boom_mhn_basic_signature_type_sorts', 128, 2, 0, 3)
                self.symbols[1] = table
                self.refs.append((32, 1, 8, table))
                self.data.extend(sorts)
        else:
            self.data = bytearray(32)
            for i in range(2):
                name = f'key_{i}'
                raw = signature(sorts, int(kind[-1]))
                self.symbols[i] = (name, len(self.data), 2, 0, 3)
                self.records[name] = raw
                self.data.extend(raw.ljust(72, b'\0'))
                self.refs.append((8 * i, 1, 8, self.symbols[i]))
        self.code = bytearray(b'\x90\xc3')
        self.sections = {
            1: dict(id=1, name='.text$mn', size=2, start=32, nrel=0, flags=0x60500020),
            2: dict(id=2, name='.rdata', size=len(self.data), start=64,
                    nrel=len(self.refs), flags=0x40500040),
            3: dict(id=3, name='.bss', size=128, start=0, nrel=0, flags=0xc0500080),
        }

    def bytes(self, section, start, length):
        return (self.data if section['id'] == 2 else self.code)[start:start + length]

    def relocations(self, section):
        return iter(self.refs if section['id'] == 2 else [])


class SignatureCapacityTests(unittest.TestCase):
    def setUp(self):
        self.left = Object('ABI1', OLD)
        self.right = Object('ABI1', NEW)

    def check(self):
        return C.verify(self.left, self.right, 'ABI1', records=self.left.records, **DOMAINS)

    def test_pool_offsets(self):
        for kind, count in (('GET', 1), ('SET', 1), ('HCD', 1), ('BSPC', 2)):
            summary = C.verify(Object(kind, OLD), Object(kind, NEW), kind, **DOMAINS)
            self.assertEqual(summary['capacity_fields'], count)
            self.assertEqual(summary['appended_bytes'], 2 if kind == 'BSPC' else 0)

    def test_both_signature_abis_with_equal_shapes_at_distinct_labels(self):
        for kind in ('ABI1', 'ABI2'):
            left, right = Object(kind, OLD), Object(kind, NEW)
            result = C.verify(left, right, kind, records=left.records, **DOMAINS)
            self.assertEqual(result, dict(capacity_fields=2, appended_bytes=0, records=2, relocations=2))

    def test_reject_old_capacity_in_one_record(self):
        pack_into('<I', self.right.data, 32 + 72 + 48, len(OLD))
        self.assertRaises(ValueError, self.check)

    def test_reject_missing_key(self):
        del self.left.records['key_0']
        self.assertRaises(ValueError, self.check)

    def test_reject_alias_even_for_identical_bytes(self):
        for obj in (self.left, self.right):
            obj.symbols[1] = ('key_1', 32, 2, 0, 3)
        self.assertRaises(ValueError, self.check)

    def test_reject_wrong_abi_or_descriptor(self):
        self.assertRaises(ValueError, C.verify, self.left, self.right, 'ABI2',
                          records=self.left.records, **DOMAINS)
        self.left.records['key_1'] = signature(OLD, 2)
        self.assertRaises(ValueError, self.check)

    def test_reject_modified_return_or_argument(self):
        for pos in (28, 64):
            self.right.data[32 + pos] ^= 1
            self.assertRaises(ValueError, self.check)
            self.right.data[32 + pos] ^= 1

    def test_reject_wrong_symbol_for_same_shape(self):
        self.right.refs[0] = (0, 1, 8, self.right.symbols[1])
        self.assertRaises(ValueError, self.check)

    def test_reject_relocation_over_signature_even_if_retained(self):
        for pos in (32 + 48, 32 + 16):
            for obj in (self.left, self.right):
                obj.refs[0] = (pos, 1, 8, obj.symbols[0])
            self.assertRaises(ValueError, self.check)

    def test_reject_growth_with_old_type_change_or_new_primitive(self):
        for sorts in (OLD, b'\0' + NEW[1:], OLD + b'\x08'):
            self.assertRaises(ValueError, C.verify, self.left, self.right, 'ABI1',
                              records=self.left.records, old_sorts=OLD, sorts=sorts)

    def test_reject_inconsistent_pool_length_or_wrong_tail(self):
        for pos in (12, 40, 128, -1):
            left, right = Object('BSPC', OLD), Object('BSPC', NEW)
            right.data[pos] ^= 1
            self.assertRaises(ValueError, C.verify, left, right, 'BSPC', **DOMAINS)

    def test_reject_retained_invalid_sort_pointer(self):
        left, right = Object('BSPC', OLD), Object('BSPC', NEW)
        for obj in (left, right):
            obj.refs[0] = (24, *obj.refs[0][1:])
        self.assertRaises(ValueError, C.verify, left, right, 'BSPC', **DOMAINS)

    def test_reject_changed_code_or_zero_initialized_storage(self):
        self.right.code[0] ^= 1
        self.assertRaises(ValueError, self.check)
        self.right.code[0] ^= 1
        self.right.sections[3]['size'] += 8
        self.assertRaises(ValueError, self.check)

    def test_reject_writable_or_truncated_table(self):
        self.right.sections[2]['flags'] |= 0x80000000
        self.assertRaises(ValueError, self.check)
        self.right.sections[2]['flags'] &= 0x7fffffff
        self.right.data.pop()
        self.assertRaises(ValueError, self.check)
