"""Portable checks for the original JNA scalar getter bindings."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location('scalar_load', Path(__file__).resolve().parents[1] /
                                              'scripts/jna-scalar-load.py')
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)


class MemoryMethod:
    def __init__(self, name, letter, width, ret):
        self.methods = [dict(name=name, descriptor=f'(J){letter}', access=1)]
        self.data = b'\x2a\x1f' + width + bytes.fromhex('b6 00 01 2a 1f b7 00 02') + bytes([ret])
        self.members = {1: dict(owner=F.MEMORY, name='boundsCheck', descriptor='(JJ)V'),
                        2: dict(owner=F.STORE.POINTER, name=name, descriptor=f'(J){letter}'),
                        3: dict(owner=F.J.OWNER, name='WCHAR_SIZE', descriptor='I')}
        self.cp = {4: (5, struct.pack('>Q', 4))}
        self.calls = [dict(caller=9, PC=2+len(width), opcode=182, constant=1, kind='virtual-dispatch',
                           member=dict(self.members[1], interface=False)),
                      dict(caller=9, PC=7+len(width), opcode=183, constant=2, kind='original-code',
                           direct_superclass=21, defining_class=21, target=12, member=dict(self.members[2], interface=False))]

    def member(self, index):
        return self.members[index]

    def code(self, method):
        return dict(bytes=self.data)

    def check(self, size):
        m = self.methods[0]
        root = dict(UID=9, ClassID=10, name=m['name'], descriptor=m['descriptor'], Code_SHA256=sha256(self.data).hexdigest())
        return F._memory_wrapper(self, dict(id=10, method_ids=[9]), dict(m, width=size),
                                 dict(edge=dict(caller=12), class_id=21),
                                 dict(original_method_roots=[root], calls=self.calls))


class ScalarReads(unittest.TestCase):
    def test_return_instructions_and_arguments(self):
        for letter, op in zip('BSCIJFD', [0xac]*4 + [0xad, 0xae, 0xaf], strict=True):
            self.assertEqual(F.STORE._descriptors(letter, True),
                             (f'(Lcom/sun/jna/Pointer;JJ){letter}', f'(J){letter}', op))
            self.assertEqual(F.STORE._descriptors(letter, False),
                             (f'(Lcom/sun/jna/Pointer;JJ{letter})V', f'(J{letter})V', 0xb1))

    def test_long_width_checked_before_super(self):
        m = MemoryMethod('getFloat', 'F', bytes.fromhex('14 00 04'), 0xae)
        self.assertEqual(m.check(4)['bounds_PC'], 5)
        with self.assertRaises(ValueError):
            m.check(8)
        m.cp[4] = (6, struct.pack('>Q', 4))
        with self.assertRaises(ValueError):
            m.check(4)

    def test_wchar_size_must_be_from_native(self):
        m = MemoryMethod('getChar', 'C', bytes.fromhex('b2 00 03 85'), 0xac)
        self.assertEqual(m.check(2)['call_PC'], 11)
        m.members[3]['owner'] = F.MEMORY
        with self.assertRaises(ValueError):
            m.check(2)

    def test_byte_requires_one_byte(self):
        for width in (b'\x09', b'\x0b'):
            with self.subTest(width=width), self.assertRaises(ValueError):
                MemoryMethod('getByte', 'B', width, 0xac).check(1)

    def test_changed_return_or_member_rejected(self):
        with self.assertRaises(ValueError):
            MemoryMethod('getByte', 'B', b'\x0a', 0xad).check(1)
        m = MemoryMethod('getByte', 'B', b'\x0a', 0xac)
        m.members[2]['name'] = 'getChar'
        with self.assertRaises(ValueError):
            m.check(1)

    def test_missing_bounds_check_or_wrong_superclass_rejected(self):
        m = MemoryMethod('getByte', 'B', b'\x0a', 0xac)
        m.calls[1]['direct_superclass'] = 11
        with self.assertRaises(ValueError):
            m.check(1)
        m.calls.pop(0)
        with self.assertRaises(ValueError):
            m.check(1)

    def test_report_counter_order_and_rejections(self):
        data = struct.pack('<16I', 0x4c534e4a, 1, 64, 7, *range(1, 9), 0, 0, 0, 0)
        self.assertEqual(F.decode(data), dict(completed=dict(getByte=1, getShort=2, getChar=3, getInt=4,
                                                             getLong=5, getFloat=6, getDouble=7), rejected=8))
        for damaged in (data[:-1], b'X'+data[1:], data[:-1]+b'X'):
            with self.assertRaises(ValueError):
                F.decode(damaged)

    def test_shutdown_appends_independent_counter_report(self):
        template = (' lea rcx,jii_report_name\n lea rdx,boom_jna_invoke_int_report\n mov r8d,96\n'
                    ' call WriteFile\n cmp eax,96\n call boom_main_jimage_write_report\nEND\n')
        text = F.project_entry(template)
        self.assertEqual(text.count(' call WriteFile\n'), 2)
        self.assertIn(' lea rdx,boom_jna_scalar_load_report\n mov r8d,64\n', text)
        self.assertIn(' lea rdx,boom_jna_invoke_int_report\n mov r8d,96\n', text)
        with self.assertRaises(ValueError):
            F.project_entry(text)
