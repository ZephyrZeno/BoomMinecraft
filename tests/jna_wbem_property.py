"""Property binding checks and invariant tests for the assembly report."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_wbem_property', Path(__file__).resolve().parents[1] / 'scripts/jna-wbem-property.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


class PropertyTests(unittest.TestCase):
    def setUp(self):
        self.com = dict(initialized=1, closed=1, owner=31, drain_thread=31)
        self.rows = dict(readbacks=1, thread=31, drain_thread=31)
        self.reader = dict(get_slots=1, thread=31)
        self.words = [0x47574e4a, 1, 128, 4, 1, 1, 0, 0, 1, 1, 0, 1, 0, 1, 31, 31,
                      0, 1, 3, 3, 0, 0, 1, 1, 1, 1, 1, 0, 8, 8, 0, 0]

    def read(self):
        return S.decode(struct.pack('<32I', *self.words), self.com, self.rows, self.reader)

    def test_bstr(self):
        val = self.read()
        self.assertEqual((val['vartype'], val['cimtype'], val['cleared']), (8, 8, 1))

    def test_bad_abi_or_ownership(self):
        for i in [*range(16), *range(17, 28), 31]:
            with self.subTest(index=i), self.assertRaises(ValueError):
                self.words[i] += 1 if i != 31 else 2
                try:
                    self.read()
                finally:
                    self.words[i] -= 1 if i != 31 else 2

    def test_failed_hresult(self):
        for i in (9, 11, 13, 15, 17, 28, 29):
            self.words[i] = 0
        self.words[16] = 0x80041001
        self.words[10] = self.words[31] = 1
        self.assertEqual(self.read()['failed'], 1)
        self.words[16] = 0
        with self.assertRaises(ValueError):
            self.read()

    def test_no_request(self):
        self.words[4:] = [0] * 28
        self.assertFalse(self.read()['calls'])
        self.words[16] = 1
        with self.assertRaises(ValueError):
            self.read()

    def test_clear_error(self):
        self.words[30] = 0x8002000D
        with self.assertRaises(ValueError):
            self.read()

    def test_wrong_apartment(self):
        for source in [self.com, self.reader, self.rows]:
            for field in source:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    source[field] ^= 1
                    try:
                        self.read()
                    finally:
                        source[field] ^= 1

    @staticmethod
    def layouts():
        classes = {}
        for name, (cid, offsets) in S.LAYOUTS.items():
            key = 'com/sun/jna/' + name
            fields = [dict(member=dict(name=n, owner=26965 if n == 'peer' else 26938, descriptor='J'),
                           reference=False, storage_bytes=8, offset=pos) for n, pos in offsets.items()]
            layout = dict(class_id=cid, source_sha256=key, candidate=dict(fields=fields))
            cls = dict(id=cid, name=key, origin=dict(loader='vanilla-application', sha256=key))
            classes[key] = dict(layout=layout, cls=cls)
        return classes

    def test_layouts(self):
        checks = S.check_layouts(self.layouts())
        self.assertEqual(checks['NativeString$StringMemory']['offsets'], dict(peer=16, size=24))
        self.assertEqual(checks['Structure$AutoAllocated']['offsets'], dict(peer=8, size=16))

    def test_inherited_slot_shift(self):
        classes = self.layouts()
        fields = classes['com/sun/jna/NativeString$StringMemory']['layout']['candidate']['fields']
        fields[0]['offset'] = 8
        with self.assertRaises(ValueError):
            S.check_layouts(classes)

    def test_wrong_definition(self):
        classes = self.layouts()
        classes['com/sun/jna/Structure$AutoAllocated']['cls']['origin']['loader'] = 'other'
        with self.assertRaises(ValueError):
            S.check_layouts(classes)

    def projection(self, width=128):
        proof = dict(verified=True, executed=False, contract=dict(count=6, slot=4, offset=32),
                     layouts=S.check_layouts(self.layouts()))
        shared = ('jwn_query:\n cmp DWORD PTR [rsi-20],6\n jne jqx_connect\n lock dec jwc_requests\n'
                  ' mov rcx,rbx\n mov rdx,rsi\n mov r8,rdi\n call boom_jna_wbem_query\n jmp jwc_return\n'
                  ' mov jwn_drain_thread,eax\njwn_pop:\n' + S.R.KERNEL.read_text('utf8') + 'END\n')
        entry = (' lea rcx,jwn_report_name\n mov DWORD PTR [rsp+40],128\n'
                 ' lea rdx,boom_jna_wbem_next_report\n mov r8d,128\n call WriteFile\n'
                 f' cmp DWORD PTR [boom_vm_entry_written],{width}\n call CloseHandle\n'
                 ' lea rcx,jrl_report_name\nEND\n')
        return S.project(shared, entry, proof)

    def test_six_argument_split(self):
        shared, _ = self.projection()
        self.assertIn('cmp QWORD PTR [rsi+40],0\n jne jwg_query', shared)
        self.assertLess(shared.index('call ' + S.SERVICE), shared.index('call boom_jna_wbem_query'))
        self.assertIn('call ' + S.DRAIN + '\njwn_pop:', shared)

    def test_report_size_is_not_a_file_attribute(self):
        _, entry = self.projection()
        self.assertEqual(entry.count(' call WriteFile\n'), 2)
        with self.assertRaises(ValueError):
            self.projection(64)
