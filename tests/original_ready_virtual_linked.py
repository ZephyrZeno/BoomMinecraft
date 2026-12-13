"""Verify retained invokevirtual routes through a real method directory and receiver rows."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-ready-virtual-linked.py'
spec = importlib.util.spec_from_file_location('ready_virtual', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Image:
    base = 0x140000000

    def __init__(self):
        self.buf = bytearray(1024)
        p = self.base
        struct.pack_into('<4I', self.buf, 128, 0x5443484D, 1, 128, 1)
        struct.pack_into('<Q', self.buf, 176, p + 512)
        struct.pack_into('<4I2Q', self.buf, 512, 7, 3, 1, 1, p + 40, 0)
        struct.pack_into('<4I2Q2I', self.buf, 640, 0x56445350, 1, 2, 0, p + 680, 0, 0, 0)
        struct.pack_into('<2IQ2IQ', self.buf, 680, 3, 0, p + 40, 5, 0, p + 80)
        struct.pack_into('<2Q', self.buf, 720, p + 888, p + 888)

    def virtual_section(self, rva, size):
        return dict(flags=0x60000000 if 0 < rva < 128 else 0x40000000)

    def at(self, rva, size):
        return self.buf[rva:rva + size]


class ReadyVirtual(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        label = self.label = 'boom_batch_call_3_23_182'
        self.symbols = {'boom_mhn_call_target_pool': 128, 'boom_m7': 40, 'boom_m7_body': 48,
                        'boom_m9': 80, label: 64, 'boom_t3': 888,
                        M.DISPATCH.TABLE + '4': 640, M.DISPATCH.CONSTRAINT + label: 720}
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                              row_bytes=32, rows=[[7, 3, 1, 1, 'boom_m7', None]])
        root = dict(ClassID=3, UID=7, name='value', descriptor='()I', access=1, Code_SHA256='target',
                    origin=dict(sha256='class'), already_selected_Code=False)
        call = dict(caller=6, PC=10, CP=23, label=label, Code_SHA256='caller')
        self.plan = dict(verified=True, incoming_invocations=[call], owner_id=3,
                         original_method_roots=[root], receiver_pruning=False, direct_call_substitution=False)
        site = dict(caller_class=3, opcode=182, resolved_method=7, constant=23, label=label,
                    class_sha256='class', descriptor='()I', diagnostic=False, caller_methods=[6, 8],
                    table=4, dispatch=dict(symbolic_owner=3, receiver_constraint=3, resolved_owner=3,
                                           interface=False))
        table = dict(id=4, resolved_method=7, array_target=None, array_error=0,
                     rows=[dict(receiver=3, target=7, error=0), dict(receiver=5, target=9, error=0)])
        caller = dict(class_id=3, source_sha256='class', code_sha256='caller')
        self.before = dict(selected_methods={'6': caller}, unprovided_diagnostic_symbols=['boom_m7'],
                           selected_dispatch_sites={label: site}, selected_dispatch_tables={'4': table})
        self.after = copy.deepcopy(self.before)
        self.after['selected_methods']['7'] = dict(class_id=3, name='value', descriptor='()I',
                                                   code_sha256='target', source_sha256='class')
        self.after['unprovided_diagnostic_symbols'] = []

    def verify(self):
        return M.verify(self.image, self.symbols, self.directory, self.before, self.after, self.plan)

    def test_preserves_overrides_and_unselected_callers(self):
        result = self.verify()
        self.assertEqual(result['dispatch'], dict(tables=1, sites=1, rows=2))
        self.assertEqual(result['entry']['entry_RVA'], 40)
        self.assertFalse(result['executed'])

    def test_rejects_changed_caller_code_and_target_identity(self):
        for uid in ('6', '7'):
            with self.subTest(uid=uid):
                old = self.after['selected_methods'][uid]
                self.after['selected_methods'][uid] = dict(old, code_sha256='changed')
                with self.assertRaises(ValueError):
                    self.verify()
                self.after['selected_methods'][uid] = old

    def test_rejects_pruned_rows_or_missing_selected_caller(self):
        table = self.after['selected_dispatch_tables']['4']
        row = table['rows'].pop()
        with self.assertRaises(ValueError):
            self.verify()
        table['rows'].append(row)
        for selection in (self.before, self.after):
            selection['selected_methods']['8'] = selection['selected_methods']['6']
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_diagnostic_entry_and_non_executable_body(self):
        self.after['unprovided_diagnostic_symbols'].append('boom_m7')
        with self.assertRaises(ValueError):
            self.verify()
        self.after['unprovided_diagnostic_symbols'].clear()
        self.symbols['boom_m7_body'] = 640
        with self.assertRaises(ValueError):
            self.verify()

    def test_rejects_modified_directory_target_override_or_constraint(self):
        for offset in (528, 688, 704, 720):
            with self.subTest(offset=offset):
                self.image.buf[offset] ^= 1
                with self.assertRaises(ValueError):
                    self.verify()
                self.image.buf[offset] ^= 1
