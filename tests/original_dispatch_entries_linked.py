"""Exercise original dispatch entries with ordinary and still-pending overrides."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'dispatch_entries', Path(__file__).resolve().parents[1] / 'scripts/original-dispatch-entries-linked.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class Image:
    base = 0x140000000

    def __init__(self):
        self.buf = bytearray(1024)
        self.frames = [(64, 80, 0)]
        self.code_flags = 0x60000020

    def at(self, offset, size):
        if not 0 <= offset <= len(self.buf) - size:
            raise ValueError('Read outside image')
        return self.buf[offset:offset+size]

    def virtual_section(self, rva, size):
        self.at(rva, size)
        return dict(flags=self.code_flags if rva < 240 else 0x40000040)


class Entries(unittest.TestCase):
    def setUp(self):
        self.image = Image()
        self.symbols = dict(boom_m7=32, boom_m7_body=64, boom_m8=96, boom_t3=768,
                            boom_mhn_call_target_pool=256, boom_diagnostic_pool=448,
                            boom_diagnostic_rows=480, boom_batch_vtable5=608,
                            boom_batch_vconstraints_method=720)
        self.model = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128,
                          row_bytes=32, rows=[[7, 3, 1, 1, 'boom_m7', None], [8, 4, 1, 0, None, None]])
        self.selected = {'7': dict(class_id=3, name='write', code_sha256='code', source_sha256='class')}
        self.stubs = {'8': dict(row=1, symbol='boom_m8')}
        self.table = dict(id=5, array_target=None, array_error=0,
                          rows=[dict(receiver=3, error=0, target=7), dict(receiver=4, error=0, target=8)])
        site = dict(label='method', table=5, dispatch=dict(symbolic_owner=3, receiver_constraint=3))
        self.plan = dict(tables={'5': self.table}, sites=dict(method=site), execution_inferred=False)
        b, base = self.image.buf, self.image.base
        struct.pack_into('<Bb', b, 32, 0xeb, 64-34)
        struct.pack_into('<3Bi3BiBi', b, 96, 0x48, 0x8d, 0x15, 480-103,
                         0x4c, 0x8d, 0x05, 448-110, 0xe9, 176-115)
        struct.pack_into('<4I', b, 256, 0x5443484D, 1, 128, 2)
        struct.pack_into('<Q', b, 304, base+384)
        struct.pack_into('<4I2Q', b, 384, 7, 3, 1, 1, base+32, 0)
        struct.pack_into('<4I2Q', b, 416, 8, 4, 1, 0, 0, 0)
        struct.pack_into('<4IQ2I', b, 448, 0x44535450, 1, 0, 1, base+480, 48, 32)
        struct.pack_into('<6I3Q', b, 480, 1, 1, 4, 8, 0, 0, base+560, 0, 0)
        b[560:568] = b'boom_m8\0'
        struct.pack_into('<4I2Q2I', b, 608, 0x56445350, 1, 2, 0, base+648, 0, 0, 0)
        struct.pack_into('<2IQ2IQ', b, 648, 3, 0, base+32, 4, 0, base+96)
        struct.pack_into('<2Q', b, 720, base+768, base+768)

    def verify(self):
        return D.verify(self.image, self.symbols, self.model, self.plan, self.selected, self.stubs)

    def mixed(self, retained=(), generated=False):
        return D.verify_mixed(self.image, self.symbols, self.model, self.plan,
                              {} if generated else self.selected,
                              {'7': dict(holder=3)} if generated else {}, self.stubs,
                              'boom_diagnostic_row1 DWORD 1,1,4,8,0,0\n',
                              retained_diagnostics=retained)

    def test_mixed_ready_generated_and_unbound_target(self):
        result = self.mixed(generated=True)
        self.assertEqual(result['targets'], 2)
        self.assertEqual(result['generated_overrides'], 1)
        self.assertEqual(result['ready_handle_entries'], 1)
        self.assertEqual(result['unbound_handle_entries'], [8])
        self.assertFalse(result['complete'])
        self.assertFalse(result['execution_inferred'])
        self.model['rows'][0][1] = 5
        struct.pack_into('<I', self.image.buf, 388, 5)
        with self.assertRaisesRegex(ValueError, 'generated receiver owner'):
            self.mixed(generated=True)

    def test_mixed_retained_handle_diagnostic_needs_explicit_parent_record(self):
        self.model['rows'][0][3:] = 2, None, 'boom_m7'
        struct.pack_into('<IQQ', self.image.buf, 396, 2, 0, self.image.base+32)
        with self.assertRaisesRegex(ValueError, 'readiness'):
            self.mixed()
        result = self.mixed([7])
        self.assertEqual(result['direct_entry_jumps'], 1)
        self.assertEqual(result['ready_handle_entries'], 0)
        self.assertEqual(result['retained_handle_diagnostics'], [7])
        for ids in ([7, 7], [True], [8]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                self.mixed(ids)
        self.image.buf[33] ^= 1
        with self.assertRaisesRegex(ValueError, 'method body'):
            self.mixed([7])

    def test_mixed_stub_may_be_diagnostic_but_cannot_be_ready(self):
        self.model['rows'][1][3:] = 2, None, 'boom_m8'
        struct.pack_into('<IQQ', self.image.buf, 428, 2, 0, self.image.base+96)
        self.assertEqual(self.mixed()['unbound_handle_entries'], [])
        self.model['rows'][1][3:] = 1, 'boom_m8', None
        with self.assertRaisesRegex(ValueError, 'linked directory'):
            self.mixed()
        struct.pack_into('<IQQ', self.image.buf, 428, 1, self.image.base+96, 0)
        with self.assertRaisesRegex(ValueError, 'stub marked ready'):
            self.mixed()

    def test_mixed_inventory_rejects_aliases_and_unrelated_methods(self):
        self.selected['8'] = dict(self.selected['7'])
        with self.assertRaisesRegex(ValueError, 'disjoint'):
            self.mixed()
        del self.selected['8']
        self.symbols['boom_m7_body'] = self.symbols['boom_m8']
        with self.assertRaisesRegex(ValueError, 'Aliased'):
            self.mixed()

    def test_mixed_inventory_checks_every_method_row(self):
        self.model['rows'][1] = self.model['rows'][0]
        with self.assertRaisesRegex(ValueError, 'Repeated'):
            self.mixed()
        self.model['rows'][1] = [9, 4, 1, 0, None, None]
        with self.assertRaisesRegex(ValueError, 'Missing dispatch target'):
            self.mixed()

    def test_pending_branch_is_not_a_callable_method(self):
        result = self.verify()
        self.assertFalse(result['complete'])
        self.assertFalse(result['execution_inferred'])
        self.assertEqual([r['UID'] for r in result['entries']], [7])
        self.assertEqual([r['UID'] for r in result['pending']], [8])

    def test_all_receivers_ready_and_near_jump(self):
        self.table['rows'][1]['target'] = 7
        self.stubs.clear()
        struct.pack_into('<Q', self.image.buf, 672, self.image.base+32)
        struct.pack_into('<Bi', self.image.buf, 32, 0xe9, 64-37)
        self.assertTrue(self.verify()['complete'])

    def test_array_fallback_is_part_of_target_inventory(self):
        self.table['rows'][1]['target'] = 7
        self.table['array_target'] = 8
        struct.pack_into('<Q', self.image.buf, 632, self.image.base+96)
        struct.pack_into('<Q', self.image.buf, 672, self.image.base+32)
        self.assertFalse(self.verify()['complete'])
        self.stubs.clear()
        with self.assertRaises(ValueError):
            self.verify()

    def test_ambiguous_or_missing_target_classification(self):
        for keys in [(), ('7', '8'), ('8', '10')]:
            self.stubs = {key: dict(row=1, symbol='boom_m'+key) for key in keys}
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                self.verify()

    def test_wrong_directory_body_receiver_or_stop(self):
        for offset in (32, 33, 96, 99, 103, 106, 110, 256, 400, 428, 432, 448, 460, 480,
                       484, 488, 492, 560, 656, 672, 720):
            with self.subTest(offset=offset):
                self.image.buf[offset] ^= 1
                with self.assertRaises(ValueError):
                    self.verify()
                self.image.buf[offset] ^= 1

    def test_monitor_wrapper_requires_all_calls_and_error_paths(self):
        # Context32 instance envelope with distinct local targets for each call.
        self.symbols.update(boom_m7_body=180, boom_heap_ptr=800, boom_monitor_enter=192,
                            boom_monitor_exit=200, boom_exception_materialize=208)
        b = self.image.buf
        b[32:167] = bytes.fromhex(
            '4883ec5848894c24304889542438488b024889442440488b0de3020000488bd04c8b442430'
            'e87600000085c07535488b4c2430488b542438e8570000004889442448488b0db7020000'
            '488b5424404c8b442430e85000000085c07507488b442448eb1f488b4c24308339107413'
            'c7410400000000c7410807000000e83000000033c04883c458c3')
        frames = {32, 180}
        self.assertEqual(D.instance_entry(self.image, self.symbols, 7, 33, frames), 'synchronized')
        for offset in (16, 25, 38, 45, 57, 69, 84, 91, 98, 107, 119, 124, 134):
            with self.subTest(offset=offset):
                b[32 + offset] ^= 1
                with self.assertRaises(ValueError):
                    D.instance_entry(self.image, self.symbols, 7, 33, frames)
                b[32 + offset] ^= 1
        for flags, available in [(1, frames), (41, frames), (33, {180}), (33, {32})]:
            with self.subTest(flags=flags, frames=available), self.assertRaises(ValueError):
                D.instance_entry(self.image, self.symbols, 7, flags, available)

    def test_synchronized_flag_cannot_use_a_direct_jump(self):
        self.model['rows'][0][2] = 33
        struct.pack_into('<I', self.image.buf, 392, 33)
        with self.assertRaises(ValueError):
            self.verify()

    def test_additional_stop_category_requires_matching_assembly(self):
        source = 'boom_diagnostic_row1 DWORD 1,2,4,8,0,0\r\n'
        struct.pack_into('<I', self.image.buf, 484, 2)
        with self.assertRaises(ValueError):
            self.verify()
        args = self.image, self.symbols, self.model, self.plan, self.selected, self.stubs
        self.assertFalse(D.verify(*args, diagnostic_source=source)['complete'])
        for bad in ('', source * 2, source.replace('1,2', '1,1'), source.replace('2,4', '2,5'),
                    source.replace('4,8', '4,9'), source.replace('1,2', '2,2'),
                    source.replace('1,2', '1,3')):
            with self.subTest(source=bad), self.assertRaises(ValueError):
                D.verify(*args, diagnostic_source=bad)

    def test_no_writable_code_or_missing_body(self):
        self.image.code_flags |= 0x80000000
        with self.assertRaises(ValueError):
            self.verify()
        self.image.code_flags = 0x60000020
        self.image.frames.clear()
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == '__main__':
    unittest.main()
