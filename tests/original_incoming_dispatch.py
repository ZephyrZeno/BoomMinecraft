"""Changed method entries must also be reachable through their original virtual calls."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest

import original_mixed_dispatch_source as fixtures


spec = importlib.util.spec_from_file_location(
    'incoming_dispatch', Path(__file__).resolve().parents[1] / 'scripts/original-incoming-dispatch.py')
D = importlib.util.module_from_spec(spec)
spec.loader.exec_module(D)


class IncomingTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.MixedDispatch()
        fixture.setUp()
        self.image, self.symbols = fixture.image, fixture.symbols
        self.image.virtual_section = lambda rva, size: dict(flags=0x60000000 if 600 <= rva < 700 else 0x40000000)
        for table in fixture.tables.values():
            table.update(diagnostic=None, resolved_method=51, interface=True)
        for site in fixture.sites.values():
            site.update(caller_methods=[10, 11], caller_class=2, class_sha256='source', diagnostic=None,
                        resolved_method=51, opcode=185, descriptor='()Z')
            site['dispatch']['interface'] = True
        methods = {str(i): dict(class_id=2, name='accept', descriptor='()Z', source_sha256='source',
                                code_sha256='body') for i in (10, 11, 31, 32, 33)}
        self.selection = dict(selected_methods=methods, selected_dispatch_sites=fixture.sites,
                              selected_dispatch_tables=fixture.tables)
        self.symbols['boom_mhn_call_target_pool'] = 320
        struct.pack_into('<4I', self.image.memory, 320, 0x5443484D, 1, 128, 1)
        struct.pack_into('<Q', self.image.memory, 368, self.image.base + 480)
        struct.pack_into('<4I2Q', self.image.memory, 480, 31, 2, 1, 1, self.image.base + 600, 0)
        self.directory = dict(schema='mhn_raw_Java_call_target_source_v1', ABI=1, pool_bytes=128, row_bytes=32,
                              rows=[[31, 2, 1, 1, 'boom_m31', None]])

    def verify(self):
        return D.verify(self.image, self.symbols, self.selection, self.directory, [31])

    def test_two_shared_call_sites_and_inherited_receiver(self):
        original = deepcopy(self.selection)
        result = self.verify()
        self.assertEqual(result['dispatch'], dict(tables=1, sites=2, rows=2))
        self.assertEqual(result['targets'], [dict(table=1, receiver=24, target=31)])
        self.assertEqual(result['callers'], {'a': [10, 11], 'c': [10, 11]})
        self.assertEqual(result['entries'][0]['entry_RVA'], 600)
        self.assertEqual(original, self.selection)

    def test_array_fallback_and_direct_only(self):
        tables, sites, hits = D.collect(self.selection, [33])
        self.assertEqual((list(tables), list(sites)), (['2'], ['b']))
        self.assertEqual(hits, [dict(table=2, receiver=None, target=33)])
        self.assertEqual(D.collect(self.selection, [10]), ({}, {}, []))

    def test_dispatch_and_directory_must_both_reference_the_ready_entry(self):
        for byte in (112, 496, 256, 288):
            self.image.memory[byte] ^= 1
            with self.subTest(byte=byte), self.assertRaises(ValueError):
                self.verify()
            self.image.memory[byte] ^= 1

    def test_caller_class_method_and_descriptor_must_match(self):
        for key, value in [('resolved_method', 52), ('descriptor', '()V'), ('opcode', 182),
                           ('class_sha256', 'changed'), ('caller_class', 5), ('caller_methods', [10, 89])]:
            wrong = deepcopy(self.selection)
            wrong['selected_dispatch_sites']['c'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                D.collect(wrong, [31])

    def test_orphan_table_or_error_target(self):
        self.selection['selected_dispatch_tables']['1']['rows'][0]['error'] = 7
        with self.assertRaises(ValueError):
            self.verify()
        self.selection['selected_dispatch_tables']['1']['rows'][0]['error'] = 0
        self.selection['selected_dispatch_sites'].clear()
        with self.assertRaises(ValueError):
            self.verify()

    def test_distinct_selected_ids_required(self):
        for ids in ([], [True], [31, 31], [31, 345]):
            with self.subTest(ids=ids), self.assertRaises(ValueError):
                D.collect(self.selection, ids)


if __name__ == '__main__':
    unittest.main()
