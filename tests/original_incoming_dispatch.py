"""Changed method entries must also be reachable through their original virtual calls."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile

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


class SharedCallers(unittest.TestCase):
    def setUp(self):
        host = ClassFile('Host', 0, [(10, 'first', '(LApi;)V', 9, '2a b900080100 b1'),
                                     (11, 'second', '(LApi;)V', 9, '2a b900080100 2a b900080100 b1')])
        api = ClassFile('Api', 1, [(20, 'use', '()V', 1025, None)])
        impl = ClassFile('Impl', 2, [(30, 'use', '()V', 1, 'b1')])
        host.refs[8] = dict(owner='Api', name='use', descriptor='()V', interface=True)
        self.classes = [c.cls for c in (host, api, impl)]
        self.host = host
        self.label = 'boom_batch_call_0_8_185'
        self.site = dict(label=self.label, table=3, opcode=185, constant=8, descriptor='()V',
                         caller_methods=[10, 11], diagnostic=None, resolved_method=20,
                         dispatch=dict(interface=True, symbolic_owner=1), caller_class=0,
                         class_sha256=host.cls['origin']['sha256'])
        self.table = dict(id=3, diagnostic=None, resolved_method=20, interface=True, array_target=None,
                          rows=[dict(receiver=2, target=30, error=0)])
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={'11': host.selection(1), '30': impl.selection(0)},
                              selected_dispatch_tables={'3': deepcopy(self.table)},
                              selected_dispatch_sites={self.label: deepcopy(self.site)})

    def raw(self, host):
        return self.host

    def lookup(self, loader, name):
        return self.classes[1] if name == 'Api' else None

    def scan(self):
        cache = SimpleNamespace(site=lambda _: self.site, table=lambda _: self.table)
        with patch.object(D.INVOCATION.V.I, '_cache', return_value=cache):
            return D.qualify(self, self.selection, [30])

    def test_distinguishes_selected_and_unselected_callers(self):
        with self.assertRaisesRegex(ValueError, 'Unqualified'):
            D.collect(self.selection, [30])
        before = deepcopy(self.selection)
        result = self.scan()
        self.assertEqual([(r['UID'], r['PCs']) for r in result['selected_calls']], [(11, [1, 7])])
        self.assertEqual([(r['UID'], r['PCs']) for r in result['unselected_calls']], [(10, [1])])
        self.assertFalse(result['execution_inferred'])
        self.assertEqual(self.selection, before)

    def test_requires_at_least_one_compiled_caller(self):
        del self.selection['selected_methods']['11']
        with self.assertRaisesRegex(ValueError, 'selected caller'):
            self.scan()

    def test_pending_caller_still_needs_a_real_call(self):
        self.host.bodies[0] = b'\xb1'
        with self.assertRaisesRegex(ValueError, 'caller list'):
            self.scan()

    def test_invalid_interface_operand_in_pending_caller(self):
        self.host.bodies[0] = bytes.fromhex('2a b900080200 b1')
        with self.assertRaisesRegex(ValueError, 'slot count'):
            self.scan()

    def test_wrong_compiled_caller_code(self):
        self.host.bodies[1] = bytes.fromhex('2a b900080100 b1')
        with self.assertRaisesRegex(ValueError, 'selection'):
            self.scan()

    def test_must_preserve_whole_receiver_table(self):
        self.table['rows'].append(dict(receiver=5, target=None, error=13))
        with self.assertRaisesRegex(ValueError, 'table differs'):
            self.scan()

    def test_changed_cached_site(self):
        self.site['caller_methods'].pop()
        with self.assertRaisesRegex(ValueError, 'site differs'):
            self.scan()


if __name__ == '__main__':
    unittest.main()
