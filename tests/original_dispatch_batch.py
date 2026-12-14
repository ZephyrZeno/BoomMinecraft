"""Replay new, retained and mixed original dispatch batches and check Win64 bridges."""
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import original_mixed_dispatch_source as fixtures


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


M = load('original-dispatch-batch')
B = load('original-virtual-bridge-linked')


class Batch(unittest.TestCase):
    def setUp(self):
        self.f = fixtures.MixedDispatch()
        self.f.setUp()
        self.changes = self.f.changes

    def make_new(self):
        self.changes['selected_dispatch_tables'] = self.f.tables
        self.changes['selected_dispatch_data_sha256'][M.TABLE + '1'] = 'first'

    def test_shared_sites(self):
        self.assertEqual(M.classify(self.f.delta, self.f.owners), 'mixed')
        self.make_new()
        self.assertEqual(M.classify(self.f.delta, {}), 'new')
        with self.assertRaises(ValueError):
            M.classify(self.f.delta, self.f.owners)

    def test_reuse_only(self):
        self.changes['selected_dispatch_tables'] = {}
        self.changes['selected_dispatch_data_sha256'].pop(M.TABLE + '2')
        self.assertEqual(M.classify(self.f.delta, {'1': {}, '2': {}}), 'retained')
        with self.assertRaises(ValueError):
            M.classify(self.f.delta, self.f.owners)

    def test_missing_constraint(self):
        del self.changes['selected_dispatch_data_sha256'][M.CONSTRAINT + 'c']
        with self.assertRaises(ValueError):
            M.classify(self.f.delta, self.f.owners)

    def test_invalid_table(self):
        self.f.sites['a']['table'] = True
        with self.assertRaises(ValueError):
            M.classify(self.f.delta, self.f.owners)

    def test_unreferenced_table(self):
        self.changes['selected_dispatch_tables']['3'] = dict(id=3)
        with self.assertRaises(ValueError):
            M.classify(self.f.delta, self.f.owners)

    def test_generated_receiver_on_empty_new_interface(self):
        self.make_new()
        table = self.f.tables['2']
        rows = table.pop('rows')
        table.update(interface=True, rows=[])
        original = M.R.T.D.table_source(table)
        data = dict(tables=['1', '2'], sites=list(self.f.sites), complete_cached_data_replay=True,
                    receiver_pruning=False, writable_data=False, Code_emitted=False,
                    exports=list(self.changes['selected_dispatch_data_sha256']), inputs=[],
                    imports=['boom_m33'], assembly='option casemap:none\nEXTERN boom_m33:BYTE\n' + original + '\nEND\n')
        with patch.object(M.R.T, 'project', return_value=data), \
                patch.object(M.R.EXPANDED, 'receivers', return_value=['proxy']), \
                patch.object(M.R.EXPANDED, 'interface_extension', return_value=(rows, [])) as resolve:
            proof = M.project(None, {}, self.f.delta, {}, [], {}, {})
        resolve.assert_called_once_with(None, table, self.f.sites, ['proxy'])
        self.assertEqual(table['rows'], [])
        self.assertEqual(proof['new_interface_rows'], {'2': rows})
        self.assertEqual(proof['imports'], ['boom_m32', 'boom_m33'])
        self.assertIn('EXTERN boom_m32:BYTE\n', proof['assembly'])
        self.assertIn(M.R.T.D.table_source(dict(table, rows=rows)), proof['assembly'])
        self.assertEqual(proof['generated_receiver_count'], 1)
        self.assertEqual(M.verify_linked(self.f.image, self.f.symbols, proof, self.changes)['rows'], 3)
        self.f.image.memory[208] ^= 1
        with self.assertRaises(ValueError):
            M.verify_linked(self.f.image, self.f.symbols, proof, self.changes)

    def test_preserve_errors_and_reject_aliases(self):
        table = dict(self.f.tables['1'], interface=True)
        new = {'1': table}
        row = dict(receiver=28, target=35, error=0)
        merged = M._extended_tables(new, {'1': [row]})
        self.assertEqual(merged['1']['rows'], table['rows'] + [row])
        self.assertEqual(merged['1']['rows'][1]['error'], 14)
        for extra in ([row, row], [dict(row, receiver=25)], [dict(row, target=None)],
                      [dict(row, error=14)], [dict(row, target=True)], []):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                M._extended_tables(new, {'1': extra})
        with self.assertRaises(ValueError):
            M._extended_tables({'1': dict(table, interface=False)}, {'1': [row]})

    def test_interface_requires_exactly_one_original_fragment(self):
        table = dict(self.f.tables['1'], interface=True)
        original = M.R.T.D.table_source(table)
        for body in ('', original * 2, original.replace('DWORD 24,0', 'DWORD 26,0')):
            result = dict(imports=[], assembly='option casemap:none\n' + body, generated_receiver_count=0)
            with self.subTest(body=body), self.assertRaises(ValueError):
                M._emit_interfaces(result, {'1': table}, {'1': [dict(receiver=28, target=35, error=0)]})

    def test_new_projection_and_actual_bytes(self):
        self.make_new()
        data = dict(tables=['1', '2'], sites=list(self.f.sites), complete_cached_data_replay=True,
                    receiver_pruning=False, writable_data=False, Code_emitted=False,
                    exports=list(self.changes['selected_dispatch_data_sha256']), inputs=[])
        with patch.object(M.R.T, 'project', return_value=data) as source:
            proof = M.project(None, {}, self.f.delta, {}, [], {}, {})
        source.assert_called_once()
        self.assertEqual(proof['mode'], 'new')
        self.assertEqual(M.verify_linked(self.f.image, self.f.symbols, proof, self.changes),
                         dict(tables=2, sites=3, rows=3))
        self.f.image.memory[104] ^= 1
        with self.assertRaises(ValueError):
            M.verify_linked(self.f.image, self.f.symbols, proof, self.changes)

    def test_refuse_dropped_caller(self):
        self.make_new()
        data = dict(tables=['1', '2'], sites=['a', 'b'], complete_cached_data_replay=True,
                    receiver_pruning=False, writable_data=False, Code_emitted=False,
                    exports=list(self.changes['selected_dispatch_data_sha256']), inputs=[])
        with patch.object(M.R.T, 'project', return_value=data):
            with self.assertRaises(ValueError):
                M.project(None, {}, self.f.delta, {}, [], {}, {})


class VirtualBridge(unittest.TestCase):
    def setUp(self):
        self.image = fixtures.Image()
        self.image.flags = 0x60000000
        self.label = 'boom_batch_call_13_7_182'
        self.symbols = {self.label: 400, 'boom_batch_virtual_invoke': 256,
                        M.TABLE + '2': 832, M.CONSTRAINT + self.label: 144}
        self.sites = {self.label: dict(label=self.label, table=2, caller_class=13, constant=7,
                                      opcode=182, dispatch=dict(interface=False), diagnostic=None)}
        self.image.memory[400:419] = struct.pack('<3si3sibi', b'\x4c\x8d\x05', 832 - 407,
                                                  b'\x4c\x8d\x0d', 144 - 414, -23, 256 - 419)

    def check(self):
        return B.verify(self.image, self.symbols, self.sites)

    def test_rel32(self):
        self.assertEqual(self.check()[0]['length'], 19)
        for position in range(400, 419):
            self.image.memory[position] ^= 1
            with self.subTest(offset=position - 400):
                self.assertRaises(ValueError, self.check)
            self.image.memory[position] ^= 1

    def test_rel8(self):
        self.image.memory[414:416] = b'\xeb\xe0'
        self.symbols['boom_batch_virtual_invoke'] = 384
        self.assertEqual(self.check()[0]['length'], 16)
        self.symbols['boom_batch_virtual_invoke'] = 385
        self.assertRaises(ValueError, self.check)

    def test_mutable_code(self):
        self.image.flags |= 0x80000000
        self.assertRaises(ValueError, self.check)

    def test_wrong_constant(self):
        self.sites[self.label]['constant'] = 3
        self.assertRaises(ValueError, self.check)

    def test_shared_interface_bridge(self):
        label = 'boom_batch_call_13_7_185'
        self.sites = {label: dict(self.sites[self.label], opcode=185, label=label,
                                  caller_methods=[11, 12], dispatch=dict(interface=True))}
        self.symbols[label] = self.symbols.pop(self.label)
        self.symbols[M.CONSTRAINT + label] = self.symbols.pop(M.CONSTRAINT + self.label)
        result, = self.check()
        self.assertEqual((result['opcode'], result['label']), (185, label))
        self.sites[label]['dispatch']['interface'] = False
        self.assertRaises(ValueError, self.check)

    def test_virtual_opcode_with_interface_metadata(self):
        self.sites[self.label]['dispatch']['interface'] = True
        self.assertRaises(ValueError, self.check)

    def test_interface_opcode_with_virtual_label(self):
        self.sites[self.label].update(opcode=185, dispatch=dict(interface=True))
        self.assertRaises(ValueError, self.check)

    def test_diagnostic_site(self):
        self.sites[self.label]['diagnostic'] = 'unresolved'
        self.assertRaises(ValueError, self.check)


if __name__ == '__main__':
    unittest.main()
