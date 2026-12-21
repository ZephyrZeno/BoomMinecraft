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


class ExistingAdapters(unittest.TestCase):
    def setUp(self):
        from copy import deepcopy

        f = fixtures.MixedDispatch()
        f.setUp()
        self.f = f
        for site in f.sites.values():
            site.update(diagnostic=None, caller_class=11, class_sha256='source',
                        caller_methods=[7, 8], resolved_method=31)
        for table in f.tables.values():
            table.update(diagnostic=None, resolved_method=31)
        digests = dict(f.changes['selected_dispatch_data_sha256'], **{M.TABLE + '1': 'first'})
        self.before = dict(selected_methods={'7': {}}, selected_dispatch_sites=f.sites,
                           selected_dispatch_tables=f.tables, selected_dispatch_data_sha256=digests,
                           dispatch_rows_pruned=False)
        self.after = deepcopy(self.before)
        added = {'8': dict(class_id=11, source_sha256='source')}
        self.after['selected_methods'].update(added)
        self.changes = dict(selected_methods=added, selected_dispatch_sites={},
                            selected_dispatch_tables={}, selected_dispatch_data_sha256={})
        self.delta = dict(verified_unchanged_prefix_and_explicit_additions=True,
                          source_map_additions=self.changes)
        self.calls = [dict(caller=8, PC=pc, label=name, table=1) for pc, name in [(1, 'a'), (4, 'a'), (8, 'c')]]

    def project(self):
        return M.project_existing(self.before, self.after, self.delta, self.calls)

    def linked(self, proof):
        return M.verify_existing(self.f.image, self.f.symbols, proof, self.before, self.after,
                                 self.delta, self.calls)

    def test_multiple_uses_of_one_existing_adapter(self):
        proof = self.project()
        self.assertEqual(proof['calls'], 3)
        self.assertFalse(proof['exports'])
        self.assertEqual(self.linked(proof), dict(tables=1, sites=2, rows=2))

    def test_refuse_new_or_modified_dispatch_data(self):
        for key in ('selected_dispatch_sites', 'selected_dispatch_tables', 'selected_dispatch_data_sha256'):
            with self.subTest(key=key), patch.dict(self.after[key], extra={}), self.assertRaises(ValueError):
                self.project()
            with self.subTest(key=key), patch.dict(self.changes[key], extra={}), self.assertRaises(ValueError):
                self.project()

    def test_reject_unsupported_selection(self):
        with patch.dict(self.after, dispatch_rows_pruned=True), self.assertRaises(ValueError):
            self.project()
        with patch.dict(self.delta, verified_unchanged_prefix_and_explicit_additions=False), self.assertRaises(ValueError):
            self.project()
        with patch.dict(self.changes, selected_methods={}), self.assertRaises(ValueError):
            self.project()

    def test_require_original_method_and_call_positions(self):
        for change in (dict(caller=7), dict(caller=9), dict(PC=4), dict(PC=-1), dict(table=True),
                       dict(table=2), dict(label='missing')):
            with self.subTest(change=change), patch.dict(self.calls[0], change), self.assertRaises(ValueError):
                self.project()
        self.calls.clear()
        self.assertRaises(ValueError, self.project)

    def test_require_original_owner_and_binding(self):
        for change in (dict(caller_methods=[7]), dict(caller_methods=[7, 8, 8]), dict(diagnostic=1),
                       dict(caller_class=23), dict(class_sha256='different'), dict(resolved_method=32)):
            with self.subTest(change=change), patch.dict(self.before['selected_dispatch_sites']['a'], change), \
                    patch.dict(self.after['selected_dispatch_sites']['a'], change), self.assertRaises(ValueError):
                self.project()

    def test_require_constraint_and_table_fragments(self):
        for key in (M.TABLE + '1', M.CONSTRAINT + 'a'):
            with patch.dict(self.before['selected_dispatch_data_sha256'], {key: ''}), \
                    patch.dict(self.after['selected_dispatch_data_sha256'], {key: ''}), self.assertRaises(ValueError):
                self.project()

    def test_recheck_linked_rows_constraints_and_proof(self):
        proof = self.project()
        for addr in (104, 120, 256, 288):
            self.f.image.memory[addr] ^= 1
            self.assertRaises(ValueError, self.linked, proof)
            self.f.image.memory[addr] ^= 1
        self.assertRaises(ValueError, self.linked, dict(proof, sites={}))

    def emit(self, label):
        from hashlib import sha256
        site = self.before['selected_dispatch_sites'].pop(label)
        symbol = M.CONSTRAINT + label
        digest = self.before['selected_dispatch_data_sha256'].pop(symbol)
        self.changes['selected_dispatch_sites'][label] = site
        self.changes['selected_dispatch_data_sha256'][symbol] = digest
        key = str(site['table'])
        table = self.f.tables[key]
        prefix = '.const\nALIGN 8\nPUBLIC ' + M.TABLE + key + '\n'
        source = M.R.T.D.table_source(table)
        self.assertTrue(source.startswith(prefix))
        record = dict(table_id=table['id'], original_table=table, extension_rows=[],
                      canonical_section_alignment_and_export_prefix=prefix,
                      complete_runtime_table_Source_SHA256=sha256(source[len(prefix):].encode()).hexdigest())
        self.emitted = dict(verified=True, mode='retained', new_tables=0, receiver_pruning=False,
                            complete_retained_table_Source_replayed=True, retained_tables=[record],
                            linked_receiver_check_required=True, writable_data=False, Code_emitted=False,
                            sites=[label], exports=[symbol])
        if label == 'b':
            self.calls.append(dict(caller=8, PC=13, label='b', table=2))

    def combined(self):
        return M.project_retained_calls(self.before, self.after, self.delta, self.calls, self.emitted)

    def check_combined(self, proof):
        return M.verify_retained_calls(self.f.image, self.f.symbols, proof, self.before, self.after,
                                       self.delta, self.calls, self.emitted)

    def test_new_adapter_and_existing_adapter_share_table(self):
        self.emit('c')
        proof = self.combined()
        self.assertEqual(proof['exports'], [M.CONSTRAINT + 'c'])
        self.assertEqual(proof['calls'], 3)
        self.assertEqual(self.check_combined(proof), dict(tables=1, sites=2, rows=2))
        self.assertRaises(ValueError, self.project)

    def test_new_adapter_and_existing_adapter_different_tables(self):
        self.emit('b')
        proof = self.combined()
        self.assertEqual(self.check_combined(proof), dict(tables=2, sites=3, rows=3))
        for addr in (104, 120, 200, 256, 272, 288):
            self.f.image.memory[addr] ^= 1
            self.assertRaises(ValueError, self.check_combined, proof)
            self.f.image.memory[addr] ^= 1

    def test_no_extra_fragment_even_when_selection_and_delta_agree(self):
        for mapping in (self.after, self.changes):
            mapping['selected_dispatch_data_sha256'][M.CONSTRAINT + 'unused'] = 'orphan'
        self.assertRaises(ValueError, self.project)

    def test_cannot_replace_earlier_caller_while_adding_adapter(self):
        self.emit('b')
        self.after['selected_methods']['7'] = dict(class_id=11, source_sha256='changed')
        self.assertRaises(ValueError, self.combined)

    def test_preserve_call_positions_across_replay(self):
        self.emit('b')
        proof = self.combined()
        self.calls[0]['PC'] = 2
        self.assertRaises(ValueError, self.check_combined, proof)
        self.calls.pop()
        self.assertRaises(ValueError, self.combined)

    def test_reject_wrong_or_duplicate_constraint(self):
        self.emit('b')
        for change in (dict(exports=[]), dict(sites=['a']), dict(sites=['b', 'b']),
                       dict(exports=[M.CONSTRAINT + 'a']), dict(receiver_pruning=True),
                       dict(complete_retained_table_Source_replayed=False), dict(writable_data=True)):
            with self.subTest(change=change), patch.dict(self.emitted, change), self.assertRaises(ValueError):
                self.combined()

    def test_reject_unrelated_or_changed_fragment(self):
        self.emit('b')
        for name in (M.TABLE + '1', M.CONSTRAINT + 'a', M.CONSTRAINT + 'b', 'other'):
            with self.subTest(name=name), patch.dict(self.after['selected_dispatch_data_sha256'],
                                                     {name: 'changed'}), self.assertRaises(ValueError):
                self.combined()
        self.changes['selected_dispatch_sites']['a'] = self.f.sites['a']
        self.assertRaises(ValueError, self.combined)

    def test_reject_changed_retained_rows(self):
        self.emit('b')
        record, = self.emitted['retained_tables']
        with patch.dict(record, complete_runtime_table_Source_SHA256='different'), self.assertRaises(ValueError):
            self.combined()
        self.emitted['retained_tables'].append(record)
        self.assertRaises(ValueError, self.combined)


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

    def test_shared_table_gets_callback_rows_once(self):
        self.make_new()
        table = self.f.tables['2']
        table['resolved_method'] = 32
        proof = dict(verified=True, linked_receiver_check_required=True, sites=list(self.f.sites),
                     retained_tables=[])
        change = dict(id=2, method=32, old_rows=1, new_rows=2, appended=[dict(receiver=28, target=31)])
        plan = dict(tables=[change], receivers=[28])

        def verify():
            return M.verify_linked(self.f.image, self.f.symbols, proof, self.changes, callback_plan=plan)

        self.assertRaises(ValueError, verify)
        struct.pack_into('<I', self.f.image.memory, 168, 2)
        struct.pack_into('<2IQ', self.f.image.memory, 216, 28, 0, self.f.image.base + 600)
        self.assertEqual(verify()['rows'], 4)
        self.assertEqual(len(table['rows']), 1)
        plan['tables'].append(change)
        self.assertRaises(ValueError, verify)
        plan['tables'].pop()
        self.f.image.memory[224] ^= 1
        self.assertRaises(ValueError, verify)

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
