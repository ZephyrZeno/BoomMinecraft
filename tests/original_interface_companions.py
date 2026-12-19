"""Receiver and path constraints for companion interface batches."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location(
    'interface_companions', Path(__file__).resolve().parents[1] / 'scripts/original-interface-companions.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


class CompanionPaths(unittest.TestCase):
    def setUp(self):
        self.sites, self.tables = {}, {}

        def add(label, tid, opcode, owner, uid, pc, mapping):
            interface = opcode == 185
            self.sites[label] = dict(label=label, table=tid, constant=tid + 1, opcode=opcode,
                                     caller_methods=[uid], caller_class=4, resolved_method=tid, diagnostic=None,
                                     dispatch=dict(symbolic_owner=owner, interface=interface))
            rows = [dict(receiver=c, target=t, error=0 if t is not None else 1) for c, t in mapping.items()]
            self.tables[str(tid)] = dict(id=tid, rows=rows, interface=interface, diagnostic=None, resolved_method=tid)
            return dict(caller=uid, PC=pc, end_PC=pc + (5 if interface else 3), label=label, table=tid,
                        call_RVA=tid + 800, adapter_RVA=tid + 900, outgoing=True)

        self.anchor = add('create', 5, 185, 18, 1, 20, {12: 100, 14: 300})
        self.via = add('store', 6, 182, 4, 1, 30, {4: 2, 5: 2, 6: None})
        self.peer = add('write', 7, 185, 18, 2, 3, {12: 101, 14: 301})
        self.selection = dict(selected_dispatch_sites=self.sites, selected_dispatch_tables=self.tables,
                              dispatch_rows_pruned=False, selected_methods={'1': {}, '2': {}},
                              unprovided_diagnostic_symbols=['boom_m100', 'boom_m101', 'boom_m300', 'boom_m301'])
        self.stop = dict(verified=True, actual_build='build', actual_PE='pe', target=dict(UID=100, ClassID=12),
                         next_is_original_Java_Code_gap=True, diagnostic=dict(canonical_symbol='boom_m100'))
        self.binding = dict(verified=True, actual_build='build', actual_PE='pe', execution_inferred=False,
                            linked_invoke=dict(self.anchor, opcode=185), site=deepcopy(self.sites['create']),
                            original_table=deepcopy(self.tables['5']))
        self.linked = dict(calls=[self.peer, self.anchor, self.via], execution_inferred=False)

    def paths(self):
        return M.paths(self.selection, self.stop, self.binding, self.linked)

    def test_same_receiver_only(self):
        before = deepcopy(self.selection)
        path, = self.paths()
        self.assertEqual(path['method'], 101)
        self.assertEqual(path['receiver'], 12)
        self.assertEqual(self.selection, before)

    def test_reference_to_earlier_call(self):
        self.via['PC'] = 5
        self.assertEqual(self.paths(), [])

    def test_unrelated_interface(self):
        self.sites['write']['dispatch']['symbolic_owner'] = 25
        self.assertEqual(self.paths(), [])

    def test_unrelated_receiver(self):
        self.tables['7']['rows'].pop(0)
        self.assertEqual(self.paths(), [])

    def test_different_virtual_destination(self):
        self.tables['6']['rows'] = [dict(receiver=4, target=3, error=0)]
        self.assertEqual(self.paths(), [])

    def test_incoming_only(self):
        self.peer['outgoing'] = False
        self.assertEqual(self.paths(), [])

    def test_missing_diagnostic(self):
        self.selection['unprovided_diagnostic_symbols'].remove('boom_m101')
        self.assertEqual(self.paths(), [])

    def test_conflicting_selection(self):
        self.selection['selected_methods']['101'] = {}
        with self.assertRaises(ValueError):
            self.paths()

    def test_non_callable_target(self):
        self.tables['7']['rows'][0]['error'] = 1
        with self.assertRaises(ValueError):
            self.paths()

    def test_duplicate_receiver(self):
        self.tables['6']['rows'].append(self.tables['6']['rows'][0])
        with self.assertRaises(ValueError):
            self.paths()

    def test_duplicate_pc(self):
        self.linked['calls'].append(dict(self.via, call_RVA=0x1234))
        with self.assertRaises(ValueError):
            self.paths()

    def test_other_image(self):
        self.binding['actual_PE'] = 'different'
        with self.assertRaises(ValueError):
            self.paths()

    def test_moved_bridge(self):
        self.anchor['adapter_RVA'] += 1
        with self.assertRaises(ValueError):
            self.paths()

    def test_pruned_table(self):
        self.selection['dispatch_rows_pruned'] = True
        with self.assertRaises(ValueError):
            self.paths()

    def test_stale_original_table(self):
        self.tables['5']['rows'].pop()
        with self.assertRaises(ValueError):
            self.paths()

    def test_wrong_diagnostic(self):
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m300'
        with self.assertRaises(ValueError):
            self.paths()
