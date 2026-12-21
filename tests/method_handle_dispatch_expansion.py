"""Regenerate both MethodHandle directories when the physical dispatch selection grows."""
from copy import deepcopy
import unittest

from management_library import load

A = load('method-handle-dispatch-expansion')


class ExpansionTests(unittest.TestCase):
    def setUp(self):
        self.ns = dict(type_capacity=20, method_capacity=32)
        self.vm = dict(ABI='MHVR128/1', original_Class_count=20, original_method_capacity=32,
                       rows=[[i, 0, 0, 0, 0, 0] for i in range(32)], selectors=[],
                       source_epoch=234, namespace_token=678)
        self.decls = dict(classes={}, methods={})
        self.source = dict(dispatch_rows_pruned=False, selected_dispatch_tables={},
                           selected_dispatch_data_sha256={})
        self.tables, self.classes = set(), set()
        self.prior = {
            'virtual': dict(schema='source_bound_MHVD64_v1', rows=[]),
            'interface': dict(schema='MHID64/1', rows=[], object_methods=[]),
        }
        for old in self.prior.values():
            old.update(type_capacity=18, method_capacity=28, source_epoch=234, namespace_token=678)
        self.add(4, 1, 47, False)
        self.add(5, 2, 28, True)
        self.prior, _ = self.build()
        self.add(6, 3, 56, True)
        self.add(7, 4, 11, False)

    def add(self, owner, uid, tid, interface):
        origin = dict(loader='bootstrap', sha256=str(owner) * 64)
        cls = dict(id=owner, origin=origin, name=f'T{owner}', access=0x601 if interface else 1,
                   method_ids=[uid])
        self.decls['classes'][str(owner)] = cls
        self.decls['methods'][str(uid)] = dict(
            class_id=owner, id=uid, access=1025 if interface else 1, class_sha256=origin['sha256'],
            symbol=dict(loader='bootstrap', owner=cls['name'], name='get', descriptor='()I'))
        if not interface:
            self.vm['rows'][uid] = [uid, owner, 0, 0x05010001, len(self.vm['selectors']), 1]
            self.vm['selectors'].append([uid, owner, 0, uid])
        self.source['selected_dispatch_tables'][str(tid)] = dict(
            id=tid, interface=interface, resolved_method=uid, diagnostic=None,
            array_target=None, array_error=13, rows=[dict(receiver=9, target=None, error=13)])
        self.source['selected_dispatch_data_sha256']['boom_batch_vtable' + str(tid)] = 'a' * 64
        self.classes.add('boom_t' + str(owner))
        self.tables.add(str(tid))

    def build(self):
        return A.project(self.source, self.decls, self.vm, self.ns, self.prior,
                         table_ids=self.tables, class_symbols=self.classes)

    def test_complete_selection_and_stable_replay(self):
        old = deepcopy(self.prior)
        models, growth = self.build()
        self.assertEqual(old, self.prior)
        self.assertEqual([r['method_uid'] for r in growth['virtual']], [4])
        self.assertEqual([r['method_uid'] for r in growth['interface']], [3])
        self.assertIn('lea r8,boom_batch_vtable11', A.assembly('virtual', models['virtual']))
        self.assertIn('lea r8,boom_batch_vtable56', A.assembly('interface', models['interface']))
        self.prior = models
        self.assertEqual(self.build(), (models, dict(virtual=[], interface=[])))

    def test_existing_selection_can_precede_directory(self):
        self.prior['virtual']['rows'].clear()
        self.assertEqual([r['method_uid'] for r in self.build()[1]['virtual']], [1, 4])

    def test_reject_changed_prior_uid_or_slot(self):
        self.prior['interface']['rows'][0]['declared_slot'] += 1
        self.assertRaises(ValueError, self.build)

    def test_reject_wrong_class_or_selector(self):
        self.vm['selectors'][1][1] = 4
        self.assertRaises(ValueError, self.build)
        self.vm['selectors'][1][1] = 7
        self.decls['classes']['7']['origin']['sha256'] = 'e' * 64
        self.assertRaises(ValueError, self.build)

    def test_reject_changed_generation(self):
        self.prior['virtual']['source_epoch'] += 1
        self.assertRaises(ValueError, self.build)

    def test_reject_missing_owners_and_pruning(self):
        self.tables.remove('56')
        self.assertRaises(ValueError, self.build)
        self.tables.add('56')
        self.classes.remove('boom_t4')
        self.assertRaises(ValueError, self.build)
        self.classes.add('boom_t4')
        self.source['dispatch_rows_pruned'] = True
        self.assertRaises(ValueError, self.build)

    def test_keep_unavailable_virtual_row_out_of_directory(self):
        self.vm['rows'][4][5] = 0
        models, growth = self.build()
        self.assertFalse(growth['virtual'])
        self.assertEqual(models['virtual']['rows'], self.prior['virtual']['rows'])

    def test_reject_duplicate_virtual_declaration(self):
        self.source['selected_dispatch_tables']['11']['resolved_method'] = 1
        self.assertRaises(ValueError, self.build)
