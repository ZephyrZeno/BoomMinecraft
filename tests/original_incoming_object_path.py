"""Check inbound Object calls against both the bootstrap source and generated classes."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    'incoming_object', Path(__file__).resolve().parents[1] / 'scripts/original-incoming-object-path.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class IncomingObjectPath(unittest.TestCase):
    def setUp(self):
        origin = dict(loader='bootstrap', source_id='jdk:java.base', sha256='c' * 64)
        self.root = dict(id=5, name='java/lang/Object', method_ids=[42, 43], origin=origin)
        self.code = b'\x04\xac'
        self.methods = [dict(name='hashCode', descriptor='()I', access=0x101),
                        dict(name='equals', descriptor='(Ljava/lang/Object;)Z', access=1)]
        raw = SimpleNamespace(methods=self.methods,
                              code=lambda m: None if m['access'] & 0x100 else dict(bytes=self.code))
        self.sources = SimpleNamespace(lookup=lambda loader, name: self.root, raw=lambda cls: raw)
        native = dict(self.methods[0], method=42, class_id=5, class_sha256=origin['sha256'],
                      owner=self.root['name'], loader='bootstrap', source_id='jdk:java.base', operation=0)
        selected = {'43': dict(self.methods[1], class_id=5, source_sha256=origin['sha256'],
                               code_sha256=sha256(self.code).hexdigest()),
                    '70': dict(class_id=8, source_sha256='a' * 64, code_sha256='b' * 64)}
        self.sites, self.tables = {}, {}
        calls = []
        for index, uid in enumerate(self.root['method_ids']):
            for iface in (True, False):
                tid = 60 + index * 2 + int(iface)
                label = 'site_' + str(tid)
                dispatch = dict(resolved_owner=5, resolved_index=index, symbolic_owner=9 if iface else 5,
                                receiver_constraint=9 if iface else 5, interface=iface)
                self.tables[str(tid)] = dict(id=tid, interface=iface, diagnostic=None, resolved_method=uid,
                                             array_target=uid, array_error=0, rows=[dict(receiver=5, target=uid, error=0)])
                self.sites[label] = dict(label=label, opcode=185 if iface else 182, table=tid,
                                         dispatch=dispatch, descriptor=self.methods[index]['descriptor'],
                                         resolved_method=uid, diagnostic=None, caller_methods=[70],
                                         caller_class=8, class_sha256='a' * 64)
                calls.append(dict(label=label, UID=70, PCs=[tid * 5], Code_SHA256='b' * 64))
        self.incoming = dict(tables=self.tables, sites=self.sites, selected_calls=calls,
                             unselected_calls=[], execution_inferred=False)
        self.selection = dict(selected_methods=selected, selected_runtime_provider_natives={'42': native},
                              selected_dispatch_tables=self.tables, selected_dispatch_sites=self.sites,
                              dispatch_rows_pruned=False)
        override = dict(self.methods[1], class_id=90, id=80, code_length=10)
        self.prefix = dict(generated=[dict(type_id=90, class_id=90, methods=[override],
                                           class_mirror=dict(superclass=5))])
        child = dict(type_id=91, class_id=91, methods=[], class_mirror=dict(superclass=90))
        self.namespace = dict(all_normal_additions=[], all_named_additions=[child],
                              all_slots=[], type_capacity=100)

    def project(self):
        return M.project(self.sources, self.selection, self.incoming, self.prefix, self.namespace)

    def test_class_and_interface_share_overrides_within_each_declaration(self):
        before = deepcopy(self.incoming)
        plan = self.project()
        self.assertEqual(before, self.incoming)
        self.assertEqual(plan['object_companions'], {'61': '60', '63': '62'})
        self.assertEqual(plan['generated_row_counts'], dict.fromkeys(self.tables, 2))
        for key, table in plan['tables'].items():
            expected = [42, 42, 42] if key in ('60', '61') else [43, 80, 80]
            self.assertEqual([r['target'] for r in table['rows']], expected)
        self.assertIn('boom_m80', plan['symbols'])
        self.assertEqual(len(plan['calls']), 4)
        self.assertTrue(all(c['incoming'] and not c['outgoing'] for c in plan['calls']))
        self.assertFalse(plan['execution_inferred'])

    def test_without_generated_classes_original_tables_are_exact(self):
        self.prefix['generated'].clear()
        self.namespace['all_named_additions'].clear()
        plan = self.project()
        self.assertEqual(plan['tables'], self.tables)
        self.assertEqual(plan['generated_row_counts'], {})

    def test_reject_missing_matching_class_table(self):
        del self.tables['62'], self.sites['site_62']
        self.incoming['selected_calls'] = [r for r in self.incoming['selected_calls'] if r['label'] != 'site_62']
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_changed_object_source(self):
        self.code = b'\x03\xac'
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_unverified_native_provider(self):
        self.selection['selected_runtime_provider_natives']['42']['operation'] = 1
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_changed_slot_even_if_the_two_opcodes_agree(self):
        for key in ('site_60', 'site_61'):
            self.sites[key]['dispatch']['resolved_index'] = 1
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_generated_bootstrap_root(self):
        self.root['origin']['generated'] = True
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_unknown_superclass(self):
        self.namespace['all_named_additions'][0]['class_mirror']['superclass'] = 89
        with self.assertRaises(ValueError):
            self.project()


if __name__ == '__main__':
    unittest.main()
