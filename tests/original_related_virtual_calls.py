"""Related invokevirtual sites and generated Object receivers in mixed tables."""
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

from original_dispatch_expanded_source import receiver
from original_entry_dispatch_batch import ClassFile
import original_virtual_receiver_batch as fixtures


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CALLS = load('original-related-virtual-calls')
TABLES = load('original-runtime-dispatch-source')


class RelatedCalls(unittest.TestCase):
    def setUp(self):
        example = fixtures.VirtualGroup()
        example.setUp()
        self.sources = example
        self.selection = example.selection
        self.host = example.files['Host']

    def scan(self):
        with patch.object(CALLS.V.I, '_cache', return_value=self.sources.reader):
            return CALLS.discover(self.sources, self.selection, self.sources.stop)

    def test_unselected_sibling_is_excluded(self):
        result = self.scan()
        self.assertEqual(result['related_site_count'], 0)
        self.assertEqual(result['sites'], result['observed_batch']['sites'])

    def test_same_site_multiple_callers_and_offsets(self):
        self.host.bodies[1] = bytes.fromhex('2a b60001 2a b60001 b1')
        self.selection['selected_methods']['2'] = self.host.selection(1)
        before = deepcopy(self.selection)
        result = self.scan()
        self.assertEqual(before, self.selection)
        self.assertEqual(result['related_site_count'], 2)
        self.assertEqual([(s['caller'], s['PC']) for s in result['sites'][-2:]], [(2, 1), (2, 5)])
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [4, 5])
        self.assertEqual([r['status'] for r in result['dispatch_sources'][-4:]],
                         ['request', 'request', 'native', 'selected'])
        self.assertEqual(result['sites'][-1]['error_rows'], [self.sources.table['rows'][-1]])
        self.assertFalse(result['compiled'] or result['linked'] or result['executed'])

    def add_sibling(self):
        files = self.sources.files
        base = ClassFile('Base', 1, [(3, 'read', '()V', 1025, None), (8, 'peek', '()V', 1, 'b1')])
        files['Base'] = base
        self.sources.classes[1] = base.cls
        self.host.refs[3] = dict(owner='Base', name='peek', descriptor='()V', interface=False)
        self.host.refs[4] = dict(owner='Unrelated', name='peek', descriptor='()V', interface=False)
        self.host.bodies[1] = bytes.fromhex('2a b60001 2a b60003 2a b60004 b1')
        self.selection['selected_methods']['2'] = self.host.selection(1)
        label = 'boom_batch_call_0_3_182'
        original = self.sources.sites[self.sources.anchor]
        site = dict(original, constant=3, resolved_method=8, table=9, label=label,
                    caller_methods=[2], dispatch=dict(original['dispatch'], resolved_index=1))
        table = dict(self.sources.table, id=9, resolved_method=8, rows=[dict(receiver=2, target=8, error=0)])
        self.sources.sites[label] = site
        self.sources.reader.table = {8: self.sources.table, 9: table}.__getitem__
        self.selection['selected_dispatch_tables']['9'] = deepcopy(table)
        self.selection['selected_dispatch_sites'][label] = deepcopy(site)
        return label

    def test_related_target_added_once(self):
        self.add_sibling()
        result = self.scan()
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [4, 5, 8])
        self.assertEqual([m['UID'] for m in result['observed_batch']['original_method_roots']], [4, 5])
        self.assertEqual(result['dispatch_sources'][-1]['receivers'], [2])
        self.assertEqual(result['related_site_count'], 2)

    def test_missing_retained_site(self):
        label = self.add_sibling()
        del self.selection['selected_dispatch_sites'][label]
        with self.assertRaises(ValueError):
            self.scan()

    def test_stale_caller_or_table(self):
        self.add_sibling()
        original = deepcopy(self.selection)
        self.selection['selected_dispatch_tables']['9']['rows'][0]['target'] = 4
        with self.assertRaises(ValueError):
            self.scan()
        self.selection = original
        self.selection['selected_methods']['2']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.scan()


class RuntimeTables(unittest.TestCase):
    def setUp(self):
        self.original = dict(id=4, resolved_method=8, interface=False, array_target=8, array_error=0,
                             rows=[dict(receiver=1, target=8, error=0)])
        self.method = dict(class_id=1, name='toString', descriptor='()Ljava/lang/String;')
        override = dict(self.method, class_id=11, access=1, id=33, code_length=4)
        self.classes = [receiver(10), receiver(11, 1, override), receiver(12, 11)]
        extra = TABLES.EXPANDED.extension(self.original, self.method, 1, self.classes)
        rendered = TABLES.T.D.table_source(dict(self.original, rows=self.original['rows'] + extra))
        prefix = '.const\nALIGN 8\nPUBLIC boom_batch_vtable4\n'
        self.record = dict(table_id=4, original_table=self.original, extension_rows=extra,
                           canonical_section_alignment_and_export_prefix=prefix,
                           complete_runtime_table_Source_SHA256=hashlib.sha256(rendered[len(prefix):].encode()).hexdigest())

    def interface_case(self):
        table = dict(deepcopy(self.original), id=6, interface=True)
        sites = {str(i): dict(table=i, opcode=op, descriptor=self.method['descriptor'],
                              diagnostic=None, resolved_method=8,
                              dispatch=dict(interface=op == 185, resolved_owner=1, resolved_index=5))
                 for i, op in [(4, 182), (6, 185)]}
        asm = ''.join(TABLES.T.D.table_source(dict(t, rows=t['rows'] + self.record['extension_rows']))
                      for t in (self.original, table))
        return table, sites, asm

    def test_interface_keeps_its_own_table_and_object_overrides(self):
        table, sites, asm = self.interface_case()
        mirrored = TABLES.interface_object_table(self.record, table, sites, self.method, asm)
        full = TABLES.runtime_tables({}, [self.record, mirrored])
        self.assertEqual(full['4']['rows'], full['6']['rows'])
        self.assertTrue(full['6']['interface'])
        self.assertFalse(full['4']['interface'])
        self.assertEqual(len(table['rows']), 1)
        mirrored['extension_rows'][1]['target'] = 8
        self.assertEqual(self.record['extension_rows'][1]['target'], 33)
        with self.assertRaises(ValueError):
            TABLES.runtime_tables({}, [mirrored])

    def test_interface_table_must_resolve_to_same_object_declaration(self):
        table, sites, asm = self.interface_case()
        for change in [dict(resolved_owner=2), dict(resolved_index=7), dict(interface=False)]:
            with self.subTest(change=change), patch.dict(sites['6']['dispatch'], change):
                with self.assertRaises(ValueError):
                    TABLES.interface_object_table(self.record, table, sites, self.method, asm)
        for changed in ({'6': sites['6']}, {'4': sites['4']}):
            with self.assertRaises(ValueError):
                TABLES.interface_object_table(self.record, table, changed, self.method, asm)
        table['rows'][0]['target'] = 33
        with self.assertRaises(ValueError):
            TABLES.interface_object_table(self.record, table, sites, self.method, asm)

    def test_both_retained_table_bodies_must_be_present_and_unique(self):
        table, sites, asm = self.interface_case()
        for text in [asm + asm, asm.replace('vtable6', 'vtable7'), asm.replace('vtable4', 'vtable5'),
                     asm.replace('boom_m33', 'boom_m34')]:
            with self.assertRaisesRegex(ValueError, 'unique complete'):
                TABLES.interface_object_table(self.record, table, sites, self.method, text)

    def test_inherited_to_string_override(self):
        tables = TABLES.runtime_tables({'5': dict(id=5)}, [self.record])
        self.assertEqual(set(tables), {'4', '5'})
        self.assertEqual([r['target'] for r in tables['4']['rows']], [8, 8, 33, 33])
        self.assertEqual(len(self.original['rows']), 1)

    def test_unrelated_method_or_different_descriptor(self):
        for change in (dict(descriptor='()I'), dict(name='unknown')):
            with self.assertRaises(ValueError):
                TABLES.EXPANDED.extension(self.original, dict(self.method, **change), 1, self.classes)

    def test_changed_row_and_duplicate_table(self):
        for new, old in [({'4': self.original}, [self.record]), ({}, [self.record] * 2),
                         ({'5': self.original}, []), ({}, [dict(self.record, extension_rows=[])])]:
            with self.assertRaises(ValueError):
                TABLES.runtime_tables(new, old)
        self.record['extension_rows'][-1]['target'] = 8
        with self.assertRaises(ValueError):
            TABLES.runtime_tables({}, [self.record])


if __name__ == '__main__':
    unittest.main()
