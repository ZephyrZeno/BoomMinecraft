"""Exercise new and retained virtual sites with the same inherited implementation."""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-virtual-receiver-batch.py'
spec = importlib.util.spec_from_file_location('virtual_batch_test', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class DefaultResolution(unittest.TestCase):
    def setUp(self):
        self.types, self.raw = {}, {}
        self.sources = SimpleNamespace(lookup=lambda loader, name: self.types.get(name),
                                       raw=lambda cls: self.raw[cls['name']])
        self.ref = dict(name='combine', descriptor='()V', owner='List', interface=False)
        self.caller = dict(origin=dict(loader='bootstrap'), Class='List', ClassID=0)
        self.host = self.add('List', ['Parent', 'Child'], interface=False)
        self.base = self.add('Parent', [], 1)
        self.child = self.add('Child', ['Parent'])

    def add(self, name, parents, flags=None, *, interface=True):
        methods = [] if flags is None else [dict(name='combine', descriptor='()V', access=flags)]
        access = 0x601 if interface else 0x21
        self.raw[name] = SimpleNamespace(name=name, methods=methods, parent=None, access=access, interfaces=parents)
        cls = dict(id=len(self.types), name=name, access=access, origin=dict(loader='bootstrap'),
                   method_ids=[100 + len(self.types)] if methods else [])
        self.types[name] = cls
        return cls

    def resolve(self):
        return M._inherited_owner(self.sources, self.host, self.ref, self.caller)

    def test_shared_parent_once(self):
        self.assertEqual(self.resolve(), self.base)

    def test_more_specific_default_wins(self):
        specific = self.add('Child', ['Parent'], 1)
        self.assertEqual(self.resolve(), specific)

    def test_superclass_declaration_wins(self):
        self.raw['List'].parent = 'Base'
        base = self.add('Base', [], 1, interface=False)
        self.assertEqual(self.resolve(), base)

    def test_default_is_never_a_final_call(self):
        edge = dict(kind='inherited-or-special-resolution', opcode=182, member=self.ref)
        self.assertIsNone(M.selected_inherited_final(self.sources, {}, self.caller, edge))

    def test_reabstracted_parent(self):
        self.add('Child', ['Parent'], 0x401)
        self.assertRaises(ValueError, self.resolve)

    def test_conflicting_defaults(self):
        self.add('Child', [], 1)
        self.assertRaises(ValueError, self.resolve)

    def test_invalid_interface_cycle(self):
        self.raw['Parent'].interfaces.append('Child')
        self.assertRaises(ValueError, self.resolve)

    def test_static_and_private_do_not_override(self):
        self.add('Child', ['Parent'], 9)
        self.assertEqual(self.resolve(), self.base)
        self.add('Child', ['Parent'], 2)
        self.assertEqual(self.resolve(), self.base)

    def test_missing_parent(self):
        self.raw['List'].parent = 'Missing'
        self.assertRaises(ValueError, self.resolve)

    def test_missing_superinterface(self):
        self.raw['Child'].interfaces.append('Missing')
        self.assertRaises(ValueError, self.resolve)

    def test_wrong_kind_of_parent(self):
        self.types['Parent']['access'] = 0x21
        self.assertRaises(ValueError, self.resolve)


class VirtualGroup(unittest.TestCase):
    def setUp(self):
        host = ClassFile('Host', 0, [(1, 'run', '(LBase;)V', 9, '2a b60001 b1'),
                                     (2, 'other', '(LBase;)V', 9, '2a b60001 b1')])
        base = ClassFile('Base', 1, [(3, 'read', '()V', 1025, None)])
        impl = ClassFile('Impl', 2, [(4, 'read', '()V', 1, '2a b60002 b1')])
        other = ClassFile('Other', 3, [(5, 'read', '()V', 1, 'b1')])
        native = ClassFile('Native', 4, [(6, 'read', '()V', 257, None)])
        done = ClassFile('Done', 5, [(7, 'read', '()V', 1, 'b1')])
        host.refs[1] = impl.refs[2] = dict(owner='Base', name='read', descriptor='()V', interface=False)
        self.files = {cls.name: cls for cls in (host, base, impl, other, native, done)}
        self.classes = [cls.cls for cls in self.files.values()]
        selected = {'1': host.selection(0), '7': done.selection(0)}
        caller, raw, code = M.V.CALLS._method(self, host.cls, 0, selected)
        op = next(op for op in M.V.CALLS.IR.stream(code['bytes']) if op['pc'] == 1)
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         original_Context=dict(UID=1, PC=1), diagnostic=dict(canonical_symbol='boom_m4'),
                         caller=dict(original=caller, operation=op, member=raw.member(1)),
                         target=M.V.CALLS._method(self, impl.cls, 0, selected)[0])
        self.sites = {}
        for cls, cp in ((host, 1), (impl, 2)):
            label = f"boom_batch_call_{cls.cls['id']}_{cp}_182"
            self.sites[label] = dict(label=label, caller_class=cls.cls['id'],
                caller_methods=list(cls.cls['method_ids']), class_sha256=cls.cls['origin']['sha256'],
                constant=cp, opcode=182, descriptor='()V', resolved_method=3, diagnostic=None,
                dispatch=dict(symbolic_owner=1, resolved_owner=1, resolved_index=0, interface=False), table=8)
        rows = [dict(receiver=i, target=t, error=0) for i, t in ((2, 4), (3, 5), (4, 6), (5, 7), (6, 5))]
        rows.append(dict(receiver=7, target=None, error=13))
        self.table = dict(id=8, interface=False, rows=rows, resolved_method=3,
                          diagnostic=None, array_target=None)
        self.anchor, self.inner = self.sites
        self.selection = dict(selected_methods=selected,
                              selected_dispatch_sites={self.anchor: deepcopy(self.sites[self.anchor])},
                              selected_dispatch_tables={'8': deepcopy(self.table)}, dispatch_rows_pruned=False)
        self.reader = SimpleNamespace(site=self.sites.__getitem__, table=lambda key: self.table)

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def scan(self):
        with patch.object(M.I, '_cache', return_value=self.reader):
            return M.discover(self, self.selection, self.stop)

    def test_shared_call_site_does_not_select_other_callers(self):
        prior = deepcopy(self.selection)
        result = self.scan()
        self.assertEqual(self.selection, prior)
        self.assertEqual([m['UID'] for m in result['original_method_roots']], [4, 5])
        self.assertEqual([s['site_selected'] for s in result['sites']], [True, False])
        self.assertEqual([s['table_selected'] for s in result['sites']], [True, True])
        self.assertEqual([s['status'] for s in result['dispatch_sources']],
                         ['request', 'request', 'native', 'selected'] * 2)
        self.assertEqual(result['dispatch_sources'][1]['receivers'], [3, 6])
        self.assertEqual(result['sites'][1]['error_rows'], [self.table['rows'][-1]])
        self.assertFalse(result['executed'] or result['linked'] or result['compiled'])

    def test_shared_but_wrong_unselected_caller(self):
        self.files['Host'].bodies[1] = bytes.fromhex('b1')
        with self.assertRaises(ValueError):
            self.scan()

    def test_nested_site_identity(self):
        self.sites[self.inner]['constant'] = 1
        with self.assertRaises(ValueError):
            self.scan()

    def test_declared_slot(self):
        self.sites[self.inner]['dispatch']['resolved_index'] = -1
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_observation(self):
        self.stop['original_Context']['PC'] = 0
        with self.assertRaises(ValueError):
            self.scan()

    def test_retained_rows_must_match(self):
        self.selection['selected_dispatch_tables']['8']['rows'].pop()
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_receiver(self):
        self.table['rows'].pop(0)
        self.selection['selected_dispatch_tables']['8'] = self.table
        with self.assertRaises(ValueError):
            self.scan()

    def test_wrong_nested_implementation(self):
        self.files['Other'].methods[0]['descriptor'] = '(I)V'
        with self.assertRaises(ValueError):
            self.scan()
