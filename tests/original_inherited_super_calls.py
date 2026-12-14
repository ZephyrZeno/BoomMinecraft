"""Check inherited invokespecial discovery with synthetic, source-backed classes."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-inherited-super-calls.py'
spec = importlib.util.spec_from_file_location('test_super_calls', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InheritedSuperCalls(unittest.TestCase):
    def setUp(self):
        self.base = ClassFile('lib/Base', 0, [(3, 'read', '()V', 4, 'b1')])
        self.middle = ClassFile('lib/Middle', 1, [])
        self.child = ClassFile('app/Child', 2, [(7, 'read', '()V', 1, '2a b70002 2a b70002 b1')])
        self.files = {f.name: f for f in [self.base, self.middle, self.child]}
        for f, parent in zip(self.files.values(), [None, self.base.name, self.middle.name]):
            f.access = f.cls['access'] = 0x21
            f.parent = parent
        self.child.refs[2] = dict(owner=self.middle.name, name='read', descriptor='()V', interface=False)
        self.selection = dict(selected_methods={'3': self.base.selection(0)}, dispatch_rows_pruned=False)
        self.assembly = ''.join(f'boom_m7_body_L{pc}:\n' + ('    call boom_m3\n' if pc in (1, 5) else '')
                                for pc in [0, 1, 4, 5, 8])

    def lookup(self, loader, owner):
        if owner in self.files and self.files[owner].cls['origin']['loader'] == loader:
            return self.files[owner].cls

    def raw(self, cls):
        return self.files[cls['name']]

    def batch(self):
        target, _, _ = M.B._method(self, self.child.cls, 0, self.selection['selected_methods'])
        return dict(M.B.discover_roots(self, self.selection, [target]), dispatch_rows_pruned=False)

    def plan(self, batch=None):
        return M.discover(self, self.selection, self.batch() if batch is None else batch)

    def qualify(self, text, **changes):
        result = dict(UID=7, Code_SHA256=self.child.selection(0)['code_sha256'],
                      emitted_PCs=[0, 1, 4, 5, 8], assembly_SHA256=sha256(text.encode()).hexdigest())
        return M.qualify(self.plan(), [dict(result, **changes)], lambda method: text)

    def test_protected_ancestor_selected_at_both_positions(self):
        previous = deepcopy(self.selection)
        calls = self.qualify(self.assembly)
        self.assertEqual([(r['PC'], r['end_PC'], r['label']) for r in calls],
                         [(1, 4, 'boom_m3'), (5, 8, 'boom_m3')])
        self.assertEqual([item['class_id'] for item in calls[0]['chain']], [1, 0])
        self.assertEqual(previous, self.selection)

    def test_unselected_ancestor_scheduled_once(self):
        self.selection['selected_methods'].clear()
        plan = self.plan()
        self.assertEqual([r['UID'] for r in plan['additional_roots']], [3])
        self.assertFalse(plan['execution_inferred'])
        self.assertRaises(ValueError, self.qualify, self.assembly)

    def test_direct_declaration_stays_with_standard_walker(self):
        self.child.parent = self.child.refs[2]['owner'] = self.base.name
        self.assertEqual(self.plan()['calls'], [])

    def test_resolution_stops_at_inaccessible_or_non_instance_method(self):
        self.selection['selected_methods'].clear()
        for access in (0, 2, 8, 0x100, 0x400):
            with self.subTest(access=access):
                self.base.methods[0]['access'] = access
                self.assertRaises(ValueError, self.plan)

    def test_wrong_class_or_loader(self):
        for key, val in [('generated', True), ('loader', 'platform')]:
            with self.subTest(key=key):
                origin = self.base.cls['origin']
                self.base.cls['origin'] = dict(origin, **{key: val})
                self.assertRaises(ValueError, self.plan)
                self.base.cls['origin'] = origin

    def test_lookup_cycle(self):
        self.middle.parent = self.child.name
        self.assertRaises(ValueError, self.plan)

    def test_missing_or_duplicate_call(self):
        batch = self.batch()
        edge = batch['calls'].pop()
        self.assertRaises(ValueError, self.plan, batch)
        batch['calls'].extend([edge, edge])
        self.assertRaises(ValueError, self.plan, batch)

    def test_no_class_fallback_for_interface_or_constructor(self):
        self.child.refs[2]['interface'] = True
        self.assertRaises(ValueError, self.plan)
        self.child.refs[2].update(interface=False, name='<init>')
        self.assertRaises(ValueError, self.plan)

    def test_selected_code_mismatch(self):
        self.base.bodies[0] = bytes.fromhex('00 b1')
        self.assertRaises(ValueError, self.plan)

    def test_artifact_mismatch(self):
        for changes in (dict(assembly_SHA256='0' * 64), dict(Code_SHA256='0' * 64), dict(emitted_PCs=[1, 4])):
            with self.subTest(changes=changes):
                self.assertRaises(ValueError, self.qualify, self.assembly, **changes)

    def test_wrong_target_repeated_or_missing_instruction(self):
        for replacement in ('call boom_m7', 'call boom_m3\n    call boom_m3', '; call boom_m3'):
            with self.subTest(replacement=replacement):
                self.assertRaises(ValueError, self.qualify, self.assembly.replace('call boom_m3', replacement, 1))
