"""Exercise mixed inherited dispatch with reusable synthetic class files."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest

from original_entry_dispatch_batch import ClassFile


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-inherited-call-path.py'
spec = importlib.util.spec_from_file_location('test_inherited_path', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class InheritedPath(unittest.TestCase):
    def setUp(self):
        base = ClassFile('p/Base', 10, [(91, 'read', '()V', 4, 'b1')])
        middle = ClassFile('p/Middle', 11, [(92, 'choose', '()V', 1, 'b1')])
        child = ClassFile('p/Child', 12, [(93, 'read', '()V', 1, '2ab600012ab70002' * 2 + 'b1')])
        self.files = {f.name: f for f in (base, middle, child)}
        self.classes = {f.cls['id']: f.cls for f in self.files.values()}
        for f, parent in zip(self.files.values(), [None, base.name, middle.name]):
            f.access = f.cls['access'] = 0x21
            f.parent = parent
        child.refs[1] = dict(owner=child.name, name='choose', descriptor='()V', interface=False)
        child.refs[2] = dict(owner=middle.name, name='read', descriptor='()V', interface=False)
        self.before = dict(selected_methods={'91': base.selection(0), '92': middle.selection(0)},
                           dispatch_rows_pruned=False)
        walker = M.SUPER.B
        root, _, _ = walker._method(self, child.cls, 0, self.before['selected_methods'])
        self.batch = dict(walker.discover_roots(self, self.before, [root]), dispatch_rows_pruned=False)
        self.after = deepcopy(self.before)
        self.after['selected_methods']['93'] = child.selection(0)
        label = 'boom_batch_call_12_1_182'
        binding = dict(caller_class=12, opcode=182, constant=1, descriptor='()V', resolved_method=92,
                       label=label, dispatch=dict(symbolic_owner=12, resolved_owner=11,
                                                 resolved_index=0, interface=False))
        origin = child.cls['origin']['sha256']
        self.after['selected_dispatch_sites'] = {
            label: dict(binding, class_sha256=origin, diagnostic=None, table=8, caller_methods=[93])}
        pcs = [0, 1, 4, 5, 8, 9, 12, 13, 16]
        self.asm = ''.join(f'boom_m93_body_L{pc}:\n' + (' call boom_m91\n' if pc in (5, 13) else '')
                           for pc in pcs)
        self.method = dict(UID=93, Class=12, Class_SHA256=origin, emitted_PCs=pcs,
                           Code_hex=child.bodies[0].hex(), Code_SHA256=child.selection(0)['code_sha256'],
                           assembly_SHA256=sha256(self.asm.encode()).hexdigest(),
                           bindings=[dict(binding, kind='virtual_dispatch', caller_method=93) for _ in range(2)])

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap' and name in self.files:
            return self.files[name].cls

    def qualify(self):
        return M.qualify(self, self.before, self.after, self.batch, [self.method], lambda _: self.asm)

    def test_reused_constants_keep_all_four_positions(self):
        rows = self.qualify()
        self.assertEqual([(r['PC'], r['end_PC']) for r in rows], [(1, 4), (5, 8), (9, 12), (13, 16)])
        self.assertEqual([r['label'] for r in rows], ['boom_batch_call_12_1_182', 'boom_m91'] * 2)
        self.assertEqual(rows[0]['inherited']['method'], 92)
        self.assertEqual(rows[1]['target'], 91)

    def test_inherited_calls_are_rechecked_against_both_original_sites(self):
        calls = [edge for edge in self.batch['calls'] if edge['opcode'] == 183]
        self.assertEqual([(e['PC'], e['kind'], e['superclass_chain']) for e in calls],
                         [(5, 'selected', [11, 10]), (13, 'selected', [11, 10])])
        for key, value in [('target', 92), ('direct_superclass', 10), ('defining_class', 11),
                           ('superclass_chain', [11, 12, 10]), ('kind', 'inherited-or-special-resolution')]:
            original = calls[1][key]
            calls[1][key] = value
            with self.subTest(key=key):
                self.assertRaises(ValueError, self.qualify)
            calls[1][key] = original

    def test_new_inherited_root_is_scheduled_and_qualified_at_both_calls(self):
        del self.before['selected_methods']['91']
        original = self.files['p/Child'].cls
        root, _, _ = M.SUPER.B._method(self, original, 0, self.before['selected_methods'])
        batch = dict(M.SUPER.B.discover_roots(self, self.before, [root]), dispatch_rows_pruned=False)
        self.assertEqual([m['UID'] for m in batch['original_method_roots']], [93, 91])
        plan = M.SUPER.discover(self, self.before, batch)
        self.assertEqual(plan['additional_roots'], [])
        self.assertEqual([(r['PC'], r['target']) for r in plan['calls']], [(5, 91), (13, 91)])
        self.assertEqual(M.SUPER.qualify(plan, [self.method], lambda _: self.asm), plan['calls'])

    def test_omitted_virtual_call_even_with_matching_binding_count(self):
        self.batch['calls'].pop(2)
        self.method['bindings'].pop()
        self.assertRaises(ValueError, self.qualify)

    def test_duplicate_super_position(self):
        self.batch['calls'][3] = deepcopy(self.batch['calls'][1])
        self.assertRaises(ValueError, self.qualify)

    def test_replaced_super_body_after_translation(self):
        self.after['selected_methods']['91']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.qualify)

    def test_missing_virtual_declaration(self):
        del self.after['selected_methods']['92']
        self.assertRaises(ValueError, self.qualify)

    def test_unrelated_call_must_not_be_ignored(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('b60001', 'b80001', 1)
        self.assertRaises(ValueError, self.qualify)

    def test_caller_inventory_mismatch(self):
        self.method['UID'] += 1
        self.assertRaises(ValueError, self.qualify)
