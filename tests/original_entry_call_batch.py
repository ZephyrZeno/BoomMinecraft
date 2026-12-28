"""Original bytecode dependency batches from a single unresolved entry."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/original-entry-call-batch.py'
spec = importlib.util.spec_from_file_location('entry_call_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class Fixture:
    name = 'app/T'
    access = 1

    def __init__(self):
        self.origin = dict(loader='vanilla-application', sha256='f' * 64)
        self.cls = dict(origin=self.origin, id=1, name=self.name, access=self.access, method_ids=[10, 11, 12])
        self.methods = [dict(name='root', descriptor='()V', access=9),
                        dict(name='child', descriptor='()V', access=9),
                        dict(name='last', descriptor='()V', access=9)]
        self.bodies = [bytes.fromhex('b80002 b80002 b1'), bytes.fromhex('b80001 b80003 b1'), b'\xb1']

    def raw(self, cls):
        return self

    def lookup(self, loader, name):
        return self.cls if (loader, name) == (self.origin['loader'], self.name) else None

    def code(self, method):
        body = self.bodies[self.methods.index(method)]
        return None if body is None else dict(bytes=body)

    def member(self, index):
        method = self.methods[index - 1]
        return dict(owner=self.name, name=method['name'], descriptor=method['descriptor'])


class EntryCalls(unittest.TestCase):
    def setUp(self):
        self.src = Fixture()
        self.selection = dict(selected_methods={})
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True,
                         diagnostic=dict(canonical_symbol='boom_m10'))
        self.root(self.src.bodies[0])

    def root(self, body):
        self.src.bodies[0] = body
        self.stop['target'] = dict(UID=10, ClassID=1, Class=self.src.name, origin=copy.deepcopy(self.src.origin),
            name='root', descriptor='()V', access=9, Code_length=len(body),
            Code_SHA256=hashlib.sha256(body).hexdigest(), already_selected_Code=False)

    def discover(self, **kwargs):
        return M.discover(self.src, self.selection, self.stop, **kwargs)

    def test_resolution_walk_polymorphic_native_keeps_call_site_descriptor(self):
        declaration = '([Ljava/lang/Object;)Ljava/lang/Object;'
        op = dict(opcode=182, pc=3, operand=dict(Constant=2))
        for owner, name in [('MethodHandle', 'invoke'), ('MethodHandle', 'invokeExact'), ('VarHandle', 'get')]:
            with self.subTest(owner=owner, name=name):
                self.src.name = self.src.cls['name'] = 'java/lang/invoke/' + owner
                self.src.origin.update(loader='bootstrap', source_id='jdk:java.base')
                self.src.methods[1] = dict(name=name, descriptor=declaration, access=0x191)
                self.src.bodies[1] = None
                ref = dict(owner=self.src.name, name=name, descriptor='(I)Ljava/lang/Object;', interface=False)
                self.src.member = lambda index: ref
                caller = dict(self.stop['target'], origin=self.src.origin, Class=self.src.name)
                edge, body = M._resolve(self.src, {}, caller, self.src, op)
                self.assertIsNone(body)
                self.assertEqual(edge, dict(PC=3, opcode=182, constant=2, member=ref,
                    kind='signature-polymorphic-native', target=11, defining_class=1,
                    declaration_descriptor=declaration))
                for change in (dict(loader='platform'), dict(source_id='library'), dict(transformed=True)):
                    original = self.src.origin.copy()
                    self.src.origin.update(change)
                    edge, _ = M._resolve(self.src, {}, caller, self.src, op)
                    self.assertEqual(edge['kind'], 'inherited-or-special-resolution')
                    self.src.origin.clear()
                    self.src.origin.update(original)
                self.src.methods[1]['access'] = 0x199
                self.assertRaises(ValueError, M._resolve, self.src, {}, caller, self.src, op)
                self.src.methods[1]['access'] = 0x111
                self.assertEqual(M._resolve(self.src, {}, caller, self.src, op)[0]['kind'],
                                 'inherited-or-special-resolution')

    def test_multiple_roots_precede_shared_direct_calls(self):
        first = self.stop['target']
        last, _, _ = M._method(self.src, self.src.cls, 2, {})
        roots = [first, last]
        result = M.discover_roots(self.src, self.selection, roots)
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [10, 12, 11])
        self.assertEqual(len(result['calls']), 4)
        partial = M.discover_roots(self.src, self.selection, roots, max_methods=2)
        self.assertEqual(partial['deferred_UIDs'], [11])
        self.assertFalse(partial['linked'] or partial['executed'])

    def test_all_roots_checked_before_applying_batch_limit(self):
        first = self.stop['target']
        last, _, _ = M._method(self.src, self.src.cls, 2, {})
        for targets in ([], [first, first], [first, dict(last, Code_SHA256='0'*64)]):
            with self.subTest(targets=targets), self.assertRaises(ValueError):
                M.discover_roots(self.src, self.selection, targets, max_methods=1)

    def test_cycle_keeps_all_sites_without_recompiling(self):
        batch = self.discover()
        self.assertEqual([r['UID'] for r in batch['original_method_roots']], [10, 11, 12])
        self.assertEqual([(e['caller'], e['PC'], e['target']) for e in batch['calls']],
                         [(10, 0, 11), (10, 3, 11), (11, 0, 10), (11, 3, 12)])
        self.assertEqual(batch['deferred_UIDs'], [])
        for key in ('compiled', 'linked', 'executed', 'full_game_ready'):
            self.assertFalse(batch[key])

    def test_limit_preserves_pending_uid(self):
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [11])
        self.assertEqual(self.discover(max_methods=2)['deferred_UIDs'], [12])
        for invalid in (0, True, -1):
            with self.assertRaises(ValueError):
                self.discover(max_methods=invalid)

    def test_method_identity_and_digest(self):
        actual = self.stop['target']
        for field, value in [('Code_SHA256', '0' * 64), ('UID', 11), ('descriptor', '(I)V'), ('ClassID', 4)]:
            self.stop['target'] = dict(actual, **{field: value})
            with self.assertRaises(ValueError):
                self.discover()
        self.stop['target'] = actual
        self.stop['diagnostic']['canonical_symbol'] = 'boom_m11'
        with self.assertRaises(ValueError):
            self.discover()

    def test_selected_callee_must_match_source(self):
        self.selection['selected_methods']['11'] = dict(class_id=1, name='child', descriptor='()V',
            code_sha256=hashlib.sha256(self.src.bodies[1]).hexdigest(), source_sha256=self.src.origin['sha256'])
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['selected', 'selected'])
        self.selection['selected_methods']['11']['code_sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            self.discover()

    def test_unresolved_edges_are_not_roots(self):
        self.root(bytes.fromhex('b90002 0100 ba0002 0000 b1'))
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['interface-dispatch', 'invokedynamic'])

    def test_native_remains_explicit(self):
        self.src.methods[1]['access'] |= 0x100
        self.src.bodies[1] = None
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['native', 'native'])

    def test_virtual_requires_final_or_private_target(self):
        self.root(bytes.fromhex('b60002 b1'))
        self.src.methods[1]['access'] = 1
        self.assertEqual(self.discover()['calls'][0]['kind'], 'virtual-dispatch')
        for access in (2, 17):
            self.src.methods[1]['access'] = access
            self.assertEqual(self.discover()['calls'][0]['kind'], 'original-code')

    def test_nonprivate_special_retains_resolution(self):
        self.root(bytes.fromhex('b70002 b1'))
        self.src.methods[1]['access'] = 1
        self.assertEqual(self.discover()['calls'][0]['kind'], 'special-resolution')

    def test_explicit_super_call_preserves_source_identity_and_reuses_code(self):
        parent = self.super_call()
        batch = self.discover()
        self.assertEqual([r['UID'] for r in batch['original_method_roots']], [10, 20])
        self.assertEqual([e['direct_superclass'] for e in batch['calls']], [2, 2])
        self.assertEqual([e['target'] for e in batch['calls']], [20, 20])
        self.assertEqual(batch['calls'][0]['kind'], 'original-code')
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])
        self.selection['selected_methods']['20'] = dict(class_id=2, name='parent', descriptor='()V',
            code_sha256=hashlib.sha256(parent.bodies[0]).hexdigest(), source_sha256=parent.origin['sha256'])
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['selected', 'selected'])

    def super_call(self, *, symbolic='lib/Base', direct='lib/Base', interface=False, access=4):
        self.src.parent = direct
        self.src.access = self.src.cls['access'] = 0x21
        parent = Fixture()
        parent.name = parent.cls['name'] = symbolic
        parent.cls.update(id=2, method_ids=[20])
        parent.methods = [dict(name='parent', descriptor='()V', access=access)]
        parent.bodies = [None if access & 0x500 else b'\xb1']
        self.src.lookup = lambda loader, name: parent.cls if name == symbolic else self.src.cls
        self.src.raw = lambda cls: parent if cls['id'] == 2 else self.src
        self.src.member = lambda index: dict(owner=symbolic, name='parent', descriptor='()V', interface=interface)
        self.root(bytes.fromhex('2a b70001 2a b70001 b1'))
        self.src.methods[0]['access'] = self.stop['target']['access'] = 1
        return parent

    def default_call(self, *, host_access=0x601, direct='lib/Base', interface=True, access=1):
        parent = self.super_call(direct='java/lang/Object', interface=interface, access=access)
        parent.access = parent.cls['access'] = 0x601
        self.src.access = self.src.cls['access'] = host_access
        self.src.interfaces = self.src.cls['interfaces'] = [direct]
        return parent

    def test_direct_superinterface_default_keeps_call_sites_and_deduplicates_body(self):
        for host_access in (0x21, 0x601):
            with self.subTest(host_access=host_access):
                self.default_call(host_access=host_access)
                plan = self.discover()
                self.assertEqual([r['UID'] for r in plan['original_method_roots']], [10, 20])
                self.assertEqual([(e['PC'], e['kind'], e['direct_superinterface'], e['target'])
                                  for e in plan['calls']], [(1, 'original-code', 2, 20), (5, 'original-code', 2, 20)])
                self.assertFalse(any('direct_superclass' in e for e in plan['calls']))

    def test_direct_superinterface_selected_body_must_match(self):
        parent = self.default_call()
        row = dict(class_id=2, name='parent', descriptor='()V', code_sha256=hashlib.sha256(b'\xb1').hexdigest(),
                   source_sha256=parent.origin['sha256'])
        self.selection['selected_methods']['20'] = row
        plan = self.discover()
        self.assertEqual([r['UID'] for r in plan['original_method_roots']], [10])
        self.assertEqual([e['kind'] for e in plan['calls']], ['selected', 'selected'])
        row['code_sha256'] = '0' * 64
        self.assertRaisesRegex(ValueError, 'Existing method selection', self.discover)

    def test_superinterface_does_not_infer_indirect_abstract_or_mistagged_targets(self):
        for options in (dict(direct='lib/Middle'), dict(access=0x401), dict(interface=False), dict(access=0)):
            with self.subTest(options=options):
                self.default_call(**options)
                plan = self.discover()
                self.assertEqual([r['UID'] for r in plan['original_method_roots']], [10])
                self.assertEqual([e['kind'] for e in plan['calls']], ['special-resolution'] * 2)
        parent = self.default_call()
        parent.methods[0]['name'] = 'unrelated'
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_direct_superinterface_rechecks_class_inventory(self):
        self.default_call()
        self.src.cls['interfaces'] = ['lib/Middle']
        self.assertRaisesRegex(ValueError, 'direct superinterface inventory', self.discover)
        self.src.interfaces = self.src.cls['interfaces'] = ['lib/Base'] * 2
        self.assertRaisesRegex(ValueError, 'direct superinterface inventory', self.discover)

    def test_super_call_does_not_guess_inherited_or_interface_resolution(self):
        for options in [dict(direct='lib/Intermediate'), dict(interface=True), dict(access=0)]:
            self.super_call(**options)
            with self.subTest(options=options):
                self.assertEqual(self.discover()['calls'][0]['kind'], 'special-resolution')
        parent = self.super_call()
        parent.methods[0]['name'] = 'unrelated'
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def inherited_special(self, access=4):
        base = self.super_call(symbolic='app/Middle', direct='app/Middle', access=access)
        base.name = base.cls['name'] = 'app/Base'
        base.cls.update(id=3, method_ids=[30])
        middle = Fixture()
        middle.name = middle.cls['name'] = 'app/Middle'
        middle.parent = base.name
        middle.cls.update(id=2, method_ids=[20])
        middle.methods = [dict(name='parent', descriptor='(I)V', access=1)]
        middle.bodies = [b'\xb1']
        self.hierarchy = [self.src, middle, base]
        self.src.lookup = lambda loader, name: next((r.cls for r in self.hierarchy if r.name == name), None)
        self.src.raw = lambda cls: next(r for r in self.hierarchy if r.cls is cls)
        return middle, base

    def static_chain(self, flags=12):
        middle, base = self.inherited_special(flags)
        self.src.methods[0]['access'] = 9
        self.root(bytes.fromhex('b80001 b80001 b1'))
        return middle, base

    def test_callback_imports_static_method_resolves_the_declaring_class(self):
        for flags in (8, 9, 12, 28):
            with self.subTest(flags=flags):
                self.static_chain(flags)
                batch = self.discover()
                self.assertEqual([m['UID'] for m in batch['original_method_roots']], [10, 30])
                for call in batch['calls']:
                    self.assertEqual((call['target'], call['defining_class'], call['member']['owner']),
                                     (30, 3, 'app/Middle'))
                self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [30])

    def test_callback_imports_protected_static_can_use_own_symbolic_type(self):
        middle, base = self.static_chain()
        base.name = base.cls['name'] = middle.parent = 'other/Base'
        self.assertNotIn('target', self.discover()['calls'][0])
        self.src.member = lambda cp: dict(owner=self.src.name, name='parent', descriptor='()V', interface=False)
        self.assertEqual(self.discover()['calls'][0]['target'], 30)
        base.methods[0]['access'] = 8
        self.assertNotIn('target', self.discover()['calls'][0])

    def test_callback_imports_static_stops_on_shadow_or_invalid_parent(self):
        for flags in (1, 10, 0x109):
            self.static_chain(flags)
            self.assertNotIn('target', self.discover()['calls'][0])
        middle, base = self.static_chain()
        middle.methods[0].update(descriptor='()V', access=1)
        blocked = self.discover()['calls'][0]
        self.assertEqual((blocked['kind'], blocked['target']), ('incompatible-invocation', 20))
        middle, base = self.static_chain()
        base.origin['loader'] = 'platform'
        self.assertNotIn('target', self.discover()['calls'][0])
        middle, base = self.static_chain()
        middle.parent = middle.name
        self.assertNotIn('target', self.discover()['calls'][0])
        middle, base = self.static_chain()
        middle.origin['transformed'] = True
        self.assertNotIn('target', self.discover()['calls'][0])

    def test_inherited_special_keeps_symbolic_owner_and_first_definition(self):
        self.inherited_special()
        result = self.discover()
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [10, 30])
        self.assertEqual([e['PC'] for e in result['calls']], [1, 5])
        for edge in result['calls']:
            self.assertEqual(edge['member']['owner'], 'app/Middle')
            self.assertEqual(edge['superclass_chain'], [2, 3])
            self.assertEqual((edge['direct_superclass'], edge['defining_class'], edge['target']), (2, 3, 30))
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [30])

    def test_inherited_special_selected_code_must_match_ancestor(self):
        _, base = self.inherited_special()
        selected = dict(class_id=3, name='parent', descriptor='()V', source_sha256=base.origin['sha256'],
                        code_sha256=hashlib.sha256(base.bodies[0]).hexdigest())
        self.selection['selected_methods']['30'] = selected
        self.assertEqual([e['kind'] for e in self.discover()['calls']], ['selected', 'selected'])
        for key, value in [('class_id', 2), ('source_sha256', '0' * 64), ('code_sha256', '0' * 64)]:
            self.selection['selected_methods']['30'] = dict(selected, **{key: value})
            self.assertRaises(ValueError, self.discover)

    def test_inherited_special_stops_at_ineligible_declaration(self):
        for flags in (0, 2, 8, 9, 33, 257, 1025):
            with self.subTest(flags=flags):
                _, base = self.inherited_special(flags)
                base.parent = 'app/Higher'
                higher = copy.deepcopy(base)
                higher.name = higher.cls['name'] = base.parent
                higher.cls.update(id=4, method_ids=[40])
                higher.methods[0]['access'] = 1
                higher.bodies = [b'\xb1']
                self.hierarchy.append(higher)
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_inherited_special_uses_child_loader_at_each_step(self):
        middle, base = self.inherited_special(1)
        middle.origin['loader'] = base.origin['loader'] = 'platform'
        lookup = self.src.lookup
        self.src.lookup = lambda loader, name: (None if name == base.name and loader != 'platform'
                                                 else lookup(loader, name))
        self.assertEqual(self.discover()['calls'][0]['target'], 30)
        base.methods[0]['access'] = 4
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_inherited_special_rejects_missing_cyclic_and_generated_chains(self):
        for name in ('app/Absent', 'app/Middle', 'app/T'):
            middle, _ = self.inherited_special()
            middle.parent = name
            self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        for index in (1, 2):
            self.inherited_special()
            self.hierarchy[index].origin['generated'] = True
            self.assertNotIn('target', self.discover()['calls'][0])

    def test_inherited_special_requires_matching_classes_and_unambiguous_declarations(self):
        middle, base = self.inherited_special()
        middle.cls['method_ids'].clear()
        self.assertRaises(ValueError, self.discover)
        _, base = self.inherited_special()
        base.methods.append(base.methods[0].copy())
        base.cls['method_ids'].append(31)
        self.assertRaises(ValueError, self.discover)

    def test_inherited_special_excludes_constructors_interfaces_and_other_owners(self):
        for name, interface in [('<init>', False), ('<clinit>', False), ('parent', True)]:
            middle, base = self.inherited_special()
            base.methods[0]['name'] = name
            self.src.member = lambda index: dict(owner=middle.name, name=name, descriptor='()V', interface=interface)
            self.assertNotIn('target', self.discover()['calls'][0])
        for access in (0, 17, 513):
            middle, _ = self.inherited_special()
            middle.cls['access'] = middle.access = access
            self.assertNotIn('target', self.discover()['calls'][0])
        self.inherited_special()
        self.src.parent = 'app/Other'
        self.assertNotIn('target', self.discover()['calls'][0])

    def test_package_super_call_requires_same_runtime_package(self):
        parent = self.super_call(symbolic='app/Base', direct='app/Base', access=0)
        self.assertEqual(self.discover()['calls'][0]['kind'], 'original-code')
        parent.origin['loader'] = 'platform'
        self.assertEqual(self.discover()['calls'][0]['kind'], 'special-resolution')

    def test_super_call_requires_explicit_class_evidence(self):
        parent = self.super_call(access=1)
        self.assertEqual(self.discover()['calls'][0]['kind'], 'original-code')
        parent.access = parent.cls['access'] = 0x601
        self.assertEqual(self.discover()['calls'][0]['kind'], 'special-resolution')
        self.super_call()
        self.src.access = self.src.cls['access'] = 1
        self.assertEqual(self.discover()['calls'][0]['kind'], 'special-resolution')

    def test_super_call_keeps_non_code_edges_separate(self):
        for access, kind in [(0x101, 'native'), (0x401, 'abstract'), (9, 'incompatible-invocation')]:
            self.super_call(access=access)
            result = self.discover()
            self.assertEqual([r['UID'] for r in result['original_method_roots']], [10])
            self.assertEqual(result['calls'][0]['kind'], kind)

    def inherited_call(self, *, access=1, interface=False, owner='lib/Base'):
        parent = self.super_call(symbolic=owner, direct=owner, access=access)
        self.src.access = self.src.cls['access'] = 0x30
        self.src.member = lambda index: dict(owner=self.src.name, name='parent', descriptor='()V',
                                             interface=interface)
        self.root(bytes.fromhex('2a b60001 b1'))
        self.src.methods[0]['access'] = self.stop['target']['access'] = 1
        return parent

    def test_final_receiver_keeps_its_identity_and_the_defining_class(self):
        parent = self.inherited_call()
        batch = self.discover()
        self.assertEqual([m['UID'] for m in batch['original_method_roots']], [10, 20])
        edge, = batch['calls']
        self.assertEqual((edge['opcode'], edge['PC'], edge['final_receiver']), (182, 1, 1))
        self.assertEqual((edge['defining_class'], edge['target'], edge['kind']), (2, 20, 'original-code'))
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])
        self.selection['selected_methods']['20'] = dict(class_id=2, name='parent', descriptor='()V',
            code_sha256=hashlib.sha256(parent.bodies[0]).hexdigest(), source_sha256=parent.origin['sha256'])
        self.assertEqual(self.discover()['calls'][0]['kind'], 'selected')
        parent.bodies[0] = bytes.fromhex('00 b1')
        self.assertRaises(ValueError, self.discover)

    def test_final_receiver_inherits_package_method_from_abstract_class(self):
        for access in (0, 1, 4, 0x10):
            with self.subTest(access=access):
                parent = self.inherited_call(access=access, owner='app/Base')
                parent.access = parent.cls['access'] = 0x420
                batch = self.discover()
                self.assertEqual([r['UID'] for r in batch['original_method_roots']], [10, 20])
                edge, = batch['calls']
                self.assertEqual((edge['final_receiver'], edge['defining_class'], edge['target']), (1, 2, 20))
                self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])

    def test_inherited_package_access_requires_same_defining_loader(self):
        for owner, loader in [('app/Base', 'platform'), ('app/sub/Base', 'vanilla-application')]:
            for parent_access, access in [(0x21, 0), (0x20, 1)]:
                with self.subTest(owner=owner, loader=loader, access=access):
                    parent = self.inherited_call(access=access, owner=owner)
                    parent.access = parent.cls['access'] = parent_access
                    parent.origin['loader'] = loader
                    edge, = self.discover()['calls']
                    self.assertEqual(edge['kind'], 'inherited-or-special-resolution')
                    self.assertNotIn('final_receiver', edge)

    def test_package_access_does_not_prove_a_fixed_virtual_target(self):
        for access in (2, 8, 0x100, 0x400):
            with self.subTest(access=access):
                self.inherited_call(access=access, owner='app/Base')
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        self.inherited_call(access=0, owner='app/Base')
        self.src.access = self.src.cls['access'] = 0x20
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_local_override_wins_over_same_package_parent(self):
        self.inherited_call(access=0, owner='app/Base')
        self.src.methods[1].update(name='parent', access=0)
        self.src.bodies[1] = b'\xb1'
        edge, = self.discover()['calls']
        self.assertEqual((edge['target'], edge['defining_class']), (11, 1))
        self.assertNotIn('final_receiver', edge)

    def test_discovery_own_final_class_inherits_overridable_protected_method(self):
        self.inherited_call(access=4)
        self.src.cls['superclass'] = self.src.parent
        edge, = self.discover()['calls']
        self.assertEqual((edge['final_receiver'], edge['defining_class'], edge['target']), (1, 2, 20))
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])
        self.src.access = self.src.cls['access'] = 0x21
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_protected_final_on_own_receiver_enqueues_the_parent_body(self):
        self.inherited_call(access=0x14)
        self.src.access = self.src.cls['access'] = 0x20
        result = self.discover()
        edge, = result['calls']
        self.assertEqual((edge['protected_final_receiver'], edge['defining_class'], edge['target']), (1, 2, 20))
        self.assertNotIn('final_receiver', edge)
        self.assertEqual([r['UID'] for r in result['original_method_roots']], [10, 20])
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])

    def test_protected_final_requires_an_instance_method_with_code(self):
        for flags in (4, 0x1c, 0x114, 0x414):
            self.inherited_call(access=flags)
            self.src.access = self.src.cls['access'] = 0x20
            self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_concrete_code_in_abstract_caller_can_use_protected_final_parent(self):
        parent = self.inherited_call(access=0x14, owner='app/Base')
        self.src.access = self.src.cls['access'] = parent.access = parent.cls['access'] = 0x420
        batch = self.discover()
        edge, = batch['calls']
        self.assertEqual((edge['kind'], edge['protected_final_receiver'], edge['defining_class']),
                         ('original-code', 1, 2))
        self.assertEqual([m['UID'] for m in batch['original_method_roots']], [10, 20])
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])

    def test_abstract_caller_cannot_devirtualize_overridable_methods(self):
        for access in (1, 4, 0x414, 0x114):
            with self.subTest(access=access):
                self.inherited_call(access=access)
                self.src.access = self.src.cls['access'] = 0x421
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_package_final_requires_same_defining_loader_and_package(self):
        parent = self.inherited_call(access=0x10, owner='app/Base')
        self.src.access = self.src.cls['access'] = 0x21
        edge, = self.discover()['calls']
        self.assertEqual((edge['package_final_receiver'], edge['target']), (1, 20))
        parent.origin['loader'] = 'platform'
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        self.inherited_call(access=0x10, owner='other/Base')
        self.src.access = self.src.cls['access'] = 0x21
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_invalid_final_abstract_receiver_or_interface(self):
        for flags in (0x430, 0x601):
            with self.subTest(flags=flags):
                self.inherited_call(access=0x14)
                self.src.access = self.src.cls['access'] = flags
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_overridable_or_different_receiver_keeps_dynamic_resolution(self):
        self.inherited_call()
        self.src.access = self.src.cls['access'] = 0x20
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        self.inherited_call(interface=True)
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        self.inherited_call()
        self.src.methods[1].update(name='parent', access=1)
        self.src.bodies[1] = b'\xb1'
        edge, = self.discover()['calls']
        self.assertEqual(edge['target'], 11)
        self.assertNotIn('final_receiver', edge)

    def test_no_direct_binding_without_accessible_original_parent_code(self):
        for access in (0, 2, 4, 9, 0x101, 0x401):
            with self.subTest(access=access):
                self.inherited_call(access=access)
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        for flags in (0x20, 0x11, 0x601):
            parent = self.inherited_call()
            parent.access = parent.cls['access'] = flags
            with self.subTest(flags=flags):
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        parent = self.inherited_call()
        parent.origin['generated'] = True
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def ancestor_call(self, *, access=1, middle_name='lib/Middle', owner='lib/Base'):
        base = self.inherited_call(access=access, owner=owner)
        middle = Fixture()
        middle.name = middle.cls['name'] = middle_name
        middle.cls.update(id=3, method_ids=[30])
        middle.methods = [dict(name='other', descriptor='()V', access=1)]
        middle.bodies = [b'\xb1']
        self.src.parent, middle.parent = middle.name, base.name
        classes = (self.src, middle, base)
        self.src.lookup = lambda loader, name: next((r.cls for r in classes if r.name == name), None)
        self.src.raw = lambda cls: next(r for r in classes if r.cls is cls)
        return middle, base

    def test_final_receiver_uses_ancestor_code(self):
        middle, base = self.ancestor_call()
        base.access = base.cls['access'] = 0x421
        edge, = self.discover()['calls']
        self.assertEqual((edge['final_receiver'], edge['defining_class'], edge['target']), (1, 2, 20))
        self.assertEqual(edge['member']['owner'], self.src.name)
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])

    def test_resolution_walk_protected_final_through_public_cross_package_bases(self):
        middle, base = self.ancestor_call(access=0x14)
        self.src.access = self.src.cls['access'] = 0x21
        middle.access = middle.cls['access'] = 0x421
        base.access = base.cls['access'] = 0x421
        edge, = self.discover()['calls']
        self.assertEqual((edge['protected_final_receiver'], edge['defining_class'], edge['target']), (1, 2, 20))
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])
        for flags in (4, 0x10, 0x12, 0x1c, 0x114):
            base.methods[0]['access'] = flags
            self.assertNotIn('target', self.discover()['calls'][0])
        base.methods[0]['access'] = 0x14
        middle.methods[0].update(name='parent', access=4)
        self.assertNotIn('target', self.discover()['calls'][0])
        middle.methods[0]['name'] = 'other'
        middle.access = middle.cls['access'] = 0x420
        self.assertNotIn('target', self.discover()['calls'][0])

    def test_discovery_package_final_through_same_loader_ancestors(self):
        middle, base = self.ancestor_call(access=0x10, middle_name='app/Middle', owner='app/Base')
        for node in (self.src, middle, base):
            node.access = node.cls['access'] = 0x420
        edge, = self.discover()['calls']
        self.assertEqual((edge['package_final_receiver'], edge['defining_class'], edge['target']), (1, 2, 20))
        base.methods[0]['access'] = 0
        self.assertNotIn('target', self.discover()['calls'][0])
        base.methods[0]['access'] = 0x10
        middle.origin['loader'] = 'platform'
        self.assertNotIn('target', self.discover()['calls'][0])

    def external_receiver(self, access=1):
        receiver, base = self.ancestor_call(access=access)
        self.src.access = self.src.cls['access'] = 0x21
        self.src.parent = 'java/lang/Object'
        receiver.access = receiver.cls['access'] = 0x31
        self.src.member = lambda index: dict(owner=receiver.name, name='parent',
                                             descriptor='()V', interface=False)
        return receiver, base

    def final_default_call(self, access=1):
        receiver, interface = self.external_receiver(access)
        root = Fixture()
        root.name = 'java/lang/Object'
        root.parent, root.interfaces, root.methods = '', [], []
        root.origin['loader'] = 'bootstrap'
        root.cls.update(id=4, name=root.name, method_ids=[])
        receiver.parent = interface.parent = root.name
        receiver.interfaces, interface.interfaces = [interface.name], []
        interface.access = interface.cls['access'] = 0x601
        for raw in (receiver, interface):
            raw.cls.update(interfaces=raw.interfaces.copy(), superclass=raw.parent)
        classes = (self.src, receiver, interface, root)
        self.src.lookup = lambda loader, name: next((r.cls for r in classes if r.name == name), None)
        self.src.raw = lambda cls: next(r for r in classes if r.cls is cls)
        return receiver, interface, root

    def test_default_on_final_class_retains_symbolic_and_declaring_owners(self):
        receiver, interface, _ = self.final_default_call()
        batch = self.discover()
        edge, = batch['calls']
        self.assertEqual((edge['member']['owner'], edge['member']['interface']), (receiver.name, False))
        self.assertEqual((edge['final_receiver'], edge['default_interface']), (3, 2))
        self.assertEqual((edge['defining_class'], edge['target'], edge['kind']), (2, 20, 'original-code'))
        self.assertEqual([m['UID'] for m in batch['original_method_roots']], [10, 20])
        self.selection['selected_methods']['20'] = dict(class_id=2, name='parent', descriptor='()V',
            source_sha256=interface.origin['sha256'], code_sha256=hashlib.sha256(b'\xb1').hexdigest())
        self.assertEqual(self.discover()['calls'][0]['kind'], 'selected')

    def test_default_on_final_class_requires_public_instance_code(self):
        for access in (0, 2, 4, 9, 17, 0x21, 0x101, 0x401):
            with self.subTest(access=access):
                self.final_default_call(access)
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_default_on_final_class_leaves_complex_graphs_unresolved(self):
        for index in (0, 1):
            classes = self.final_default_call()
            raw = classes[index]
            raw.interfaces.append('app/Other')
            raw.cls['interfaces'] = raw.interfaces.copy()
            self.assertNotIn('target', self.discover()['calls'][0])
        receiver, _, _ = self.final_default_call()
        receiver.access = receiver.cls['access'] = 0x21
        self.assertNotIn('target', self.discover()['calls'][0])

    def test_default_on_final_class_checks_origin_and_inventory(self):
        for origin in (dict(generated=True), dict(loader='platform')):
            _, interface, _ = self.final_default_call()
            interface.origin.update(origin)
            self.assertNotIn('target', self.discover()['calls'][0])
        _, interface, _ = self.final_default_call()
        interface.cls['method_ids'].clear()
        self.assertRaises(ValueError, self.discover)

    def test_default_on_final_class_never_bypasses_class_declaration(self):
        _, interface, root = self.final_default_call()
        root.methods = interface.methods
        root.bodies = interface.bodies
        root.cls['method_ids'] = [40]
        edge, = self.discover()['calls']
        self.assertEqual(edge['target'], 40)
        self.assertNotIn('default_interface', edge)

    def multiple_interfaces(self):
        receiver, interface, root = self.final_default_call()
        record = Fixture()
        record.name, record.access = 'java/lang/Record', 0x421
        record.origin['loader'] = 'bootstrap'
        record.interfaces, record.parent, record.methods = [], root.name, []
        record.cls.update(id=5, name=record.name, access=record.access, method_ids=[],
                          interfaces=[], superclass=root.name)
        peer = copy.deepcopy(interface)
        peer.name, peer.methods = 'lib/Peer', []
        peer.cls.update(id=6, name=peer.name, method_ids=[])
        receiver.parent = receiver.cls['superclass'] = record.name
        receiver.interfaces = [peer.name, interface.name]
        receiver.cls['interfaces'] = receiver.interfaces.copy()
        classes = (self.src, receiver, record, root, interface, peer)
        self.src.lookup = lambda loader, name: next((r.cls for r in classes if r.name == name), None)
        self.src.raw = lambda cls: next(r for r in classes if r.cls is cls)
        return receiver, record, interface, peer

    def test_default_graph_resolves_one_declaration_across_record_and_interfaces(self):
        receiver, _, interface, peer = self.multiple_interfaces()
        for parents in ([peer.name, interface.name], [interface.name, peer.name]):
            receiver.interfaces = receiver.cls['interfaces'] = parents
            edge, = self.discover()['calls']
            self.assertEqual((edge['final_receiver'], edge['default_interface'], edge['target']), (3, 2, 20))

    def test_default_graph_keeps_shared_and_indirect_declarations(self):
        receiver, _, interface, peer = self.multiple_interfaces()
        peer.interfaces = peer.cls['interfaces'] = [interface.name]
        self.assertEqual(self.discover()['calls'][0]['target'], 20)
        receiver.interfaces = receiver.cls['interfaces'] = [peer.name]
        self.assertEqual(self.discover()['calls'][0]['target'], 20)

    def test_default_graph_rejects_conflicting_or_abstract_peer(self):
        _, _, interface, peer = self.multiple_interfaces()
        peer.cls['method_ids'] = [60]
        for access in (1, 0x401):
            peer.methods = [dict(interface.methods[0], access=access)]
            self.assertNotIn('target', self.discover()['calls'][0])

    def test_default_graph_cannot_hide_a_class_override(self):
        _, record, interface, _ = self.multiple_interfaces()
        record.methods, record.bodies = interface.methods, interface.bodies
        record.cls['method_ids'] = [50]
        edge, = self.discover()['calls']
        self.assertEqual((edge['defining_class'], edge['target']), (5, 50))
        self.assertNotIn('default_interface', edge)

    def test_default_graph_rejects_cycle_and_incomplete_ancestry(self):
        receiver, record, interface, peer = self.multiple_interfaces()
        peer.interfaces = peer.cls['interfaces'] = [interface.name]
        interface.interfaces = interface.cls['interfaces'] = [peer.name]
        self.assertNotIn('target', self.discover()['calls'][0])
        interface.interfaces = interface.cls['interfaces'] = []
        record.cls['interfaces'] = [peer.name]
        self.assertNotIn('target', self.discover()['calls'][0])
        record.cls['interfaces'] = []
        receiver.interfaces = receiver.cls['interfaces'] = [interface.name, interface.name]
        self.assertNotIn('target', self.discover()['calls'][0])

    def test_external_final_receiver_uses_its_parent_and_not_the_callers(self):
        receiver, base = self.external_receiver()
        base.access = base.cls['access'] = 0x421
        batch = self.discover()
        edge, = batch['calls']
        self.assertEqual((edge['final_receiver'], edge['defining_class'], edge['target']), (3, 2, 20))
        self.assertEqual(edge['member']['owner'], receiver.name)
        self.assertEqual([m['UID'] for m in batch['original_method_roots']], [10, 20])
        self.assertEqual(self.discover(max_methods=1)['deferred_UIDs'], [20])

    def test_external_receiver_requires_visible_final_class_and_accessible_method(self):
        for flags, access in ((0x21, 1), (0x30, 1), (0x31, 0), (0x31, 2), (0x31, 0x14), (0x31, 9)):
            with self.subTest(flags=flags, access=access):
                receiver, _ = self.external_receiver(access)
                receiver.access = receiver.cls['access'] = flags
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_external_final_receiver_checks_inventory_and_shadowing(self):
        receiver, _ = self.external_receiver()
        receiver.access = 0x21
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        receiver.access = 0x31
        receiver.methods[0]['name'] = 'parent'
        edge, = self.discover()['calls']
        self.assertEqual((edge['target'], edge['defining_class']), (30, 3))
        self.assertNotIn('final_receiver', edge)

    def test_intermediate_override_is_first(self):
        middle, _ = self.ancestor_call()
        middle.methods[0]['name'] = 'parent'
        edge, = self.discover()['calls']
        self.assertEqual((edge['defining_class'], edge['target']), (3, 30))

    def test_intermediate_overload_is_not_an_override(self):
        middle, _ = self.ancestor_call()
        middle.methods[0].update(name='parent', descriptor='(I)V')
        self.assertEqual(self.discover()['calls'][0]['target'], 20)

    def test_intermediate_ineligible_method_stops_lookup(self):
        for access in (0, 2, 9, 0x101, 0x401):
            with self.subTest(access=access):
                middle, _ = self.ancestor_call()
                middle.methods[0].update(name='parent', access=access)
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_no_fixed_target_through_open_class(self):
        self.ancestor_call()
        self.src.access = self.src.cls['access'] = 0x20
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_ancestor_selected_code_is_still_checked(self):
        _, base = self.ancestor_call()
        self.selection['selected_methods']['20'] = dict(class_id=2, name='parent', descriptor='()V',
            code_sha256=hashlib.sha256(base.bodies[0]).hexdigest(), source_sha256=base.origin['sha256'])
        self.assertEqual(self.discover()['calls'][0]['kind'], 'selected')
        base.bodies[0] = b'\x00\xb1'
        self.assertRaises(ValueError, self.discover)

    def test_parent_loader_resolves_its_own_parent(self):
        middle, base = self.ancestor_call()
        middle.origin['loader'] = base.origin['loader'] = 'bootstrap'
        previous = self.src.lookup
        self.src.lookup = lambda loader, name: (None if name == base.name and loader != 'bootstrap'
                                                 else previous(loader, name))
        self.assertEqual(self.discover()['calls'][0]['target'], 20)

    def test_ancestor_package_access_checks_the_whole_path(self):
        for name, loader in [('lib/Middle', 'vanilla-application'), ('app/Middle', 'platform')]:
            with self.subTest(name=name, loader=loader):
                middle, _ = self.ancestor_call(access=0, middle_name=name, owner='app/Base')
                middle.origin['loader'] = loader
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')
        self.ancestor_call(access=0, middle_name='app/Middle', owner='app/Base')
        self.assertEqual(self.discover()['calls'][0]['target'], 20)

    def test_cycle_and_missing_ancestor_do_not_bind(self):
        for parent in ('app/T', 'lib/Middle', 'lib/Missing'):
            with self.subTest(parent=parent):
                middle, _ = self.ancestor_call()
                middle.parent = parent
                self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_changed_intermediate_inventory(self):
        middle, _ = self.ancestor_call()
        middle.cls['method_ids'].clear()
        self.assertRaises(ValueError, self.discover)

    def test_generated_ancestor_does_not_bind(self):
        _, base = self.ancestor_call()
        base.origin['generated'] = True
        self.assertEqual(self.discover()['calls'][0]['kind'], 'inherited-or-special-resolution')

    def test_requires_real_original_input(self):
        self.src.origin['generated'] = True
        with self.assertRaises(ValueError):
            self.discover()


if __name__ == '__main__':
    unittest.main()
