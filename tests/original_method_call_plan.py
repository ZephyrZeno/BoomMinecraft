"""Check mixed static, interface and virtual call plans before matching linked code."""
from copy import deepcopy
import hashlib
import unittest
from unittest.mock import patch

from management_library import load
from original_entry_dispatch_batch import ClassFile


C = load('original-method-call-plan')


class Calls(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('b8000a b9000b0100 b6000c b9000b0100 b1')
        self.m = dict(UID=25, Class=4, Class_SHA256='a' * 64, Code_hex=code.hex(),
                      Code_SHA256=hashlib.sha256(code).hexdigest(), emitted_PCs=[0, 3, 8, 11, 16], bindings=[])
        self.selected = {'10': dict(class_id=7, name='make', descriptor='()V')}
        self.calls = [dict(caller=25, PC=0, opcode=184, constant=10, kind='selected', target=10,
                           defining_class=7, member=dict(name='make', descriptor='()V', interface=False))]
        self.sites = {}
        for pc, opcode, cp in ((3, 185, 11), (8, 182, 12)):
            itf = opcode == 185
            label = f'boom_batch_call_4_{cp}_{opcode}'
            call = dict(caller=25, PC=pc, opcode=opcode, constant=cp,
                        kind='interface-dispatch' if itf else 'virtual-dispatch',
                        member=dict(descriptor='()V', interface=itf))
            if not itf:
                call['target'] = 15
            self.calls.append(call)
            info = dict(label=label, caller_class=4, constant=cp, opcode=opcode, descriptor='()V',
                        resolved_method=15, dispatch=dict(interface=itf, receiver_constraint=7))
            self.sites[label] = dict(info, class_sha256=self.m['Class_SHA256'], caller_methods=[25], diagnostic=None)
            self.m['bindings'].append(dict(deepcopy(info), caller_method=25, kind='virtual_dispatch'))
        self.calls.append(dict(self.calls[1], PC=11))

    def plan(self):
        return C.plan(self.m, self.calls, self.sites, self.selected)

    def test_repeated_site_keeps_both_pcs(self):
        plan = self.plan()
        self.assertEqual([op['end_PC'] for op in plan], [3, 8, 11, 16])
        self.assertEqual([op['label'] for op in plan], ['boom_m10', 'boom_batch_call_4_11_185',
                                                        'boom_batch_call_4_12_182', 'boom_batch_call_4_11_185'])

    def test_bytecode_and_trace_identity(self):
        for key, value in [('Code_SHA256', 'f' * 64), ('emitted_PCs', [0, 3, 8, 16]), ('Class', 3)]:
            with patch.dict(self.m, {key: value}), self.assertRaises(ValueError):
                self.plan()

    def test_missing_or_reordered_occurrence(self):
        self.calls[1], self.calls[3] = self.calls[3], self.calls[1]
        self.assertRaises(ValueError, self.plan)
        self.calls.pop()
        self.assertRaises(ValueError, self.plan)

    def test_wrong_constant_or_direct_method(self):
        for key, value in [('constant', 11), ('target', 12), ('defining_class', 8)]:
            with patch.dict(self.calls[0], {key: value}), self.assertRaises(ValueError):
                self.plan()

    def test_virtual_target_is_not_the_direct_callee(self):
        self.calls[2]['target'] = 16
        self.assertRaises(ValueError, self.plan)

    def test_receiver_and_unused_bindings(self):
        d = self.m['bindings'][0]['dispatch']
        with patch.dict(d, receiver_constraint=8), self.assertRaises(ValueError):
            self.plan()
        self.sites['unused'] = self.sites['boom_batch_call_4_11_185']
        self.assertRaises(ValueError, self.plan)


class BatchCalls(unittest.TestCase):
    def setUp(self):
        self.methods, self.added = [], {}
        for uid, owner, name, access, code, trace in [
            (2, 20, 'get', 0x2a, 'b7000bb1', [0, 3]),
            (1, 10, 'entry', 1, 'b8000ab8000cb1', [0, 3, 6]),
            (3, 30, '<init>', 1, 'b1', [0]),
        ]:
            digest = hashlib.sha256(bytes.fromhex(code)).hexdigest()
            self.methods.append(dict(UID=uid, Class=owner, name=name, descriptor='()V', access=access,
                                     Class_SHA256=str(uid) * 64, Code_hex=code, Code_SHA256=digest,
                                     emitted_PCs=trace, bindings=[]))
            self.added[str(uid)] = dict(class_id=owner, name=name, descriptor='()V',
                                        source_sha256=str(uid) * 64, code_sha256=digest)
        self.previous = {'4': dict(class_id=40, name='existing', descriptor='()V')}
        self.calls = [
            dict(caller=1, PC=0, opcode=184, constant=10, kind='original-code', target=2,
                 defining_class=20, member=dict(name='get', descriptor='()V')),
            dict(caller=2, PC=0, opcode=183, constant=11, kind='original-code', target=3,
                 defining_class=30, member=dict(name='<init>', descriptor='()V')),
            dict(caller=1, PC=3, opcode=184, constant=12, kind='selected', target=4,
                 defining_class=40, member=dict(name='existing', descriptor='()V')),
        ]

    def plan(self):
        return C.batch(self.methods, self.calls, {}, self.previous, self.added)

    def test_interleaved_methods_and_leaf(self):
        groups = self.plan()
        self.assertEqual([op['label'] for op in groups[1]], ['boom_m2', 'boom_m4'])
        self.assertEqual(groups[2][0]['label'], 'boom_m3')
        self.assertEqual(groups[3], [])

    def test_method_must_be_new_and_unique(self):
        with patch.dict(self.previous, {'2': self.added['2']}), self.assertRaises(ValueError):
            self.plan()
        self.methods.append(self.methods[0])
        self.assertRaises(ValueError, self.plan)

    def test_source_and_code_identity(self):
        for field in ('code_sha256', 'source_sha256', 'descriptor'):
            with patch.dict(self.added['2'], {field: 'different'}), self.assertRaises(ValueError):
                self.plan()

    def test_wrong_linkage_kind(self):
        for row, kind in [(0, 'selected'), (2, 'original-code')]:
            with patch.dict(self.calls[row], kind=kind), self.assertRaises(ValueError):
                self.plan()

    def test_static_and_instance_targets(self):
        for row, access in [(0, 1), (2, 9)]:
            with patch.dict(self.methods[row], access=access), self.assertRaises(ValueError):
                self.plan()

    def test_unaccounted_callers(self):
        with patch.dict(self.calls[1], caller=123), self.assertRaises(ValueError):
            self.plan()
        self.calls.pop(1)
        self.assertRaises(ValueError, self.plan)


class ExpandedCalls(unittest.TestCase):
    def setUp(self):
        self.host = ClassFile('Host', 0, [(10, 'read', '(LData;)V', 9, '2a b60001 b1'),
                                         (11, '<clinit>', '()V', 8, 'b80002 b1')])
        self.data = ClassFile('Data', 1, [(20, 'get', '()V', 1, 'b1'), (21, 'prepare', '()V', 9, 'b1')])
        self.data.access = self.data.cls['access'] = 0x11
        self.host.refs[1] = dict(owner='Data', name='get', descriptor='()V', interface=False)
        self.host.refs[2] = dict(owner='Data', name='prepare', descriptor='()V', interface=False)
        self.files = {f.name: f for f in (self.host, self.data)}
        self.classes = [f.cls for f in self.files.values()]
        self.previous = {'20': self.data.selection(0), '21': self.data.selection(1)}
        start = C.SOURCE._method(self, self.host.cls, 0, self.previous)[0]
        self.request = C.SOURCE.discover_roots(self, dict(selected_methods=self.previous), [start])
        self.request['dispatch_rows_pruned'] = False
        self.methods, self.added = [], {}
        self.add(self.host, 1)
        self.add(self.host, 0)

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap':
            return self.files[name].cls

    def add(self, owner, slot):
        uid = owner.cls['method_ids'][slot]
        code = owner.bodies[slot]
        self.added[str(uid)] = owner.selection(slot)
        self.methods.append(dict(owner.methods[slot], UID=uid, Class=owner.cls['id'],
                                 Class_SHA256=owner.cls['origin']['sha256'], Code_hex=code.hex(),
                                 Code_SHA256=hashlib.sha256(code).hexdigest(), bindings=[],
                                 emitted_PCs=[op['pc'] for op in C.IR.stream(code)]))

    def plan(self):
        return C.expanded(self, self.request, self.methods, {}, self.previous, self.added)

    def test_final_class_and_extra_initializer(self):
        plans = self.plan()
        self.assertEqual([(op['PC'], op['end_PC'], op['label']) for op in plans[10]], [(1, 4, 'boom_m20')])
        self.assertEqual([(op['PC'], op['label']) for op in plans[11]], [(0, 'boom_m21')])

    def test_final_method_in_open_class(self):
        self.data.access = self.data.cls['access'] = 1
        self.data.methods[0]['access'] |= 0x10
        self.assertEqual(self.plan()[10][0]['label'], 'boom_m20')

    def test_overridable_method_requires_dispatch(self):
        self.data.access = self.data.cls['access'] = 1
        self.assertRaises(ValueError, self.plan)

    def test_unverified_call_list_cannot_claim_a_direct_virtual_target(self):
        self.assertRaises(ValueError, C.batch, self.methods[1:], self.request['calls'], {},
                          self.previous, {'10': self.added['10']})

    def test_missing_new_callee(self):
        del self.previous['21']
        self.assertRaises(ValueError, self.plan)
        self.add(self.data, 1)
        self.assertEqual(self.plan()[11][0]['kind'], 'original-code')

    def test_final_callee_in_same_batch(self):
        del self.previous['20']
        self.request['calls'][0]['kind'] = 'original-code'
        self.add(self.data, 0)
        self.assertEqual(self.plan()[10][0]['label'], 'boom_m20')

    def test_original_trace_and_caller_identity(self):
        for row, key, value in [(self.methods[0], 'access', 1), (self.methods[0], 'Class', -1),
                                (self.methods[0], 'Code_hex', 'b1'), (self.methods[1], 'Class_SHA256', 'a' * 64),
                                (self.request['calls'][0], 'target', 21), (self.request, 'calls', []),
                                (self.request, 'dispatch_rows_pruned', True), (self.request, 'deferred_UIDs', [20])]:
            with self.subTest(key=key), patch.dict(row, {key: value}):
                self.assertRaises(ValueError, self.plan)

    def test_repeated_or_missing_request_method(self):
        self.methods.append(self.methods[-1])
        self.assertRaises(ValueError, self.plan)
        self.methods = self.methods[:1]
        self.assertRaises(ValueError, self.plan)

    def test_inherited_static_in_added_initializer(self):
        child = ClassFile('Child', 2, [])
        child.parent = 'Data'
        self.data.access = self.data.cls['access'] = 1
        self.data.methods[0]['access'] |= 0x10
        self.files['Child'] = child
        self.classes.append(child.cls)
        self.host.refs[2]['owner'] = 'Child'
        self.assertEqual(replay(self)[11][0]['label'], 'boom_m21')
        with patch.object(child, 'parent', 'Child'):
            self.assertRaises(ValueError, replay, self)
        with patch.dict(self.data.methods[1], access=10):
            self.assertRaises(ValueError, replay, self)
        del self.previous['21']
        self.assertRaises(ValueError, replay, self)
        self.add(self.data, 1)
        self.assertEqual(replay(self)[11][0]['kind'], 'original-code')

    def package_child(self, name='Child'):
        child = ClassFile(name, 2, [])
        child.parent = self.data.name
        self.data.access = self.data.cls['access'] = 1
        self.data.methods[0]['access'] |= 0x10
        self.data.methods[1]['access'] = 8
        self.files[name] = child
        self.classes.append(child.cls)
        self.host.refs[2]['owner'] = name
        return child

    def test_package_static_resolves_to_old_or_new_declaring_class(self):
        self.package_child()
        call = replay(self)[11][0]
        self.assertEqual((call['kind'], call['defining_class'], call['label']), ('selected', 1, 'boom_m21'))
        del self.previous['21']
        self.assertRaises(ValueError, replay, self)
        self.add(self.data, 1)
        self.assertEqual(replay(self)[11][0]['kind'], 'original-code')

    def test_package_static_cannot_cross_package_boundary(self):
        child = self.package_child('other/Child')
        self.assertRaises(ValueError, replay, self)
        with patch.dict(self.data.methods[1], access=9):
            self.assertEqual(replay(self)[11][0]['target'], 21)
        self.assertEqual(child.parent, self.data.name)

    def test_package_static_requires_same_defining_loader(self):
        self.package_child()
        with patch.dict(self.data.cls['origin'], loader='platform'):
            self.assertRaises(ValueError, replay, self)

    def test_package_static_rechecks_intermediate_owner(self):
        child = self.package_child()
        middle = ClassFile('lib/Middle', 3, [])
        middle.parent = self.data.name
        self.files[middle.name] = middle
        self.classes.append(middle.cls)
        child.parent = middle.name
        self.assertRaises(ValueError, replay, self)

    def test_package_static_rejects_transformation_and_nonstatic_targets(self):
        child = self.package_child()
        with patch.dict(child.cls['origin'], transformed=True):
            self.assertRaises(ValueError, replay, self)
        for flags in (0, 1, 10):
            with patch.dict(self.data.methods[1], access=flags):
                self.assertRaises(ValueError, replay, self)


def replay(fixture, imports=(), sites=None, new_sites=None, *, units=()):
    previous = dict(selected_methods=fixture.previous)
    current = dict(selected_methods=fixture.previous | fixture.added, dispatch_rows_pruned=False,
                   selected_String_concat_sites=sites or {})
    added = dict(selected_methods=fixture.added, selected_dispatch_sites={},
                 selected_String_concat_sites=new_sites or {})
    delta = dict(verified_unchanged_prefix_and_explicit_additions=True, source_map_additions=added)
    machine = dict(verified=True, complete_COFF_equal=True, available_imports=list(imports), units=units,
                   diagnostic_imports=[], absent_imports=[])
    return C.replay(fixture, fixture.request, fixture.methods, previous, current, delta, machine, {})


class SuperinterfaceCalls(unittest.TestCase):
    raw = ExpandedCalls.raw
    lookup = ExpandedCalls.lookup
    add = ExpandedCalls.add

    def prepare(self, *, retained):
        child = ClassFile('app/Child', 0, [(10, 'read', '()V', 1, '2a b70001 b1')])
        parent = ClassFile('lib/Base', 1, [(20, 'read', '()V', 1, 'b1')])
        child.interfaces = child.cls['interfaces'] = [parent.name]
        child.access = child.cls['access'] = parent.access = parent.cls['access'] = 0x601
        child.refs[1] = dict(owner=parent.name, name='read', descriptor='()V', interface=True)
        self.files = {f.name: f for f in (child, parent)}
        self.classes = [f.cls for f in self.files.values()]
        self.previous = {'20': parent.selection(0)} if retained else {}
        start = C.SOURCE._method(self, child.cls, 0, self.previous)[0]
        self.request = C.SOURCE.discover_roots(self, dict(selected_methods=self.previous), [start])
        self.request['dispatch_rows_pruned'] = False
        self.methods, self.added = [], {}
        self.add(child, 0)
        self.units = [dict(UID=10, complete_COFF_equal=True, imports=['boom_m20'])]
        self.imports = ['boom_m20'] if retained else []
        if not retained:
            self.add(parent, 0)
            self.units.append(dict(UID=20, complete_COFF_equal=True, exports=['boom_m20']))

    def plan(self):
        return replay(self, self.imports, units=self.units)

    def test_direct_default_needs_its_caller_import_and_peer_export(self):
        self.prepare(retained=False)
        row, = self.plan()[10]
        self.assertEqual((row['PC'], row['kind'], row['label']), (1, 'original-code', 'boom_m20'))
        with patch.dict(self.units[0], imports=[]):
            self.assertRaisesRegex(ValueError, 'superinterface import on caller', self.plan)
        with patch.dict(self.units[1], exports=['boom_m10']):
            self.assertRaisesRegex(ValueError, 'batch superinterface', self.plan)

    def test_retained_default_needs_a_verified_provider(self):
        self.prepare(retained=True)
        self.assertEqual(self.plan()[10][0]['kind'], 'selected')
        self.imports.clear()
        self.assertRaisesRegex(ValueError, 'retained superinterface', self.plan)


class InheritedSuperCalls(unittest.TestCase):
    raw = ExpandedCalls.raw
    lookup = ExpandedCalls.lookup
    add = ExpandedCalls.add

    def setUp(self):
        self.child = ClassFile('app/Child', 0, [(10, 'read', '()V', 1, '2a b70001 b80002 2a b70001 b1')])
        self.middle = ClassFile('lib/Middle', 1, [])
        self.base = ClassFile('lib/Base', 2, [(20, 'read', '()V', 4, 'b1'),
                                             (21, 'prepare', '()V', 9, 'b1')])
        self.child.access = self.child.cls['access'] = 0x21
        self.child.parent, self.middle.parent, self.base.parent = self.middle.name, self.base.name, None
        self.child.refs[1] = dict(owner=self.middle.name, name='read', descriptor='()V', interface=False)
        self.child.refs[2] = dict(owner=self.base.name, name='prepare', descriptor='()V', interface=False)
        self.files = {f.name: f for f in (self.child, self.middle, self.base)}
        self.classes = [f.cls for f in self.files.values()]
        self.previous = {'20': self.base.selection(0), '21': self.base.selection(1)}
        start = C.SOURCE._method(self, self.child.cls, 0, self.previous)[0]
        self.request = C.SOURCE.discover_roots(self, dict(selected_methods=self.previous), [start])
        self.request['dispatch_rows_pruned'] = False
        self.methods, self.added = [], {}
        self.add(self.child, 0)
        self.caller = dict(UID=10, complete_COFF_equal=True, imports=['boom_m20', 'boom_m21'])
        self.units = [self.caller]
        self.imports = ['boom_m20', 'boom_m21']

    def plan(self):
        return replay(self, self.imports, units=self.units)

    def new_target(self):
        del self.previous['20']
        self.imports.remove('boom_m20')
        self.add(self.base, 0)
        self.units.append(dict(UID=20, complete_COFF_equal=True, exports=['boom_m20']))

    def test_protected_target_with_repeated_references_and_interleaved_static_call(self):
        original = deepcopy(self.request)
        rows = self.plan()[10]
        self.assertEqual([(r['PC'], r['label']) for r in rows],
                         [(1, 'boom_m20'), (4, 'boom_m21'), (8, 'boom_m20')])
        for row in (rows[0], rows[2]):
            self.assertEqual((row['defining_class'], row['kind']), (2, 'selected'))
            self.assertEqual([c['class_id'] for c in row['super_chain']], [1, 2])
        self.assertNotIn('super_chain', rows[1])
        self.assertEqual(original, self.request)

    def test_ancestor_in_same_batch(self):
        self.new_target()
        plans = self.plan()
        self.assertEqual(plans[20], [])
        self.assertEqual([r['kind'] for r in plans[10]], ['original-code', 'selected', 'original-code'])

    def test_missing_ancestor_cannot_use_an_unrelated_import(self):
        del self.previous['20']
        self.assertRaisesRegex(ValueError, 'Missing inherited superclass Code', self.plan)

    def test_retained_target_needs_both_caller_and_external_imports(self):
        with patch.dict(self.caller, imports=['boom_m21']):
            self.assertRaisesRegex(ValueError, 'import on caller', self.plan)
        self.imports.remove('boom_m20')
        self.assertRaisesRegex(ValueError, 'retained superclass', self.plan)

    def test_duplicate_or_unverified_caller(self):
        with patch.dict(self.caller, complete_COFF_equal=False):
            self.assertRaises(ValueError, self.plan)
        self.units.append(self.caller)
        self.assertRaisesRegex(ValueError, 'Duplicate superclass caller', self.plan)

    def test_peer_requires_its_own_export(self):
        self.new_target()
        for change in (dict(exports=['boom_m21']), dict(complete_COFF_equal=False)):
            with patch.dict(self.units[1], change):
                self.assertRaisesRegex(ValueError, 'batch superclass', self.plan)
        self.imports.append('boom_m20')
        self.assertRaisesRegex(ValueError, 'batch superclass', self.plan)

    def test_changed_ancestor_or_spoofed_instruction(self):
        with patch.dict(self.previous['20'], code_sha256='0' * 64):
            self.assertRaises(ValueError, self.plan)
        with patch.dict(self.request['calls'][0], target=21, defining_class=2, kind='selected'):
            self.assertRaisesRegex(ValueError, 'entry calls changed', self.plan)

    def test_private_static_and_inaccessible_ancestors_are_rejected(self):
        for flags in (0, 2, 9):
            with patch.dict(self.base.methods[0], access=flags):
                self.assertRaisesRegex(ValueError, 'Accessible original instance', self.plan)


class InheritedFinalCalls(unittest.TestCase):
    raw = ExpandedCalls.raw
    lookup = ExpandedCalls.lookup
    add = ExpandedCalls.add

    def setUp(self):
        self.host = ClassFile('Host', 0, [(10, 'use', '(LChild;)V', 9, '2a b60001 2a b60001 b1')])
        self.base = ClassFile('Base', 1, [(20, 'read', '()V', 0x11, 'b1')])
        self.child = ClassFile('Child', 2, [])
        self.middle = ClassFile('Middle', 3, [])
        self.child.parent, self.middle.parent = self.middle.name, self.base.name
        self.host.refs[1] = dict(owner='Child', name='read', descriptor='()V', interface=False)
        self.files = {f.name: f for f in (self.host, self.base, self.child, self.middle)}
        self.classes = [f.cls for f in self.files.values()]
        self.previous = {'20': self.base.selection(0)}
        start = C.SOURCE._method(self, self.host.cls, 0, self.previous)[0]
        self.request = C.SOURCE.discover_roots(self, dict(selected_methods=self.previous), [start])
        self.request['dispatch_rows_pruned'] = False
        self.methods, self.added = [], {}
        self.add(self.host, 0)
        self.finals = []
        for edge in self.request['calls']:
            edge.update(kind='selected', inherited_final=True, defining_class=1, target=20)
            self.finals.append(dict(caller=10, PC=edge['PC'], end_PC=edge['PC'] + 3, constant=1,
                                    symbolic_owner=2, resolved_owner=1, resolved_index=0,
                                    resolved_method=20, label='boom_m20',
                                    class_sha256=self.previous['20']['source_sha256'],
                                    code_sha256=self.previous['20']['code_sha256']))
        self.request['inherited_final_calls'] = self.finals

    def plan(self):
        return replay(self, ['boom_m20'])

    def test_repeated_pool_entry_keeps_each_pc(self):
        before = deepcopy(self.request)
        sites = self.plan()[10]
        self.assertEqual([(r['PC'], r['end_PC'], r['label']) for r in sites],
                         [(1, 4, 'boom_m20'), (5, 8, 'boom_m20')])
        self.assertTrue(all(r['inherited_final'] and r['member']['owner'] == 'Child' for r in sites))
        self.assertEqual(self.request, before)

    def test_missing_machine_import(self):
        self.assertRaises(ValueError, replay, self)

    def test_missing_or_duplicate_evidence(self):
        for records in [[], self.finals[:1], self.finals * 2, self.finals[::-1]]:
            with patch.dict(self.request, inherited_final_calls=records), self.assertRaises(ValueError):
                self.plan()

    def test_finality_is_rechecked(self):
        self.base.methods[0]['access'] = 1
        self.assertRaises(ValueError, self.plan)

    def test_changed_class_or_code(self):
        for key in ('code_sha256', 'source_sha256'):
            with patch.dict(self.previous['20'], {key: '0' * 64}), self.assertRaises(ValueError):
                self.plan()

    def test_no_fallback_to_unselected_method(self):
        self.previous.clear()
        self.assertRaises(ValueError, self.plan)

    def final_units(self):
        self.previous.clear()
        self.add(self.base, 0)
        item = C.SOURCE._method(self, self.base.cls, 0, self.previous)[0]
        self.request['original_method_roots'].append(dict(item, loader='bootstrap', owner=self.base.name))
        for call, record in zip(self.request['calls'], self.finals, strict=True):
            call.update(kind='original-code')
            record.update(requires_code=True)
        return [dict(UID=10, complete_COFF_equal=True, imports=['boom_m20']),
                dict(UID=20, complete_COFF_equal=True, exports=['boom_m20', 'boom_m20_body'])]

    def test_final_implementation_selected_in_same_batch(self):
        units = self.final_units()
        result = replay(self, units=units)
        self.assertEqual(list(result), [10, 20])
        self.assertEqual([(c['PC'], c['kind'], c['target']) for c in result[10]],
                         [(1, 'original-code', 20), (5, 'original-code', 20)])
        self.assertRaises(ValueError, replay, self, ['boom_m20'], units=units)

    def test_final_dependency_needs_both_machine_units(self):
        units = self.final_units()
        for invalid in (units[:1], units[1:], [dict(units[0], imports=[]), units[1]],
                        [units[0], dict(units[1], exports=['boom_m21'])],
                        [units[0], dict(units[1], complete_COFF_equal=False)]):
            with self.subTest(units=invalid), self.assertRaises(ValueError):
                replay(self, units=invalid)

    def test_final_dependency_cannot_replace_original_evidence(self):
        units = self.final_units()
        with patch.dict(self.finals[0], requires_code=False), self.assertRaises(ValueError):
            replay(self, units=units)
        self.request['original_method_roots'].pop()
        self.assertRaises(ValueError, replay, self, units=units)

    def test_intermediate_declaration_wins(self):
        override = ClassFile('Middle', 3, [(30, 'read', '()V', 0x11, 'b1')])
        self.files['Middle'] = override
        self.classes[3] = override.cls
        self.previous['30'] = override.selection(0)
        self.assertRaises(ValueError, self.plan)

    def test_call_metadata_is_rebuilt(self):
        for key, replacement in dict(PC=2, end_PC=5, caller=100, constant=7, resolved_owner=3,
                                     symbolic_owner=3, resolved_method=30, resolved_index=1, label='boom_m30',
                                     class_sha256='a' * 64, code_sha256='b' * 64).items():
            with self.subTest(field=key), patch.dict(self.finals[0], {key: replacement}):
                self.assertRaises(ValueError, self.plan)

    def test_changed_methodref_keeps_original_evidence_invalid(self):
        self.host.refs[1]['owner'] = 'Middle'
        self.assertRaises(ValueError, self.plan)


class ExternalCalls(unittest.TestCase):
    raw = ExpandedCalls.raw
    lookup = ExpandedCalls.lookup

    def setUp(self):
        self.host = ClassFile('Host', 0, [(10, 'run', '()V', 9, 'b80001 b80001 04 ba00020000 57 b1')])
        data = ClassFile('Data', 1, [(20, 'tick', '()V', 0x109, None)])
        self.host.refs[1] = dict(owner='Data', name='tick', descriptor='()V', interface=False)
        self.files = {f.name: f for f in (self.host, data)}
        self.classes = [self.host.cls, data.cls]
        self.previous, self.added, self.methods = {}, {}, []
        self.summary = dict(string_concat=dict(bootstrap=dict(conversion_methods={})))
        descriptor = '(I)Ljava/lang/String;'
        factory = dict(name='makeConcat', owner=C.CONCAT.OWNER, reference_kind=6,
                       interface=False, descriptor=C.CONCAT.BOOTSTRAPS['makeConcat'])
        self.source = dict(bootstrap=factory, descriptor=descriptor, arguments=[])
        self.host.symbol = {2: dict(InvokeDynamic=self.source)}.__getitem__
        start = C.SOURCE._method(self, self.host.cls, 0, self.previous)[0]
        self.request = C.SOURCE.discover_roots(self, dict(selected_methods=self.previous), [start])
        self.request['dispatch_rows_pruned'] = False
        ExpandedCalls.add(self, self.host, 0)
        self.native = dict(kind='native_declaration', caller_method=10, caller_class=0, opcode=184,
                           constant=1, label='boom_m20', descriptor='()V', resolved_method=20)
        self.label = 'boom_batch_call_0_2_186'
        self.concat = dict(kind='invokedynamic', caller_method=10, caller_class=0, opcode=186,
                           constant=2, label=self.label, descriptor=descriptor, resolved_method=None,
                           protocol=factory['owner'] + '.' + factory['name'] + factory['descriptor'])
        self.methods[0]['bindings'] = [self.native, self.native, self.concat]
        self.site = dict(label=self.label, source=deepcopy(self.source), class_sha256=start['origin']['sha256'],
                         caller_methods=[10], caller_class=0, constant=2, descriptor=descriptor,
                         opcode=186, diagnostic=None,
                         plan=C.CONCAT.expand(self.source, {}, {}, C.CONCAT.parser()))
        self.sites = {self.label: self.site}

    def test_external_calls_keep_every_pc_for_new_and_reused_concat(self):
        expected = [(0, 'boom_m20'), (3, 'boom_m20'), (7, self.label)]
        for imports, added in [(['boom_m20'], self.sites), (['boom_m20', self.label], {})]:
            plan = replay(self, imports, self.sites, added)
            self.assertEqual([(c['PC'], c['label']) for c in plan[10]], expected)

    def test_unavailable_external_procedures(self):
        for imports in (['boom_m20'], [self.label]):
            self.assertRaises(ValueError, replay, self, imports, self.sites)

    def test_external_method_and_recipe_must_match(self):
        for row, key, value in [(self.native, 'resolved_method', 21), (self.native, 'descriptor', '()I'),
                                (self.concat, 'protocol', 'other'), (self.site, 'plan', {}),
                                (self.site, 'caller_methods', [11]), (self.source['bootstrap'], 'reference_kind', 5)]:
            with self.subTest(key=key), patch.dict(row, {key: value}):
                self.assertRaises(ValueError, replay, self, ['boom_m20'], self.sites, self.sites)

    def test_binding_count_must_match_repeated_invocations(self):
        for count in (1, 3):
            self.methods[0]['bindings'] = [self.native] * count + [self.concat]
            self.assertRaises(ValueError, replay, self, ['boom_m20'], self.sites, self.sites)


class DynamicFactories(unittest.TestCase):
    raw = ExpandedCalls.raw
    lookup = ExpandedCalls.lookup

    def setUp(self):
        self.label = 'boom_batch_call_0_3_186'
        self.host = ClassFile('Host', 0, [(10, 'run', '()V', 9, 'ba00030000 57 ba00030000 57 b1')])
        self.files = {'Host': self.host}
        self.classes = [self.host.cls]
        self.methods, self.added = [], {}
        ExpandedCalls.add(self, self.host, 0)
        first = C.SOURCE._method(self, self.host.cls, 0, {})[0]
        self.request = C.SOURCE.discover_roots(self, dict(selected_methods={}), [first])
        self.request['dispatch_rows_pruned'] = False
        self.descriptor = '()Ljava/util/function/Function;'
        self.factory = C._load('original-entry-target-factories')
        self.binding = dict(label=self.label, kind='invokedynamic', caller_method=10, caller_class=0,
                            opcode=186, constant=3, descriptor=self.descriptor, resolved_method=None,
                            implemented=False, protocol=self.factory.PROTOCOL)
        self.methods[0]['bindings'] = [self.binding, self.binding.copy()]
        self.active = [dict(source_instruction=dict(method=10, pc=pc, code_sha256=first['Code_SHA256']),
                            selected_original=True) for pc in (0, 6)]
        self.active.append(dict(source_instruction=dict(method=11, pc=0), selected_original=None))
        self.record = dict(contract=dict(host=dict(class_id=0, origin=first['origin']), binding_label=self.label,
                                         constant=3, factory_descriptor=self.descriptor, implementation_member={}),
                           methods=[dict(id=uid) for uid in (42, 43, 44)], class_file={})
        self.unit = dict(complete_COFF_equal=True, exports=[self.label] + [
            f'boom_m{uid}{suffix}' for uid in (42, 43, 44) for suffix in ('', '_body')])
        self.machine = dict(verified=True, complete_COFF_equal=True, available_imports=[],
                            diagnostic_imports=[], absent_imports=[self.label])
        self.current = dict(selected_methods=self.added, dispatch_rows_pruned=False, selected_String_concat_sites={})
        changes = dict(selected_methods=self.added, selected_dispatch_sites={}, selected_String_concat_sites={})
        self.delta = dict(verified_unchanged_prefix_and_explicit_additions=True, source_map_additions=changes)
        runtime = self.factory.F
        self.enterContext(patch.object(C, '_load', return_value=self.factory))
        self.enterContext(patch.object(runtime, 'selected_callers', return_value=self.active))
        self.enterContext(patch.object(runtime.M, 'selected_member'))
        self.enterContext(patch.object(runtime.PROFILE, 'record_semantics'))
        self.enterContext(patch.object(runtime.M.A, 'checked')).return_value.read_bytes.return_value = b'factory'
        self.enterContext(patch.object(runtime, 'generated_class', return_value=b'factory'))

    def plan(self):
        return C.replay(self, self.request, self.methods, dict(selected_methods={}), self.current,
                        self.delta, self.machine, {}, factories=[self.record], factory_unit=self.unit)

    def test_same_host_constant_preserves_each_pc(self):
        self.assertEqual([(row['PC'], row['end_PC'], row['label']) for row in self.plan()[10]],
                         [(0, 5, self.label), (6, 11, self.label)])

    def test_partial_or_duplicate_occurrence(self):
        for pc in (0, 12):
            with self.subTest(pc=pc), patch.dict(self.active[1]['source_instruction'], pc=pc):
                self.assertRaises(ValueError, self.plan)
        self.active.pop(1)
        self.assertRaises(ValueError, self.plan)

    def test_missing_symbol_or_unverified_object(self):
        for exports in (self.unit['exports'][1:], self.unit['exports'][:-1]):
            with patch.dict(self.unit, exports=exports):
                self.assertRaises(ValueError, self.plan)
        self.unit['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.plan)

    def test_retained_diagnostic_or_concat_is_not_a_new_lambda(self):
        for key in ('available_imports', 'diagnostic_imports'):
            with self.subTest(key=key), patch.dict(self.machine, {key: [self.label], 'absent_imports': []}):
                self.assertRaises(ValueError, self.plan)
        self.current['selected_String_concat_sites'][self.label] = {}
        self.assertRaises(ValueError, self.plan)

    def test_changed_protocol_or_signature(self):
        for key, value in [('protocol', 'other'), ('descriptor', '()V'), ('implemented', True)]:
            with self.subTest(key=key), patch.dict(self.binding, {key: value}):
                self.methods[0]['bindings'][1] = self.binding.copy()
                self.assertRaises(ValueError, self.plan)

    def test_unselected_caller_or_different_code(self):
        with patch.dict(self.active[0], selected_original=None):
            self.assertRaises(ValueError, self.plan)
        self.active[0]['source_instruction']['code_sha256'] = '0'*64
        self.assertRaises(ValueError, self.plan)

    def test_changed_class_or_generated_method(self):
        with patch.object(self.factory.F, 'generated_class', return_value=b'different'):
            self.assertRaises(ValueError, self.plan)
        self.record['methods'][1]['id'] = 42
        self.assertRaises(ValueError, self.plan)
