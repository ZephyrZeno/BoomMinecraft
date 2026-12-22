"""A Guava Function has two apply declarations and inherits its concrete equals."""
from hashlib import sha256
from types import SimpleNamespace
import unittest

from management_library import load
from normal_lambda_comparator_dispatch import Tables
from original_callback_linked import table


STATIC = load('normal-lambda-static-cohort-source')
F = STATIC.FUNCTION
LINK = load('original-callback-linked')
INHERITED = load('normal-lambda-inherited-dispatch-source')
EXPANDED = load('original-dispatch-expanded-source')
OWNERS = load('normal-lambda-dispatch-owners')


class Sources:
    def __init__(self):
        self.classes, self.types, self.files = {}, {}, {}
        for cid, owner, ancestors, signatures in (
                (1, F.OBJECT, [], [F.EQUALS]),
                (2, F.PARENT, [1], [F.APPLY]),
                (3, F.FUNCTION, [1, 2], [F.APPLY, F.EQUALS])):
            user = owner == F.FUNCTION
            origin = dict(loader='vanilla-application' if user else 'bootstrap',
                          source_id='fixture.jar' if user else 'jdk:java.base',
                          binary_name=owner.replace('/', '.'), sha256=str(cid) * 64)
            self.classes[cid] = dict(id=cid, name=owner, access=0x601 if cid != 1 else 0x21,
                                     origin=origin, method_ids=[cid * 10 + i for i in range(len(signatures))])
            self.types[cid] = dict(kind=1 if cid == 1 else 2, ancestors=ancestors)
            methods = [dict(name=name, descriptor=desc, access=1 if cid == 1 else 0x401)
                       for name, desc in signatures]
            self.files[cid] = SimpleNamespace(
                name=owner, interfaces=[F.PARENT] if user else [], methods=methods,
                code=lambda m: None if m['access'] & 0x400 else dict(bytes=b'body'))

    def raw(self, cls):
        return self.files[cls['id']]

    def lookup(self, loader, name):
        return next((c for c in self.classes.values() if c['name'] == name), None)


class FunctionDispatch(unittest.TestCase):
    def setUp(self):
        self.sources = Sources()
        self.members = self.declarations()
        target = dict(owner='p/Host', name='keys', descriptor='(Ljava/util/Map;)Ljava/util/Iterator;')
        self.plan = dict(
            rule=STATIC.C.RULE, interface=dict(name=F.FUNCTION, class_id=3, source_sha256='3' * 64),
            host=dict(class_id=7), constant=4, function_declarations=self.members,
            generated_name='p/Host$$Keys', source_instruction=dict(method=50, pc=3),
            captures=[], factory_descriptor='()L' + F.FUNCTION + ';',
            sam_name='apply', sam_descriptor=F.APPLY[1], sam_arguments=['Ljava/lang/Object;'],
            sam_result='Ljava/lang/Object;', instantiated_arguments=['Ljava/util/Map;'],
            instantiated_descriptor=target['descriptor'], instantiated_result='Ljava/util/Iterator;',
            implementation_arguments=['Ljava/util/Map;'], implementation_result='Ljava/util/Iterator;',
            implementation=dict(target, reference_kind=6, interface=False),
            implementation_member=dict(target, method=51, access=0x100a, code_sha256='a' * 64))
        self.record = dict(type_id=5, contract=self.plan, class_mirror=dict(superclass=1),
                           type=dict(ancestors=[1, 2, 3], parent_component=1),
                           object_constructor=dict(class_id=1, class_sha256='1' * 64),
                           methods=[dict(name='<init>', descriptor='()V'), dict(name='factory', descriptor='()Lx;'),
                                    dict(name='apply', descriptor=F.APPLY[1], id=40)])
        self.selected = {'10': dict(name='equals', descriptor=F.EQUALS[1], class_id=1,
                                    source_sha256='1' * 64, code_sha256=sha256(b'body').hexdigest())}

    def declarations(self):
        return F.declarations(STATIC.C, self.sources, self.sources.classes[3], {F.APPLY, F.EQUALS}, *F.APPLY)

    def test_erased_bridge_casts_map_and_returns_reference(self):
        self.assertTrue(STATIC.domain(self.plan))
        self.assertTrue(LINK.META._supported(self.plan))
        raw = STATIC.C.I.Source(STATIC.generated_class(self.plan))
        self.assertEqual(raw.interfaces, [F.FUNCTION])
        self.assertEqual([m['name'] for m in raw.methods if m['name'] == 'equals'], [])
        ops = list(STATIC.C.I.stream(raw.code(raw.methods[-1])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [25, 192, 184, 176])

    def test_primary_does_not_depend_on_sorted_type_ids(self):
        facts = LINK.sam_declarations(self.sources, self.plan)
        self.assertEqual([m['UID'] for m in facts['SAM_original_declarations']], [20, 30])
        self.assertEqual(facts['SAM_original_UID'], 30)
        facts['SAM_original_declarations'].reverse()
        self.assertEqual(LINK._declaration(self.plan, facts), 30)

    def test_incomplete_or_duplicate_interface_proof(self):
        facts = LINK.sam_declarations(self.sources, self.plan)
        parent, direct = facts['SAM_original_declarations']
        for bad in ([direct], [parent], [direct, direct], [direct, dict(parent, holder=3)],
                    [parent, dict(direct, UID=20)], [direct, dict(parent, original_Class_SHA256='changed')]):
            self.assertRaises(ValueError, LINK._declaration, self.plan, dict(facts, SAM_original_declarations=bad))

    def test_only_exact_application_interface(self):
        self.sources.classes[3]['origin']['loader'] = 'bootstrap'
        self.assertRaises(ValueError, self.declarations)

    def test_reject_transformed_ancestors(self):
        for cid in (1, 2, 3):
            self.sources.classes[cid]['origin']['transformed'] = True
            self.assertRaises(ValueError, self.declarations)
            self.sources.classes[cid]['origin'].pop('transformed')

    def test_wrong_parent(self):
        self.sources.files[3].interfaces = ['other/Interface']
        self.assertRaises(ValueError, self.declarations)

    def test_unrelated_ancestor(self):
        self.sources.types[3]['ancestors'].append(4)
        self.assertRaises(ValueError, self.declarations)

    def test_extra_abstract_member(self):
        self.sources.files[2].methods.append(dict(name='more', descriptor='()I', access=0x401))
        self.assertRaises(ValueError, self.declarations)

    def test_inherited_equals_must_be_concrete(self):
        self.sources.files[1].methods[0]['access'] = 0x401
        self.assertRaises(ValueError, self.declarations)

    def test_no_broad_two_method_exception(self):
        self.assertRaises(ValueError, F.declarations, STATIC.C, self.sources, self.sources.classes[3],
                          {F.APPLY, ('equals', '(LKey;)Z')}, *F.APPLY)

    def test_changed_member_identity(self):
        for key, bad in (('parent', dict(method=30)), ('equals', dict(access=1)),
                         ('apply', dict(class_sha256='stale')), ('inherited', dict(code_sha256=None)),
                         ('parent', dict(source_id='other')), ('equals', dict(loader='bootstrap'))):
            member = self.members[key]
            self.members[key] = dict(member, **bad)
            self.assertFalse(STATIC.domain(self.plan))
            self.assertFalse(LINK.META._supported(self.plan))
            self.members[key] = member

    def test_missing_declarations(self):
        self.plan.pop('function_declarations')
        self.assertFalse(STATIC.domain(self.plan))
        self.assertFalse(LINK.META._supported(self.plan))

    def test_cannot_borrow_constructor(self):
        self.record['object_constructor']['class_id'] = 2
        self.assertRaises(ValueError, LINK._inherited_target, self.record, 31, True)

    def test_equals_must_use_interface_table(self):
        self.assertEqual(LINK._inherited_target(self.record, 31, True), 10)
        self.assertRaises(ValueError, LINK._inherited_target, self.record, 31, False)

    def expanded_equals(self):
        raw = STATIC.C.I.Source(STATIC.generated_class(self.plan))
        return EXPANDED._function_equals(self.sources, self.record, raw, self.sources.classes[3], self.selected)

    def test_replay_original_equals(self):
        self.assertEqual(self.expanded_equals(), 10)

    def test_cannot_override_equals(self):
        self.record['methods'].append(dict(name='equals', descriptor=F.EQUALS[1]))
        self.assertRaises(ValueError, self.expanded_equals)

    def test_unselected_equals(self):
        self.selected.clear()
        self.assertRaises(ValueError, self.expanded_equals)

    def test_table_projection_uses_object_for_equals(self):
        resolver = INHERITED.Resolution.__new__(INHERITED.Resolution)
        resolver.proof, resolver.cases, resolver.types = {}, [], self.sources.types
        resolver.methods = {}
        for item in self.members.values():
            owner = self.sources.classes[item['class_id']]
            resolver.methods[item['method']] = dict(
                UID=item['method'], holder=owner['id'], name=item['name'], descriptor=item['descriptor'],
                access=item['access'], original_Class_origin=owner['origin'], Code_SHA256=item['code_sha256'],
                annotations=[])
        resolver.selection = dict(selected_methods=self.selected)
        edit = Tables()
        INHERITED.append_dispatch_rows(edit, [self.record], resolver.methods,
                                       [dict(id=1, resolved_method=31), dict(id=2, resolved_method=20)],
                                       resolver.proof, resolver)
        self.assertEqual(edit.imports, {'boom_m10', 'boom_m40'})
        self.assertEqual(resolver.cases[0]['selected_target']['UID'], 10)

    def check_tables(self, *, omit_parent=False, wrong_entry=False):
        selected, changes = {}, []
        before = after = ''
        for tid, uid in [(1, 30), (2, 20)]:
            selected[str(tid)] = dict(id=tid, resolved_method=uid, interface=True)
            if omit_parent and uid == 20:
                continue
            changes.append(dict(id=tid, resolved_method=uid, old_rows=1, new_rows=2,
                                appended_receiver_types=[5]))
            before += table(tid, [(4, 6)])
            after += table(tid, [(4, 6), (5, 20 if wrong_entry and uid == 20 else 40)])
        return LINK._tables([self.record], {5: 30}, changes, [], selected, before, after)

    def test_both_tables_call_the_same_generated_method(self):
        self.assertEqual([t['appended'] for t in self.check_tables()], [[dict(receiver=5, target=40)]] * 2)

    def test_missing_parent_table(self):
        self.assertRaises(ValueError, self.check_tables, omit_parent=True)

    def test_abstract_table_target(self):
        self.assertRaises(ValueError, self.check_tables, wrong_entry=True)


class SeparateObjects(unittest.TestCase):
    def setUp(self):
        self.edits = {'library': Tables(), 'system': Tables()}
        for tid, edit in enumerate(self.edits.values(), 1):
            edit.text = table(tid, [(3, 6)])
        self.tables = [dict(id=1, resolved_method=30), dict(id=2, resolved_method=20)]
        self.declarations = {uid: dict(UID=uid, holder=uid // 10, name='apply',
                                       descriptor=F.APPLY[1], access=0x401) for uid in (20, 30)}
        self.records = [dict(type_id=5, type=dict(ancestors=[1, 2, 3]),
                             methods=[{}, {}, dict(id=40, name='apply', descriptor=F.APPLY[1])]),
                        dict(type_id=6, type=dict(ancestors=[1, 2]),
                             methods=[{}, {}, dict(id=42, name='apply', descriptor=F.APPLY[1])])]
        self.proof = {}

    def project(self):
        return OWNERS.append(self.edits, self.records, self.declarations, self.tables,
                             self.proof, SimpleNamespace(proof=self.proof))

    def test_owner_specific_receivers_and_imports(self):
        changes = self.project()
        self.assertEqual(changes['library'][0]['appended_receiver_types'], [5])
        self.assertEqual(changes['system'][0]['appended_receiver_types'], [5, 6])
        self.assertEqual(self.edits['library'].imports, {'boom_m40'})
        self.assertEqual(self.edits['system'].imports, {'boom_m40', 'boom_m42'})
        self.assertEqual(self.edits['library'].text, table(1, [(3, 6), (5, 40)]))
        self.assertEqual(self.edits['system'].text, table(2, [(3, 6), (5, 40), (6, 42)]))

    def test_owner_order_independent(self):
        self.tables.reverse()
        self.edits = dict(reversed(list(self.edits.items())))
        self.assertEqual(self.project()['library'][0]['id'], 1)

    def test_duplicate_assembly_owner(self):
        self.edits['system'].text += self.edits['library'].text
        self.assertRaises(ValueError, self.project)

    def test_missing_assembly_owner(self):
        del self.edits['system']
        self.assertRaises(ValueError, self.project)

    def test_repeated_table_selection(self):
        self.tables.append(self.tables[0])
        self.assertRaises(ValueError, self.project)

    def test_missing_declaration_preserves_both_inputs(self):
        before = {k: v.text for k, v in self.edits.items()}
        del self.declarations[30]
        self.assertRaises(ValueError, self.project)
        self.assertEqual({k: v.text for k, v in self.edits.items()}, before)

    def test_uncovered_receiver_rejected_before_publication(self):
        self.records[-1]['type']['ancestors'] = [1]
        self.assertRaises(ValueError, self.project)
        self.assertFalse(any(v.imports for v in self.edits.values()))

    def test_malformed_retained_row(self):
        self.edits['system'].text = table(2, [(6, 6)])
        self.assertRaises(ValueError, self.project)
