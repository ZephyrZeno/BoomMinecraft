"""Check calls that share adapters, native declarations and retained receiver tables."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'retained_links', Path(__file__).resolve().parents[1] / 'scripts/original-retained-invocations-linked.py')
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)


class NativeCalls(unittest.TestCase):
    def setUp(self):
        body = bytes.fromhex('2ab6000657 2bb6000657 b1')
        descriptor = '()Ljava/lang/Class;'
        ref = dict(kind='native_declaration', caller_method=5, caller_class=2, opcode=182,
                   constant=6, descriptor=descriptor, resolved_method=23, label='boom_m23')
        self.method = dict(UID=5, Class=2, Code_hex=body.hex(), Code_SHA256=sha256(body).hexdigest(),
                           emitted_PCs=[0, 1, 4, 5, 6, 9, 10], bindings=[ref, ref.copy()])
        self.decl = dict(UID=23, ClassID=4, Class='java/lang/Object', name='getClass',
                         access=0x111, descriptor=descriptor, Code_SHA256=None)
        self.edges = [dict(kind='native', caller=5, PC=pc, opcode=182, constant=6, target=23,
                           defining_class=4, member=dict(owner='java/lang/Object', name='getClass',
                                                          descriptor=descriptor, interface=False))
                      for pc in (1, 6)]
        self.provided = {'boom_m23'}

    def check(self):
        return L.native_calls([self.method], self.edges, {23: self.decl}, self.provided)

    def test_two_uses_of_one_methodref(self):
        self.assertEqual(self.check(), [dict(caller=5, PC=pc, end_PC=pc+3, label='boom_m23')
                                        for pc in (1, 6)])

    def test_reject_nonfinal_or_non_native_target(self):
        for flags in (0x101, 0x119, 0x511, 0x11, 0x110):
            with self.subTest(flags=flags), patch.dict(self.decl, access=flags), self.assertRaises(ValueError):
                self.check()

    def test_reject_declaration_mismatch(self):
        for key, value in [('Class', 'other'), ('ClassID', 6), ('UID', 6), ('name', 'copy'),
                           ('descriptor', '()V'), ('Code_SHA256', 'x')]:
            with self.subTest(key=key), patch.dict(self.decl, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_missing_or_surplus_binding(self):
        for n in (1, 3):
            refs = [self.method['bindings'][0]] * n
            with self.subTest(n=n), patch.dict(self.method, bindings=refs), self.assertRaises(ValueError):
                self.check()

    def test_reject_moved_or_retargeted_binding(self):
        for key, value in [('caller_method', 6), ('caller_class', 3), ('label', 'boom_m25'),
                           ('constant', 9), ('opcode', 183), ('resolved_method', 25)]:
            with self.subTest(key=key), patch.dict(self.method['bindings'][1], {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_duplicate_position_or_wrong_operand(self):
        for key, value in [('PC', 1), ('PC', 7), ('opcode', 184), ('constant', 3)]:
            with self.subTest(key=key), patch.dict(self.edges[1], {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_stale_method_or_incomplete_pc_sequence(self):
        for key, value in [('Code_SHA256', '0'*64), ('emitted_PCs', [0, 1, 4, 5, 6, 10])]:
            with self.subTest(key=key), patch.dict(self.method, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_declaration_is_insufficient_without_provider(self):
        self.provided.clear()
        self.assertRaises(ValueError, self.check)


class PrivateInterfaceCalls(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        self.cls = dict(id=2, name='j/Lookup', access=0x601, method_ids=[5, 23],
                        origin=dict(loader='vanilla-application', sha256='source-2'))
        self.member = dict(owner='j/Lookup', name='index', descriptor='(JD)I', interface=True)
        self.edge = dict(kind='selected', caller=5, PC=3, opcode=185, constant=6, target=23,
                         private_interface=True, defining_class=2, member=self.member.copy())
        self.caller = dict(name='apply', access=1, descriptor='()I')
        self.target = dict(name='index', access=2, descriptor='(JD)I')
        self.code = bytes.fromhex('2a 09 0e b9 0006 05 00 ac')
        self.body = bytes.fromhex('03 ac')
        self.raw = SimpleNamespace(name='j/Lookup', access=self.cls['access'], methods=[self.caller, self.target],
                                   code=lambda m: dict(bytes=self.code if m is self.caller else self.body),
                                   member=lambda n: self.member if n == 6 else None)
        self.sources = SimpleNamespace(classes={2: self.cls}, raw=lambda _: self.raw,
                                       lookup=lambda loader, name: self.cls if name == self.cls['name'] else None)
        self.selected = {'23': dict(class_id=2, name='index', descriptor='(JD)I', source_sha256='source-2',
                                    code_sha256=sha256(self.body).hexdigest())}
        self.provided = {'boom_m23', 'boom_m23_body'}

    def check(self):
        method = dict(UID=5, Class=2, Class_SHA256='source-2', Code_hex=self.code.hex(),
                      Code_SHA256=sha256(self.code).hexdigest(), emitted_PCs=[0, 1, 2, 3, 8])
        return L.selected_calls(self.sources, dict(selected_methods=self.selected),
                                [method], [self.edge], self.provided)

    def test_private_interface_entry_and_wide_arguments(self):
        self.assertEqual(self.check(), [dict(caller=5, PC=3, end_PC=8, label='boom_m23')])

    def test_private_interface_rejects_default_method(self):
        self.target['access'] = 1
        self.assertRaises(ValueError, self.check)

    def test_private_interface_rejects_foreign_owner(self):
        self.member['owner'] = self.edge['member']['owner'] = 'j/Other'
        self.assertRaises(ValueError, self.check)

    def test_private_interface_requires_exact_declaration(self):
        for key, value in [('private_interface', False), ('constant', 42), ('defining_class', 3), ('target', 24)]:
            with self.subTest(key=key), patch.dict(self.edge, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_private_interface_rejects_static_or_synchronized(self):
        for access in (0xa, 0x22):
            with self.subTest(access=access), patch.dict(self.target, access=access), self.assertRaises(ValueError):
                self.check()

    def test_private_interface_requires_original_code(self):
        self.body = bytes.fromhex('04 ac')
        self.assertRaises(ValueError, self.check)

    def test_private_interface_requires_selected_target(self):
        self.selected.clear()
        self.assertRaises(ValueError, self.check)

    def test_private_interface_requires_entry_and_body(self):
        for symbol in ('boom_m23', 'boom_m23_body'):
            self.provided = {symbol}
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                self.check()

    def test_private_interface_counts_slots(self):
        self.code = bytes.fromhex('2a 09 0e b9 0006 03 00 ac')
        self.assertRaises(ValueError, self.check)

    def test_private_interface_requires_matching_loader(self):
        other = deepcopy(self.cls)
        other['origin']['loader'] = 'platform'
        self.sources.lookup = lambda loader, name: other
        self.assertRaises(ValueError, self.check)


class SelectedCalls(unittest.TestCase):
    """A direct Java call alongside an existing interface dispatch."""

    def setUp(self):
        from types import SimpleNamespace
        body = bytes.fromhex('2ab60006ac')
        self.member = dict(owner='j/Number', name='value', descriptor='()I', interface=False)
        self.edge = dict(kind='selected', caller=5, PC=1, opcode=182, constant=6, target=23,
                         defining_class=4, member=self.member.copy())
        self.method = dict(UID=5, Class=2, Class_SHA256='source-2', Code_hex=body.hex(),
                           Code_SHA256=sha256(body).hexdigest(), emitted_PCs=[0, 1, 4])
        self.classes, self.raw = {}, {}
        for cid, name, uid, text, method_name in ((2, 'j/Caller', 5, body, 'read'), (4, 'j/Number', 23, b'\x03\xac', 'value')):
            access = 17 if cid == 4 else 1
            self.classes[cid] = dict(id=cid, name=name, access=access, method_ids=[uid],
                                     origin=dict(loader='bootstrap', sha256='source-' + str(cid)))
            self.raw[cid] = SimpleNamespace(name=name, access=access,
                                           methods=[dict(name=method_name, access=1, descriptor='()I')],
                                           code=lambda _, code=text: dict(bytes=code),
                                           member=lambda index: self.member if index == 6 else None)
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda c: self.raw[c['id']],
                                       lookup=lambda loader, name: self.classes[4] if name == 'j/Number' else None)
        self.selected = {'23': dict(class_id=4, name='value', descriptor='()I', source_sha256='source-4',
                                    code_sha256=sha256(b'\x03\xac').hexdigest())}

    def check(self, provided=('boom_m23',)):
        return L.selected_calls(self.sources, dict(selected_methods=self.selected),
                                [self.method], [self.edge], set(provided))

    def inherited_default(self):
        from types import SimpleNamespace
        root = 'java/lang/Object'
        self.raw[4].name = self.classes[4]['name'] = 'j/Value'
        self.raw[4].access = self.classes[4]['access'] = 0x601
        self.raw[4].parent, self.raw[4].interfaces = root, []
        self.classes[4].update(superclass=root, interfaces=[])
        for cid, name, flags, parent, bases in ((6, root, 1, '', []), (7, 'j/Number', 17, root, ['j/Value'])):
            self.classes[cid] = dict(id=cid, name=name, access=flags, method_ids=[], superclass=parent,
                                     interfaces=bases, origin=dict(loader='bootstrap', sha256=str(cid)))
            self.raw[cid] = SimpleNamespace(name=name, access=flags, methods=[], parent=parent, interfaces=bases)
        self.sources.lookup = lambda loader, name: next(c for c in self.classes.values() if c['name'] == name)
        self.edge.update(final_receiver=7, default_interface=4)

    def test_default_graph_rechecks_inherited_default_through_another_interface(self):
        self.inherited_default()
        self.classes[8] = dict(self.classes[4], id=8, name='j/Child', method_ids=[], interfaces=['j/Value'])
        self.raw[8] = deepcopy(self.raw[4])
        self.raw[8].name, self.raw[8].methods, self.raw[8].interfaces = 'j/Child', [], ['j/Value']
        self.classes[7]['interfaces'] = self.raw[7].interfaces = ['j/Child']
        self.assertEqual(self.check(), [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])
        self.raw[8].methods = self.raw[4].methods
        self.classes[8]['method_ids'] = [40]
        self.assertRaises(ValueError, self.check)

    def test_default_on_final_class_rechecks_selected_body_and_provider(self):
        self.inherited_default()
        self.assertEqual(self.check(), [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])
        self.assertRaises(ValueError, self.check, ())
        self.selected['23']['class_id'] = 7
        self.assertRaises(ValueError, self.check)

    def test_default_on_final_class_rejects_forged_owners_or_overrides(self):
        self.inherited_default()
        for key, value in [('final_receiver', 2), ('default_interface', 7), ('defining_class', 6)]:
            with patch.dict(self.edge, {key: value}), self.assertRaises(ValueError):
                self.check()
        self.raw[7].access = self.classes[7]['access'] = 1
        self.assertRaises(ValueError, self.check)

    def test_final_class(self):
        self.assertEqual(self.check(), [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])

    def test_final_method_and_override(self):
        self.classes[4]['access'] = self.raw[4].access = 1
        self.assertRaises(ValueError, self.check)
        self.raw[4].methods[0]['access'] |= 16
        self.assertEqual(self.check()[0]['label'], 'boom_m23')

    def test_require_existing_code_and_provider(self):
        self.assertRaises(ValueError, self.check, ())
        self.selected.clear()
        self.assertRaises(ValueError, self.check)

    def test_replay_instruction(self):
        for key, value in [('PC', 0), ('target', 24), ('constant', 7), ('opcode', 184),
                           ('member', dict(self.member, name='other'))]:
            with self.subTest(key=key), patch.dict(self.edge, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_reject_changed_body(self):
        with patch.dict(self.method, Code_hex='2ab60007ac'), self.assertRaises(ValueError):
            self.check()
        with patch.dict(self.method, emitted_PCs=[0, 1]), self.assertRaises(ValueError):
            self.check()

    def test_nonpublic_target(self):
        self.raw[4].methods[0]['access'] = 2
        self.assertRaises(ValueError, self.check)


    def as_static(self):
        code = bytes.fromhex('2ab80006b1')
        self.classes[4]['access'] = self.raw[4].access = 1
        self.member.update(name='release', descriptor='(Lj/Caller;)V')
        self.raw[4].methods[0].update(name='release', descriptor='(Lj/Caller;)V', access=9)
        self.raw[4].code = lambda _: dict(bytes=b'\xb1')
        self.selected['23'].update(name='release', descriptor='(Lj/Caller;)V', code_sha256=sha256(b'\xb1').hexdigest())
        self.raw[2].methods[0]['descriptor'] = '()V'
        self.raw[2].code = lambda _: dict(bytes=code)
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.edge.update(opcode=184, member=self.member.copy())
        return {'boom_m23', 'boom_m23_body'}

    def test_retained_static_helper(self):
        self.assertEqual(self.check(self.as_static()), [
            dict(caller=5, PC=1, end_PC=4, target=23, owner=4, label='boom_m23')])

    def test_static_entry_and_body_both_required(self):
        for label in self.as_static():
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.check({label})

    def test_static_flags_and_owner(self):
        symbols = self.as_static()
        for access in (1, 8, 10, 12, 0x29, 0x109, 0x409):
            with self.subTest(access=access), patch.dict(self.raw[4].methods[0], access=access):
                self.assertRaises(ValueError, self.check, symbols)
        for access in (0, 0x201):
            with patch.dict(self.raw[4].__dict__, access=access), patch.dict(self.classes[4], access=access):
                self.assertRaises(ValueError, self.check, symbols)

    def as_static_interface(self):
        symbols = self.as_static()
        self.classes[4]['access'] = self.raw[4].access = 0x601
        self.member['interface'] = self.edge['member']['interface'] = True
        return symbols

    def test_interface_static_uses_declaring_owner(self):
        self.assertEqual(self.check(self.as_static_interface()), [
            dict(caller=5, PC=1, end_PC=4, target=23, owner=4, label='boom_m23')])

    def test_interface_static_requires_matching_constant_pool_tag(self):
        symbols = self.as_static_interface()
        self.member['interface'] = self.edge['member']['interface'] = False
        self.assertRaises(ValueError, self.check, symbols)

    def test_interface_static_does_not_resolve_to_a_class(self):
        symbols = self.as_static()
        self.member['interface'] = self.edge['member']['interface'] = True
        self.assertRaises(ValueError, self.check, symbols)

    def test_interface_static_cannot_use_an_inherited_method(self):
        symbols = self.as_static_interface()
        self.member['owner'] = self.edge['member']['owner'] = 'j/Child'
        self.sources.lookup = lambda loader, name: self.classes[4]
        self.assertRaises(ValueError, self.check, symbols)

    def test_interface_static_requires_code_and_callable_entry(self):
        symbols = self.as_static_interface()
        for label in symbols:
            with self.subTest(missing=label):
                self.assertRaises(ValueError, self.check, symbols - {label})
        self.raw[4].code = lambda _: None
        self.assertRaises(ValueError, self.check, symbols)

    def test_interface_static_requires_public_concrete_method(self):
        symbols = self.as_static_interface()
        for access in (1, 8, 10, 0x19, 0x29, 0x109, 0x409):
            with self.subTest(access=access), patch.dict(self.raw[4].methods[0], access=access):
                self.assertRaises(ValueError, self.check, symbols)

    def test_interface_static_requires_matching_original_declaration(self):
        symbols = self.as_static_interface()
        for access in (1, 0x201, 0x600, 0x611):
            with self.subTest(access=access), patch.dict(self.classes[4], access=access):
                self.assertRaises(ValueError, self.check, symbols)

    def test_static_helper_cannot_be_special(self):
        symbols = self.as_static()
        self.member['name'] = self.edge['member']['name'] = '<clinit>'
        self.raw[4].methods[0]['name'] = self.selected['23']['name'] = '<clinit>'
        self.assertRaises(ValueError, self.check, symbols)

    def test_static_helper_in_another_object(self):
        call, = self.check(self.as_static())
        call['adapter_RVA'] = 100
        obj = dict(verified=True, runtime_functions=[(100, 159, 66)])
        result = dict(entry=100, body=240, owner=320, ensure=500)
        with patch.object(L.MIXED, 'static_entry', return_value=result) as entry:
            self.assertEqual(L._static_entries(None, {}, [call, call], [obj]), {23: result})
            entry.assert_called_with(None, {}, {100: 159}, call)
            with self.assertRaises(ValueError):
                L._static_entries(None, {}, [dict(call, adapter_RVA=240)], [obj])

    def test_reject_ambiguous_or_unverified_helper_frame(self):
        valid = dict(verified=True, runtime_functions=[(100, 159, 66)])
        for objects in ([valid, valid], [dict(valid, verified=False)]):
            with self.assertRaises(ValueError):
                L._static_entries(None, {}, [], objects)

    def inherited_final(self):
        self.classes[4]['access'] = self.raw[4].access = 0x421
        self.raw[4].methods[0]['access'] = 0x14
        self.raw[2].parent = 'j/Number'
        self.classes[2]['name'] = self.raw[2].name = 'other/Caller'
        self.member['owner'] = self.edge['member']['owner'] = self.raw[2].name
        self.edge.update(protected_final_receiver=2)
        self.sources.lookup = lambda loader, name: next(
            (c for c in self.classes.values() if c['name'] == name and c['origin']['loader'] == loader), None)

    def test_discovery_selected_protected_method_needs_own_final_receiver_and_body(self):
        self.inherited_final()
        self.classes[2]['access'] = self.raw[2].access = 0x31
        self.classes[2]['superclass'] = self.raw[2].parent
        self.raw[4].methods[0]['access'] = 4
        self.edge['final_receiver'] = self.edge.pop('protected_final_receiver')
        self.assertEqual(self.check(('boom_m23', 'boom_m23_body'))[0]['label'], 'boom_m23')
        self.assertRaises(ValueError, self.check)
        self.classes[2]['access'] = self.raw[2].access = 0x21
        self.assertRaises(ValueError, self.check, ('boom_m23', 'boom_m23_body'))

    def test_discovery_selected_package_final_rechecks_loader_and_body(self):
        self.inherited_final()
        self.raw[2].name = self.classes[2]['name'] = 'j/Caller'
        self.member['owner'] = self.edge['member']['owner'] = 'j/Caller'
        self.raw[4].methods[0]['access'] = 0x10
        self.edge['package_final_receiver'] = self.edge.pop('protected_final_receiver')
        self.assertEqual(self.check(('boom_m23', 'boom_m23_body'))[0]['label'], 'boom_m23')
        self.assertRaises(ValueError, self.check)
        self.classes[4]['origin']['loader'] = 'platform'
        self.assertRaises(ValueError, self.check, ('boom_m23', 'boom_m23_body'))

    def test_protected_final_inherits_selected_body_across_packages(self):
        self.inherited_final()
        self.assertEqual(self.check(('boom_m23', 'boom_m23_body')),
                         [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])

    def test_protected_final_requires_entry_and_body(self):
        self.inherited_final()
        for label in ('boom_m23', 'boom_m23_body'):
            with self.subTest(label=label):
                self.assertRaises(ValueError, self.check, (label,))

    def test_protected_final_rechecks_declaring_class(self):
        self.inherited_final()
        self.raw[2].parent = 'j/Other'
        self.assertRaises(ValueError, self.check, ('boom_m23', 'boom_m23_body'))

    def test_protected_final_rejects_different_receiver(self):
        self.inherited_final()
        self.edge['protected_final_receiver'] = 4
        self.assertRaises(ValueError, self.check, ('boom_m23', 'boom_m23_body'))

    def test_protected_final_rechecks_flags(self):
        self.inherited_final()
        for access in (4, 0x12, 0x1c, 0x34, 0x114, 0x414):
            with self.subTest(access=access):
                self.raw[4].methods[0]['access'] = access
                self.assertRaises(ValueError, self.check, ('boom_m23', 'boom_m23_body'))

    def test_protected_final_cannot_hide_override(self):
        self.inherited_final()
        self.raw[2].methods.append(dict(name='value', descriptor='()I', access=4))
        self.classes[2]['method_ids'].append(9)
        self.assertRaises(ValueError, self.check, ('boom_m23', 'boom_m23_body'))

    def as_superclass_call(self):
        code = bytes.fromhex('2ab70006ac')
        self.classes[2]['access'] = self.raw[2].access = 0x21
        self.classes[4]['access'] = self.raw[4].access = 1
        self.raw[2].parent = 'j/Number'
        self.raw[2].code = lambda _: dict(bytes=code)
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest())
        self.edge.update(opcode=183, direct_superclass=4)

    def test_invokespecial_selects_public_overridable_parent_method(self):
        self.as_superclass_call()
        self.assertEqual(self.check(), [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])

    def test_protected_direct_superclass_with_selected_body(self):
        self.as_superclass_call()
        self.raw[4].methods[0]['access'] = 4
        self.assertEqual(self.check(), [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])
        self.assertRaises(ValueError, self.check, ())
        self.raw[2].parent = 'j/Other'
        self.assertRaises(ValueError, self.check)

    def test_protected_direct_superclass_rejects_other_invocations(self):
        self.raw[4].methods[0]['access'] = 4
        self.assertRaises(ValueError, self.check)
        self.as_superclass_call()
        self.edge['direct_superclass'] = 3
        self.assertRaises(ValueError, self.check)

    def as_inherited_superclass_call(self):
        from types import SimpleNamespace
        self.as_superclass_call()
        self.classes[3] = dict(id=3, name='j/Middle', access=0x421, method_ids=[],
                               origin=dict(loader='bootstrap', sha256='source-3'))
        self.raw[3] = SimpleNamespace(name='j/Middle', access=0x421, methods=[], parent='j/Number')
        self.sources.lookup = lambda loader, name: next((c for c in self.classes.values() if c['name'] == name), None)
        self.raw[2].parent = self.member['owner'] = self.edge['member']['owner'] = 'j/Middle'
        self.raw[4].methods[0]['access'] = 4
        self.edge.update(direct_superclass=3, superclass_chain=[3, 4])

    def test_inherited_superclass_checks_selected_protected_definition(self):
        self.as_inherited_superclass_call()
        self.assertEqual(self.check(), [dict(caller=5, PC=1, end_PC=4, label='boom_m23')])
        self.assertRaises(ValueError, self.check, ())
        self.classes[4]['origin']['loader'] = 'platform'
        self.assertRaises(ValueError, self.check)

    def test_inherited_superclass_chain_cannot_be_forged(self):
        self.as_inherited_superclass_call()
        for chain in ([], [4], [4, 3], [3, 3, 4], [3, 2, 4]):
            with self.subTest(chain=chain), patch.dict(self.edge, superclass_chain=chain):
                self.assertRaises(ValueError, self.check)
        self.edge.pop('superclass_chain')
        self.assertRaises(ValueError, self.check)

    def test_inherited_superclass_rejects_new_intermediate_declaration(self):
        self.as_inherited_superclass_call()
        self.classes[3]['method_ids'].append(22)
        self.raw[3].methods.append(dict(name='value', descriptor='()I', access=1))
        self.raw[3].code = lambda _: dict(bytes=b'\x03\xac')
        self.assertRaises(ValueError, self.check)

    def test_superclass_call_requires_actual_parent_and_super_flag(self):
        self.as_superclass_call()
        self.raw[2].parent = 'j/Intermediate'
        self.assertRaises(ValueError, self.check)
        self.raw[2].parent = 'j/Number'
        self.classes[2]['access'] = self.raw[2].access = 1
        self.assertRaises(ValueError, self.check)

    def test_superclass_marker_cannot_change_virtual_dispatch(self):
        self.edge['direct_superclass'] = 4
        self.assertRaises(ValueError, self.check)
        self.as_superclass_call()
        self.edge['direct_superclass'] = 3
        self.assertRaises(ValueError, self.check)
        self.edge.pop('direct_superclass')
        self.assertRaises(ValueError, self.check)

    def test_superclass_requires_existing_implementation(self):
        self.as_superclass_call()
        self.assertRaises(ValueError, self.check, ())
        self.selected.clear()
        self.assertRaises(ValueError, self.check)

    def test_superclass_rejects_unqualified_target(self):
        self.as_superclass_call()
        for flags in (0, 2, 9, 33):
            with self.subTest(flags=flags), patch.dict(self.raw[4].methods[0], access=flags):
                self.assertRaises(ValueError, self.check)
        for flags in (0, 513):
            self.classes[4]['access'] = self.raw[4].access = flags
            self.assertRaises(ValueError, self.check)

    def as_constructor(self):
        code = bytes.fromhex('bb000359b70006b0')
        self.classes[4]['access'] = self.raw[4].access = 1
        self.member.update(name='<init>', descriptor='()V')
        self.raw[4].methods[0].update(name='<init>', descriptor='()V')
        self.raw[4].code = lambda _: dict(bytes=b'\xb1')
        self.selected['23'].update(name='<init>', descriptor='()V', code_sha256=sha256(b'\xb1').hexdigest())
        self.raw[2].methods[0]['descriptor'] = '()Lj/Number;'
        self.raw[2].code = lambda _: dict(bytes=code)
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 3, 4, 7])
        self.edge.update(PC=4, opcode=183, member=self.member.copy())

    def test_public_constructor_not_final(self):
        self.as_constructor()
        self.assertEqual(self.check(), [dict(caller=5, PC=4, end_PC=7, label='boom_m23')])

    def test_constructor_requires_compiled_target(self):
        self.as_constructor()
        self.assertRaises(ValueError, self.check, ())
        self.selected.clear()
        self.assertRaises(ValueError, self.check)

    def test_constructor_rejects_wrong_constant_or_opcode(self):
        self.as_constructor()
        for key, value in [('opcode', 182), ('constant', 9), ('target', 8), ('PC', 3)]:
            with self.subTest(key=key), patch.dict(self.edge, {key: value}), self.assertRaises(ValueError):
                self.check()

    def test_constructor_rejects_invalid_declarations(self):
        self.as_constructor()
        for flags in (2, 9, 17, 33, 65, 513):
            with self.subTest(flags=flags), patch.dict(self.raw[4].methods[0], access=flags):
                self.assertRaises(ValueError, self.check)

    def test_constructor_owner_must_be_public_class(self):
        self.as_constructor()
        for access in (0, 513):
            self.classes[4]['access'] = self.raw[4].access = access
            self.assertRaises(ValueError, self.check)

    def test_constructor_requires_exact_special_name_and_return(self):
        self.as_constructor()
        for name, descriptor in [('other', '()V'), ('<init>', '()I')]:
            self.member.update(name=name, descriptor=descriptor)
            self.edge['member'] = self.member.copy()
            self.raw[4].methods[0].update(name=name, descriptor=descriptor)
            self.selected['23'].update(name=name, descriptor=descriptor)
            self.assertRaises(ValueError, self.check)

    def test_invokevirtual_cannot_call_constructor(self):
        self.member['name'] = self.edge['member']['name'] = '<init>'
        self.raw[4].methods[0]['name'] = self.selected['23']['name'] = '<init>'
        self.assertRaises(ValueError, self.check)

    def sequence(self, edges):
        return L.selected_sequence(self.sources, dict(selected_methods=self.selected),
                                   [self.method], edges, {'boom_m23'})

    def test_repeated_calls_are_ordered_by_source(self):
        code = bytes.fromhex('2ab60006572ab60006ac')
        self.raw[2].code = lambda _: dict(bytes=code)
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4, 5, 6, 9])
        edges = [dict(self.edge, PC=6), self.edge]
        self.assertEqual([r['PC'] for r in self.sequence(edges)], [1, 6])
        self.assertRaises(ValueError, self.sequence, edges[:1])

    def test_reject_incomplete_or_duplicate_call_sequence(self):
        for edges in ([], [self.edge, self.edge], [dict(self.edge, kind='native')]):
            with self.subTest(edges=edges):
                self.assertRaises(ValueError, self.sequence, edges)


class CastCalls(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        code = bytes.fromhex('2ac00006c00007b0')
        digest = sha256(code).hexdigest()
        self.method = dict(UID=5, Class=2, declared_slot=0, Class_SHA256='source', Code_hex=code.hex(),
                           Code_SHA256=digest, emitted_PCs=[0, 1, 4, 7])
        desc = '()Ljava/lang/Object;'
        self.current = dict(selected_methods={'5': dict(name='read', descriptor=desc, class_id=2,
                                                       source_sha256='source', code_sha256=digest)})
        caller = dict(id=2, name='j/Caller', access=1, method_ids=[5],
                      origin=dict(loader='vanilla-application', sha256='source'))
        raw = SimpleNamespace(name='j/Caller', access=1, methods=[dict(name='read', descriptor=desc, access=1)],
                              code=lambda _: dict(bytes=code), class_name={6: 'j/A', 7: 'j/B'}.__getitem__)
        self.targets = {name: dict(name=name, id=i, origin=dict(sha256=name))
                        for i, name in [(3, 'j/A'), (4, 'j/B')]}
        self.sources = SimpleNamespace(classes={2: caller}, raw=lambda _: raw,
                                       lookup=lambda loader, name: self.targets.get(name)
                                       if loader == 'vanilla-application' else None)
        self.symbols = dict(boom_m5_body=256, boom_runtime_type_map=32, boom_t3=608, boom_t4=640,
                            boom_runtime_cast=176)
        self.code = bytearray()

        def relative(op, target):
            end = 256 + len(self.code) + len(op) + 4
            self.code.extend(op + struct.pack('<i', target - end))

        for pc, name in [(1, 'boom_t3'), (4, 'boom_t4'), (7, None)]:
            self.code.extend(b'\xc7\x44\x24\x40' + struct.pack('<I', pc))
            if name:
                relative(b'\x48\x8d\x15', self.symbols['boom_runtime_type_map'])
                relative(b'\x4c\x8d\x05', self.symbols[name])
                self.code.extend(b'\x4c\x8b\x4c\x24\x30')
                relative(b'\xe8', self.symbols['boom_runtime_cast'])
        self.image = SimpleNamespace(at=lambda at, size: bytes(self.code[at - 256:at - 256 + size]),
                                     virtual_section=lambda *_: dict(flags=0x20000000))
        self.frames = dict(runtime_functions=[(256, 256 + len(self.code), 0)])

    def plan(self):
        return L.cast_sites(self.sources, self.current, [self.method])

    def verify(self):
        return L.verify_casts(self.image, self.symbols, self.frames, self.plan())

    def test_distinct_cast_targets_in_one_method(self):
        self.assertEqual([(x['PC'], x['constant'], x['target_name'], x['type_RVA']) for x in self.verify()],
                         [(1, 6, 'j/A', 608), (4, 7, 'j/B', 640)])

    def test_reject_missing_or_unrelated_target(self):
        for target in (None, self.targets['j/B'], dict(self.targets['j/A'], origin=dict(generated=True))):
            with patch.dict(self.targets, {'j/A': target}), self.assertRaises(ValueError):
                self.plan()

    def test_reject_stale_caller(self):
        for change in (dict(Class_SHA256='changed'), dict(Code_hex='2ac00007b0'),
                       dict(emitted_PCs=[0, 1, 7]), dict(declared_slot=1)):
            with patch.dict(self.method, change), self.assertRaises(ValueError):
                self.plan()
        self.assertRaises(ValueError, L.cast_sites, self.sources, self.current, [self.method] * 2)

    def test_reject_relocated_call_or_arguments(self):
        for offset in (8, 11, 15, 18, 26, 28, 47, 50, 58, 60):
            with self.subTest(offset=offset):
                self.code[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.code[offset] ^= 1
        with patch.dict(self.symbols, boom_t3=640, boom_t4=608), self.assertRaises(ValueError):
            self.verify()


class InheritedCalls(unittest.TestCase):
    def setUp(self):
        self.resolved = dict(symbolic_owner=7, resolved_owner=4, resolved_index=2, resolved_method=20)
        self.call = dict(inherited=dict(selected=True, owner=4, method=20, Code_SHA256='abc'))
        self.site = dict(member=dict(owner='Child', name='read', descriptor='()I', interface=False),
                         inherited=self.resolved.copy())
        self.binding = dict(opcode=182, dispatch=self.resolved.copy(), diagnostic=False,
                            descriptor='()I', resolved_method=20)
        self.table = dict(interface=False, diagnostic=False, resolved_method=20,
                          rows=[dict(receiver=7, target=20, error=0), dict(receiver=8, target=21, error=0)])
        self.selected = {'20': dict(class_id=4, name='read', code_sha256='abc', descriptor='()I')}

    def check(self):
        L.check_inheritance(self.call, self.site, self.binding, self.table, self.selected)

    def test_keep_subclass_override(self):
        self.check()
        L.check_receivers(self.table, {20: [7], 21: [8]}, [])

    def test_missing_or_unexpected_lookup(self):
        with patch.dict(self.site, inherited=None), self.assertRaises(ValueError):
            self.check()
        with patch.dict(self.call, inherited=None), self.assertRaises(ValueError):
            self.check()

    def test_lookup_must_match_the_qualified_hierarchy(self):
        for field, value in self.resolved.items():
            with self.subTest(field=field), patch.dict(self.site['inherited'], {field: value + 1}):
                self.assertRaises(ValueError, self.check)

    def test_reject_nonvirtual_or_diagnostic_target(self):
        for record, key, value in [(self.binding, 'opcode', 183), (self.table, 'interface', True),
                                   (self.binding, 'diagnostic', True), (self.table, 'diagnostic', True),
                                   (self.table, 'resolved_method', 21), (self.call['inherited'], 'selected', False)]:
            with self.subTest(key=key), patch.dict(record, {key: value}):
                self.assertRaises(ValueError, self.check)

    def test_reject_mismatched_selected_declaration(self):
        for field, value in [('class_id', 7), ('name', 'write'), ('descriptor', '()J'), ('code_sha256', 'def')]:
            with self.subTest(field=field), patch.dict(self.selected['20'], {field: value}):
                self.assertRaises(ValueError, self.check)
        self.selected.clear()
        self.assertRaises(ValueError, self.check)


class LinkedAdapters(unittest.TestCase):
    def setUp(self):
        self.code = bytearray(512)
        self.label = 'boom_batch_call_4_7_182'
        self.symbols = {self.label: 96, 'boom_batch_virtual_invoke': 160,
                        'boom_batch_vtable9': 256, 'boom_batch_vconstraints_' + self.label: 320}
        self.site = dict(label=self.label, caller_methods=[5], caller_class=4, constant=7,
                         opcode=182, dispatch=dict(interface=False), diagnostic=None, table=9)
        self.calls = []
        for pc, address in [(1, 48), (6, 64)]:
            self.branch(address, b'\xe8', 96)
            self.calls.append(dict(caller=5, PC=pc, end_PC=pc + 3, label=self.label,
                                   table=9, call_RVA=address, adapter_RVA=96))
        self.branch(96, b'\x4c\x8d\x05', 256)
        self.branch(103, b'\x4c\x8d\x0d', 320)
        self.branch(110, b'\xe9', 160)

    def branch(self, at, prefix, target):
        end = at + len(prefix) + 4
        self.code[at:end] = prefix + struct.pack('<i', target - end)

    def at(self, start, length):
        return bytes(self.code[start:start + length])

    def virtual_section(self, start, length):
        return dict(flags=0x60000000 if 0 < start < start + length <= 192 else 0x40000000)

    def check(self):
        return L.verify_adapters(self, self.symbols, self.calls, {self.label: self.site})

    def test_two_virtual_calls_share_one_adapter_alongside_direct_call(self):
        self.calls.insert(1, dict(caller=5, PC=4, label='boom_m13', call_RVA=55, adapter_RVA=176))
        result = self.check()
        self.assertEqual(result['calls'], 2)
        self.assertEqual(result['adapters'], {self.label: dict(adapter_RVA=96, table_RVA=256, constraint_RVA=320)})
        self.assertEqual(result['helper_RVA'], 160)
        self.assertFalse(result['execution_inferred'])

    def test_interface_uses_five_byte_instructions(self):
        old = self.label
        self.label = 'boom_batch_call_4_7_185'
        self.symbols = {k.replace(old, self.label): v for k, v in self.symbols.items()}
        self.site.update(label=self.label, opcode=185, dispatch=dict(interface=True))
        for row in self.calls:
            row.update(label=self.label, end_PC=row['PC'] + 5)
        self.assertEqual(self.check()['calls'], 2)
        self.calls[0]['end_PC'] -= 2
        self.assertRaises(ValueError, self.check)

    def test_reject_misdirected_table_constraints_or_runtime(self):
        for offset in (99, 106, 111):
            with self.subTest(offset=offset):
                self.code[offset] ^= 1
                self.assertRaises(ValueError, self.check)
                self.code[offset] ^= 1

    def test_reject_changed_second_call_to_shared_adapter(self):
        self.branch(64, b'\xe8', 97)
        self.assertRaises(ValueError, self.check)

    def test_reject_wrong_table_even_when_machine_code_matches_site(self):
        self.calls[1]['table'] = 10
        self.assertRaises(ValueError, self.check)

    def test_reject_missing_site_even_without_table_annotation(self):
        self.calls[1]['label'] = 'boom_batch_call_4_8_182'
        self.calls[1].pop('table')
        self.assertRaises(ValueError, self.check)


class RetainedTables(unittest.TestCase):
    def setUp(self):
        self.error = dict(receiver=8, target=None, error=2)
        self.table = dict(rows=[dict(receiver=1, target=40, error=0), dict(receiver=3, target=40, error=0),
                                dict(receiver=6, target=41, error=0), self.error.copy()])
        self.groups = {'40': [1, 3], '41': [6]}

    def test_preserve_errors_and_overrides(self):
        for groups in (self.groups, {int(k): v for k, v in self.groups.items()}):
            L.check_receivers(self.table, groups, [self.error])

    def test_reject_omitted_override_or_erroneous_row(self):
        for groups, errors in [({'40': [1, 3]}, [self.error]), (self.groups, []),
                               (self.groups, [dict(self.error, error=3)])]:
            self.assertRaises(ValueError, L.check_receivers, self.table, groups, errors)

    def test_reject_duplicate_or_unresolved_receiver(self):
        for change in [dict(receiver=3), dict(error=4), dict(target=None)]:
            table = deepcopy(self.table)
            table['rows'][2].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                L.check_receivers(table, self.groups, [self.error])

    def test_reject_ambiguous_group_key(self):
        self.groups[40] = self.groups['40']
        self.assertRaises(ValueError, L.check_receivers, self.table, self.groups, [self.error])


if __name__ == '__main__':
    unittest.main()
