"""Check compact direct-call selections against both diagnostic banks."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

from management_library import load
from original_string_literals_linked import class_file


D = load('original-direct-selection')


class DirectSelection(unittest.TestCase):
    def setUp(self):
        self.parent = dict.fromkeys(D.PATCH.SOURCE.IDENTITIES, 'locked')
        self.parent.update(selected_methods={}, selected_function_sha256={}, requested_method_roots=[],
                           exports=[], unprovided_diagnostic_symbols=['boom_m1', 'boom_m9'],
                           selected_classes=[dict(class_id=4, name='Example', source_sha256='a' * 64, fields=[])])
        self.roots = []
        self.methods = []
        self.blocks = {}
        for uid, name, desc in [(1, 'create', '()LExample;'), (2, '<init>', '()V')]:
            method = dict(UID=uid, name=name, descriptor=desc, access=1, Code_SHA256=str(uid) * 64)
            origin = dict(loader='bootstrap', sha256='a' * 64)
            self.roots.append(dict(method, ClassID=4, Class='Example', owner='Example', loader='bootstrap',
                                   already_selected_Code=False, origin=origin))
            self.methods.append(dict(method, Class=4, Class_SHA256='a' * 64, declared_slot=uid - 1,
                                     bindings=[], deferred_types=[], original_handlers=[]))
            self.blocks[uid] = {s: f'{s} PROC\n ret\n{s} ENDP\n'
                                for s in (f'boom_m{uid}', f'boom_m{uid}_body')}
        self.request = dict(verified=True, selection='base', original_method_roots=self.roots,
                            deferred_UIDs=[], dispatch_rows_pruned=False,
                            required_interface_sites=[], required_interface_tables=[])
        self.ordinary = dict(verified=True, retired=[dict(symbol='boom_m1', ordinary_factory=False)])
        self.ctors = dict(verified=True, retired=[dict(UID=2, symbol='boom_m2', Class=4, slot=1,
                          original_Class_SHA256='a' * 64, original_Code_SHA256='2' * 64,
                          descriptor='()V', Java_implementation_supplied=False)])

    def read(self, ref):
        self.assertEqual(ref, 'base')
        return self.parent

    def create(self):
        return D.create('base', self.request, self.methods, self.blocks,
                        ordinary=self.ordinary, constructors=self.ctors, read=self.read)

    def test_both_banks_round_trip_without_replacing_parent_maps(self):
        before = deepcopy(self.parent)
        patch = self.create()
        selection = D.PATCH.restore(patch, read=self.read)
        self.assertEqual(self.parent, before)
        self.assertEqual(selection['exports'], ['boom_m1', 'boom_m2'])
        self.assertEqual(selection['unprovided_diagnostic_symbols'], ['boom_m9'])
        self.assertEqual(selection['selected_methods']['2']['name'], '<init>')
        self.assertEqual(len(selection['selected_function_sha256']), 4)
        self.assertEqual(patch['retired'], ['boom_m1'])
        self.assertFalse(patch['classes'] or patch['pending'])

    def test_missing_body_and_duplicate_registration(self):
        body = self.blocks[2].pop('boom_m2_body')
        self.assertRaises(ValueError, self.create)
        self.blocks[2]['boom_m2_body'] = body
        self.parent['selected_function_sha256']['boom_m2_body'] = 'b' * 64
        self.assertRaises(ValueError, self.create)

    def test_wrong_constructor_slot_or_digest(self):
        self.ctors['retired'][0]['slot'] = 0
        self.assertRaises(ValueError, self.create)
        self.ctors['retired'][0].update(slot=1, original_Code_SHA256='1' * 64)
        self.assertRaises(ValueError, self.create)

    def test_selection_must_cover_exact_retirement_sets(self):
        self.ordinary['retired'].append(dict(symbol='boom_m2', ordinary_factory=False))
        self.assertRaises(ValueError, self.create)
        self.ordinary['retired'].pop()
        self.ctors['retired'].clear()
        self.assertRaises(ValueError, self.create)

    def test_different_class_or_transformation(self):
        self.roots[0]['origin']['transformed'] = True
        self.assertRaises(ValueError, self.create)
        self.roots[0]['origin'].pop('transformed')
        self.parent['selected_classes'][0]['source_sha256'] = 'd' * 64
        self.assertRaises(ValueError, self.create)

    def test_new_handler_or_dispatch_requires_full_selection(self):
        self.methods[1]['original_handlers'] = [{}]
        self.assertRaises(ValueError, self.create)
        self.methods[1]['original_handlers'].clear()
        self.request['required_interface_tables'] = [9]
        self.assertRaises(ValueError, self.create)

    def test_tampered_patch_or_changed_parent(self):
        patch = self.create()
        patch['additions']['selected_methods']['2']['name'] = 'unrelated'
        self.assertRaises(ValueError, D.PATCH.restore, patch, read=self.read)
        self.request['selection'] = 'other'
        self.assertRaises(ValueError, self.create)


class RegisteredSystemCalls(unittest.TestCase):
    def setUp(self):
        desc = '(Ljava/lang/Object;ILjava/lang/Object;II)V'
        caller = dict(name='copy', descriptor='([Ljava/lang/Object;[Ljava/lang/Object;)V', access=9)
        native = dict(name='arraycopy', descriptor=desc, access=0x109)
        code = bytes.fromhex('2a032b0304b80003b1')
        self.classes, self.files = [], {}
        member = dict(owner='java/lang/System', name='arraycopy', descriptor=desc, interface=False)
        for index, (name, method) in enumerate([('Demo', caller), ('java/lang/System', native)]):
            origin = dict(loader='bootstrap', sha256=sha256(name.encode()).hexdigest(), source_id='jdk:java.base')
            self.classes.append(dict(id=index, name=name, origin=origin, method_ids=[index + 1], access=0x31))
            self.files[name] = SimpleNamespace(name=name, access=0x31, parent=None, methods=[method],
                                               code=lambda m: dict(bytes=code) if m is caller else None,
                                               member={3: member}.__getitem__)
        self.native = dict(native, method=2, class_id=1, class_sha256=self.classes[1]['origin']['sha256'],
                           operation=2, assembly_unit=0)
        self.parent = dict.fromkeys(D.PATCH.SOURCE.IDENTITIES, 'locked')
        self.parent.update(selected_methods={}, selected_native_methods={'2': self.native}, dispatch_rows_pruned=False,
                           selected_function_sha256={}, requested_method_roots=[], exports=[],
                           unprovided_diagnostic_symbols=['boom_m1'],
                           selected_classes=[dict(class_id=c['id'], name=c['name'], fields=[],
                                                  source_sha256=c['origin']['sha256']) for c in self.classes])
        source = D._load('original-method-call-plan').SOURCE
        root, _, _ = source._method(self, self.classes[0], 0, {})
        self.request = dict(source.discover_roots(self, self.parent, [root]), selection='base',
                            dispatch_rows_pruned=False, required_interface_sites=[], required_interface_tables=[])
        self.method = dict(caller, UID=1, Class=0, declared_slot=0, Class_SHA256=self.classes[0]['origin']['sha256'],
                           Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 2, 3, 4, 5, 8],
                           deferred_types=[], original_handlers=[], bindings=[
                               dict(label='boom_m2', kind='native_declaration', caller_class=0, caller_method=1,
                                    constant=3, opcode=184, resolved_method=2, descriptor=desc, implemented=False)])
        self.machine = dict(verified=True, all_imports_resolved=True, complete_COFF_equal=True,
                            available_imports=['boom_m2'], diagnostic_imports=[], absent_imports=[],
                            units=[dict(UID=1, imports=['boom_m2'], complete_COFF_equal=True)])

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['name'] == name and c['origin']['loader'] == loader), None)

    def select(self):
        procedures = {1: {n: f'{n} PROC\n ret\n{n} ENDP\n' for n in ('boom_m1', 'boom_m1_body')}}
        ordinary = dict(verified=True, retired=[dict(symbol='boom_m1', ordinary_factory=False)])
        return D.create_with_system_calls('base', self.request, [self.method], procedures, ordinary=ordinary,
                                          constructors=dict(verified=True, retired=[]), read=lambda _: self.parent,
                                          sources=self, machine=self.machine)

    def test_registered_native_keeps_original_position(self):
        before = deepcopy(self.parent)
        delta, positions = self.select()
        self.assertEqual(before, self.parent)
        self.assertEqual(delta['retired'], ['boom_m1'])
        self.assertEqual([(r['PC'], r['end_PC'], r['label']) for r in positions[1]], [(5, 8, 'boom_m2')])

    def test_wrong_registration_or_declaration(self):
        for field, value in [('class_sha256', 'f' * 64), ('operation', 1), ('method', 3), ('access', 9)]:
            with self.subTest(field=field), patch.dict(self.native, {field: value}):
                self.assertRaises(ValueError, self.select)

    def test_diagnostic_or_missing_caller_import(self):
        self.parent['unprovided_diagnostic_symbols'].append('boom_m2')
        self.assertRaises(ValueError, self.select)
        self.parent['unprovided_diagnostic_symbols'].pop()
        self.machine['units'][0]['imports'].clear()
        self.assertRaises(ValueError, self.select)

    def test_replay_rejects_wrong_binding_or_missing_call(self):
        with patch.dict(self.method['bindings'][0], constant=7):
            self.assertRaises(ValueError, self.select)
        self.method['bindings'].clear()
        self.assertRaises(ValueError, self.select)


class RetainedInterfaces(unittest.TestCase):
    def setUp(self):
        # Two calls on the same receiver share a constant and a single imported adapter.
        direct = DirectSelection()
        direct.setUp()
        self.parent = direct.parent
        self.request = direct.request
        self.ordinary = direct.ordinary
        self.blocks = {1: direct.blocks[1]}
        self.methods = direct.methods[:1]
        self.request['original_method_roots'] = direct.roots[:1]
        code = bytes.fromhex('2a b9 00 07 01 00 2a b9 00 07 01 00 60 ac')
        for item in (self.methods[0], self.request['original_method_roots'][0]):
            item.update(name='sum', descriptor='()I', Code_SHA256=sha256(code).hexdigest())
        label = 'boom_batch_call_4_7_185'
        dispatch = dict(symbolic_owner=5, receiver_constraint=5, resolved_owner=5,
                        resolved_index=0, interface=True)
        binding = dict(label=label, constant=7, caller_class=4, opcode=185, descriptor='()I',
                       dispatch=dispatch, resolved_method=22)
        self.site = dict(binding, class_sha256='a' * 64, caller_methods=[1, 3],
                         table=8, diagnostic=None)
        error = dict(receiver=12, target=None, error=2)
        self.table = dict(id=8, resolved_method=22, interface=True, diagnostic=None,
                          rows=[dict(receiver=4, target=21, error=0), error.copy()])
        self.parent.update(selected_dispatch_sites={label: self.site},
                           selected_dispatch_tables={'8': self.table}, dispatch_rows_pruned=False)
        self.methods[0].update(Code_hex=code.hex(), emitted_PCs=[0, 1, 6, 7, 12, 13],
                               bindings=[dict(binding, caller_method=1, kind='virtual_dispatch')
                                         for _ in range(2)])
        self.units = [dict(UID=1, complete_COFF_equal=True, imports=[label])]
        member = dict(owner='List', name='size', descriptor='()I', interface=True)
        cls = dict(origin=dict(sha256='a' * 64), method_ids=[1, 2])
        raw = SimpleNamespace(member=lambda i: member if i == 7 else None)
        self.sources = SimpleNamespace(classes={4: cls}, raw=lambda _: raw)
        self.request.update(execution_inferred=False, pending_interface_targets=[], virtual_sites=[],
                            dispatch_sources=[], calls=[], verified_interface_calls=[])
        for pc in (1, 7):
            self.request['calls'].append(dict(caller=1, PC=pc, kind='interface-dispatch', opcode=185,
                                              constant=7, member=member.copy()))
            self.request['verified_interface_calls'].append(dict(
                caller=1, PC=pc, site=label, table=8, site_selected=True, table_selected=True,
                member=member.copy(), groups={'21': [4]}, error_rows=[error.copy()]))

    def create(self):
        return D.create_with_interfaces('base', self.request, self.methods, self.blocks,
                                        ordinary=self.ordinary, read=lambda _: self.parent,
                                        sources=self.sources, units=self.units)

    def test_shared_import_preserves_both_positions_and_complete_table(self):
        before = deepcopy(self.parent)
        patch, plan = self.create()
        self.assertEqual(self.parent, before)
        self.assertEqual([r['PC'] for r in plan['calls']], [1, 7])
        self.assertEqual([r['end_PC'] for r in plan['calls']], [6, 12])
        self.assertEqual(plan['tables'], {'8': self.table})
        self.assertFalse(plan['execution_inferred'])
        self.assertEqual(patch['retired'], ['boom_m1'])
        self.assertEqual(set(patch['additions']), {'selected_methods', 'selected_function_sha256'})

    def test_missing_or_repeated_position(self):
        self.request['verified_interface_calls'][1]['PC'] = 1
        self.assertRaises(ValueError, self.create)
        self.request['verified_interface_calls'].pop()
        self.assertRaises(ValueError, self.create)

    def test_each_instruction_requires_its_binding(self):
        self.methods[0]['bindings'].pop()
        self.assertRaises(ValueError, self.create)

    def test_drop_receiver_or_error(self):
        proof = self.request['verified_interface_calls'][1]
        errors = proof.pop('error_rows')
        proof['error_rows'] = []
        self.assertRaises(ValueError, self.create)
        proof.update(error_rows=errors, groups={})
        self.assertRaises(ValueError, self.create)

    def test_constant_pool_member_cannot_be_substituted(self):
        self.request['calls'][0]['member']['name'] = 'other'
        self.request['verified_interface_calls'][0]['member']['name'] = 'other'
        self.assertRaises(ValueError, self.create)

    def test_unpaired_or_wrong_import(self):
        self.units[0]['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.create)
        self.units[0].update(complete_COFF_equal=True, imports=['boom_batch_call_4_8_185'])
        self.assertRaises(ValueError, self.create)

    def test_new_or_redirected_dispatch(self):
        self.request['required_interface_tables'] = [8]
        self.assertRaises(ValueError, self.create)
        self.request['required_interface_tables'].clear()
        self.table['resolved_method'] = 23
        self.assertRaises(ValueError, self.create)

    def test_other_bindings_and_pending_targets_rejected(self):
        self.request['pending_interface_targets'] = [21]
        self.assertRaises(ValueError, self.create)
        self.request['pending_interface_targets'].clear()
        self.methods[0]['bindings'][1]['kind'] = 'native_declaration'
        self.assertRaises(ValueError, self.create)


class NewInterfaceEntries(unittest.TestCase):
    def setUp(self):
        RetainedInterfaces.setUp(self)
        self.label = self.site['label']
        self.parent.update(selected_dispatch_sites={}, selected_dispatch_data_sha256={})
        self.request['required_interface_sites'] = [self.label]
        for call in self.request['verified_interface_calls']:
            call['site_selected'] = False
        self.methods[0]['assembly_SHA256'] = 'b' * 64
        self.units[0]['assembly'] = dict(digest=dict(sha256='b' * 64))
        self.sources.summary = dict(string_concat={})
        self.ready = D._load('original-ready-batch')
        adapter = self.ready.ADAPTERS
        body = adapter._dispatch_body(self.label, '8')
        data = 'boom_batch_vconstraints_' + self.label
        self.additions = dict(selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_data_sha256={data: 'c' * 64},
                              selected_function_sha256={self.label: sha256(body.encode()).hexdigest()})
        self.proposal = dict(
            additions=self.additions, procedures={self.label: body}, retained_tables=['8'], inputs=[],
            positions=adapter.requests(self.methods, [self.label])[1], concat_data=None,
            dispatch_data=dict(complete_cached_data_replay=True, receiver_pruning=False,
                               tables=[], sites=[self.label], exports=[data], unselected_target_UIDs=[]))

    def create(self):
        # Supply the cached dispatch fragment but exercise the real assembler
        # input builder, position checks, replay hashes and selection patch.
        load_module = D._load
        def module(name):
            return self.ready if name == 'original-ready-batch' else load_module(name)
        with (patch.object(D, '_load', side_effect=module),
              patch.object(self.ready.ADAPTERS, 'select', return_value=self.proposal)):
            return RetainedInterfaces.create(self)

    def test_shared_new_entry_keeps_each_original_instruction(self):
        before = deepcopy(self.parent)
        delta, proof = self.create()
        self.assertEqual(self.parent, before)
        current = D.PATCH.restore(delta, read=lambda _: self.parent)
        self.assertNotIn('selected_dispatch_tables', delta['additions'])
        self.assertEqual(current['selected_dispatch_tables'], before['selected_dispatch_tables'])
        self.assertEqual(current['selected_dispatch_sites'], {self.label: self.site})
        unit = proof['adapters']['unit']
        self.assertEqual(unit['exports'], [self.label])
        self.assertEqual([p['PC'] for p in unit['positions']], [1, 7])
        self.assertEqual(unit['assembly'].count(self.label + ' PROC'), 1)
        self.assertIn('boom_batch_vtable8', unit['imports'])

    def test_duplicate_unrequested_or_extra_entry(self):
        for required in ([], [self.label] * 2, [self.label, 'boom_batch_call_4_8_185']):
            with self.subTest(required=required):
                self.request['required_interface_sites'] = required
                self.assertRaises(ValueError, self.create)

    def test_already_installed_entry(self):
        self.parent['selected_dispatch_sites'][self.label] = self.site
        self.assertRaises(ValueError, self.create)

    def test_unavailable_table(self):
        self.parent['selected_dispatch_tables'].clear()
        self.assertRaises(ValueError, self.create)

    def test_wrong_position_or_receiver_coverage(self):
        self.request['verified_interface_calls'][1]['site_selected'] = True
        self.assertRaises(ValueError, self.create)
        self.request['verified_interface_calls'][1].update(site_selected=False, error_rows=[])
        self.assertRaises(ValueError, self.create)

    def test_caller_assembly_mismatch(self):
        self.units[0]['assembly']['digest']['sha256'] = 'd' * 64
        self.assertRaises(ValueError, self.create)

    def test_constraint_collision(self):
        self.parent['selected_dispatch_data_sha256'].update(self.additions['selected_dispatch_data_sha256'])
        self.assertRaises(ValueError, self.create)

    def test_missing_instruction_in_cached_fragment(self):
        self.proposal['positions'].pop()
        self.assertRaises(ValueError, self.create)


class ConstructorInterfaces(unittest.TestCase):
    """A fresh constructor, a retained super constructor and two calls through one adapter."""

    def setUp(self):
        NewInterfaceEntries.setUp(self)
        direct = DirectSelection()
        direct.setUp()
        self.ctors = direct.ctors
        self.blocks[2] = direct.blocks[2]
        self.request['original_method_roots'].append(direct.roots[1])
        self.methods.append(direct.methods[1])
        bodies = [('2ab9000701002ab90007010060bb000959b7000857ac', [0, 1, 6, 7, 12, 13, 16, 17, 20, 21]),
                  ('2ab70001b1', [0, 1, 4])]
        for (code, pcs), method, root in zip(bodies, self.methods, self.request['original_method_roots'], strict=True):
            digest = sha256(bytes.fromhex(code)).hexdigest()
            method.update(Code_hex=code, emitted_PCs=pcs, Code_SHA256=digest)
            root['Code_SHA256'] = digest
        self.ctors['retired'][0]['original_Code_SHA256'] = self.methods[1]['Code_SHA256']
        self.methods[1]['assembly_SHA256'] = 'd' * 64
        self.units[0]['imports'].append('boom_m2')
        self.units.append(dict(UID=2, complete_COFF_equal=True, imports=['boom_m4'],
                               assembly=dict(digest=dict(sha256='d' * 64))))
        self.parent['selected_methods']['4'] = dict(class_id=7, name='<init>', descriptor='()V',
                                                   source_sha256='e' * 64, code_sha256='f' * 64)
        for caller, pc, cp, target, owner, cid, kind in [(1, 17, 8, 2, 'Example', 4, 'original-code'),
                                                        (2, 1, 1, 4, 'Object', 7, 'selected')]:
            member = dict(owner=owner, name='<init>', descriptor='()V', interface=False)
            self.request['calls'].append(dict(caller=caller, PC=pc, opcode=183, kind=kind, constant=cp,
                                              target=target, defining_class=cid, member=member))
        self.machine = dict(verified=True, complete_COFF_equal=True, units=self.units, original_methods=self.methods,
                            absent_imports=[self.label], available_imports=['boom_m4'], diagnostic_imports=[],
                            linked=False, executed=False, diagnostic_replacements_required=['boom_m1', 'boom_m2'])
        self.plan = D._load('original-method-call-plan')

    def create(self):
        # Inject the two source discovery results. Replay the Code, object inputs,
        # receiver tables, retirements and construction of the patch together.
        modules = {'original-ready-batch': self.ready, 'original-method-call-plan': self.plan}
        load_module = D._load
        with (patch.object(D, '_load', side_effect=lambda name: modules.get(name) or load_module(name)),
              patch.object(self.ready.ADAPTERS, 'select', return_value=self.proposal),
              patch.object(self.plan, '_original_calls', return_value=self.request['calls'])):
            return D.create_with_constructor_interfaces(
                'base', self.request, self.methods, self.blocks, ordinary=self.ordinary, constructors=self.ctors,
                read=lambda _: self.parent, sources=self.sources, machine=self.machine)

    def test_mixed_calls_share_one_adapter_and_preserve_receivers(self):
        before = deepcopy(self.parent)
        delta, proof = self.create()
        self.assertEqual(self.parent, before)
        current = D.PATCH.restore(delta, read=lambda _: self.parent)
        self.assertEqual(current['selected_dispatch_tables'], before['selected_dispatch_tables'])
        self.assertEqual(set(current['selected_methods']), {'1', '2', '4'})
        self.assertEqual(proof['adapters']['unit']['exports'], [self.label])
        self.assertEqual([(c['caller'], c['PC'], c['label']) for c in proof['calls']],
                         [(1, 1, self.label), (1, 7, self.label), (1, 17, 'boom_m2'), (2, 1, 'boom_m4')])
        self.assertFalse(proof['execution_inferred'])

    def test_missing_constructor_retirement(self):
        self.ctors['retired'].clear()
        self.assertRaises(ValueError, self.create)

    def test_unavailable_super_constructor(self):
        self.machine['available_imports'].clear()
        self.assertRaises(ValueError, self.create)

    def test_missing_peer_import(self):
        self.units[0]['imports'].remove('boom_m2')
        self.assertRaises(ValueError, self.create)

    def test_unknown_diagnostic_dependency(self):
        self.machine['diagnostic_imports'].append('boom_m9')
        self.assertRaises(ValueError, self.create)

    def test_missing_repeated_interface_call(self):
        self.request['verified_interface_calls'].pop()
        self.assertRaises(ValueError, self.create)

    def test_changed_error_receiver(self):
        self.request['verified_interface_calls'][1]['error_rows'][0]['error'] = 1
        self.assertRaises(ValueError, self.create)

    def test_duplicate_instruction_across_call_kinds(self):
        self.request['calls'][2]['PC'] = 7
        self.assertRaises(ValueError, self.create)

    def test_constructor_descriptor_mismatch(self):
        self.parent['selected_methods']['4']['descriptor'] = '(I)V'
        self.assertRaises(ValueError, self.create)

    def test_wrong_constructor_assembly(self):
        self.units[1]['assembly']['digest']['sha256'] = 'e' * 64
        self.assertRaises(ValueError, self.create)


class ConstructorVirtuals(unittest.TestCase):
    """One constructor loads two arguments through a shared class adapter."""

    def setUp(self):
        ConstructorInterfaces.setUp(self)
        self.label = 'boom_batch_call_4_7_182'
        member = dict(owner='Base', name='size', descriptor='()I', interface=False)
        self.site.update(label=self.label, opcode=182, caller_methods=[2])
        self.site['dispatch']['interface'] = False
        self.table['interface'] = False
        self.parent['selected_methods']['21'] = dict(class_id=4, name='size', descriptor='()I',
                                                      source_sha256='a' * 64, code_sha256='f' * 64)
        self.parent['selected_methods']['4']['descriptor'] = '(I)V'
        self.sources.raw = lambda _: SimpleNamespace(member=lambda i: member if i == 7 else None)
        create, ctor = self.methods
        bindings = create['bindings']
        for binding in bindings:
            binding.update(label=self.label, caller_method=2, opcode=182)
        create['bindings'], ctor['bindings'] = [], bindings
        bodies = [('bb0009592ab70008b0', [0, 3, 4, 5, 8], 'create', '()LExample;'),
                  ('2a2bb600072bb6000760b70001b1', [0, 1, 2, 5, 6, 9, 10, 13], '<init>', '(LBase;)V')]
        for method, root, (code, pcs, name, desc) in zip(
                self.methods, self.request['original_method_roots'], bodies, strict=True):
            digest = sha256(bytes.fromhex(code)).hexdigest()
            method.update(Code_hex=code, emitted_PCs=pcs, Code_SHA256=digest, name=name, descriptor=desc)
            root.update(Code_SHA256=digest, name=name, descriptor=desc)
        self.ctors['retired'][0].update(original_Code_SHA256=ctor['Code_SHA256'], descriptor=ctor['descriptor'])
        self.units[0]['imports'] = ['boom_m2']
        self.units[1]['imports'].append(self.label)
        self.machine['absent_imports'] = [self.label]
        peer, previous = self.request['calls'][2:]
        peer['member']['descriptor'] = ctor['descriptor']
        previous['member']['descriptor'] = '(I)V'
        peer['PC'], previous['PC'] = 5, 10
        self.request.update(required_interface_sites=[], verified_interface_calls=[], calls=[peer])
        for pc in (2, 6):
            self.request['calls'].append(dict(caller=2, PC=pc, kind='virtual-dispatch', opcode=182,
                                              constant=7, member=member.copy(), target=22, defining_class=5))
            site = dict(caller=2, PC=pc, site=self.label, table=8)
            self.request['virtual_sites'].append(dict(site, site_selected=False, table_selected=True,
                                                       member=member.copy(), error_rows=[self.table['rows'][1].copy()]))
            self.request['dispatch_sources'].append(dict(site, status='selected', UID=21, receivers=[4]))
        self.request['calls'].append(previous)
        self.constructor_model = None
        adapter = self.ready.ADAPTERS
        body = adapter._dispatch_body(self.label, '8')
        data = 'boom_batch_vconstraints_' + self.label
        self.additions.update(selected_dispatch_sites={self.label: self.site},
                              selected_dispatch_data_sha256={data: 'c' * 64},
                              selected_function_sha256={self.label: sha256(body.encode()).hexdigest()})
        self.proposal.update(procedures={self.label: body}, positions=adapter.requests(self.methods, [self.label])[1])
        self.proposal['dispatch_data'].update(sites=[self.label], exports=[data])

    def create(self, retained_diagnostics=frozenset()):
        modules = {'original-ready-batch': self.ready, 'original-method-call-plan': self.plan}
        load_module = D._load
        with (patch.object(D, '_load', side_effect=lambda name: modules.get(name) or load_module(name)),
              patch.object(self.ready.ADAPTERS, 'select', return_value=self.proposal),
              patch.object(self.plan, '_original_calls', return_value=self.request['calls'])):
            return D.create_with_constructor_virtuals(
                'base', self.request, self.methods, self.blocks, ordinary=self.ordinary, constructors=self.ctors,
                read=lambda _: self.parent, sources=self.sources, machine=self.machine,
                constructor_model=self.constructor_model, retained_diagnostics=retained_diagnostics)

    def mixed_sites(self):
        label = 'boom_batch_call_4_9_182'
        ctor = self.methods[1]
        ctor['Code_hex'] = '2a2bb600072bb6000960b70001b1'
        digest = sha256(bytes.fromhex(ctor['Code_hex'])).hexdigest()
        ctor['Code_SHA256'] = self.request['original_method_roots'][1]['Code_SHA256'] = digest
        self.ctors['retired'][0]['original_Code_SHA256'] = digest
        ctor['bindings'][1].update(label=label, constant=9)
        member = self.request['calls'][2]['member']
        self.sources.raw = lambda _: SimpleNamespace(member=lambda i: member if i in (7, 9) else None)
        self.request['calls'][2]['constant'] = 9
        self.request['virtual_sites'][1].update(site=label, table=9, site_selected=True)
        self.request['dispatch_sources'][1].update(site=label, table=9, UID=23, status='retained')
        table = deepcopy(self.table)
        table['id'] = 9
        table['rows'][0]['target'] = 23
        self.parent['selected_dispatch_tables']['9'] = table
        self.parent['selected_dispatch_sites'][label] = dict(self.site, label=label, constant=9, table=9)
        self.parent[D.PATCH.DIAGNOSTICS].insert(1, 'boom_m23')
        self.units[1]['imports'].append(label)
        self.machine['available_imports'].append(label)
        self.proposal['positions'] = self.ready.ADAPTERS.requests(self.methods, [self.label])[1]
        return label

    def test_mixed_sites_preserve_installed_receivers_and_errors(self):
        label = self.mixed_sites()
        before = deepcopy(self.parent)
        delta, proof = self.create({'boom_m23'})
        current = D.PATCH.restore(delta, read=lambda _: self.parent)
        self.assertEqual(self.parent, before)
        self.assertEqual(current['selected_dispatch_tables'], before['selected_dispatch_tables'])
        self.assertEqual(current['selected_dispatch_sites'][label], before['selected_dispatch_sites'][label])
        self.assertEqual(proof['adapters']['unit']['exports'], [self.label])
        self.assertEqual([r['label'] for r in proof['calls']], ['boom_m2', self.label, label, 'boom_m4'])
        self.assertEqual(proof['retained_diagnostics'], ['boom_m23'])
        self.assertIn('boom_m23', current[D.PATCH.DIAGNOSTICS])
        self.assertFalse(proof['link_ready'])
        self.assertFalse(proof['execution_inferred'])

    def test_mixed_requires_evidence_for_retained_diagnostic(self):
        self.mixed_sites()
        self.assertRaises(ValueError, self.create)
        self.parent[D.PATCH.DIAGNOSTICS].remove('boom_m23')
        self.assertRaises(ValueError, self.create, {'boom_m23'})

    def test_mixed_rejects_retained_on_new_or_missing_entry(self):
        label = self.mixed_sites()
        self.request['virtual_sites'][1]['site_selected'] = False
        self.assertRaises(ValueError, self.create, {'boom_m23'})
        self.request['virtual_sites'][1]['site_selected'] = True
        del self.parent['selected_dispatch_sites'][label]
        self.assertRaises(ValueError, self.create, {'boom_m23'})

    def test_mixed_rejects_provided_or_selected_diagnostic(self):
        self.mixed_sites()
        self.machine['available_imports'].append('boom_m23')
        self.assertRaises(ValueError, self.create, {'boom_m23'})
        self.machine['available_imports'].remove('boom_m23')
        self.parent['selected_methods']['23'] = self.parent['selected_methods']['21'].copy()
        self.assertRaises(ValueError, self.create, {'boom_m23'})

    def test_mixed_static_requires_available_import(self):
        method = self.methods[0]
        method.update(Code_hex='b8000abb0009592ab70008b0', emitted_PCs=[0, 3, 6, 7, 8, 11])
        digest = sha256(bytes.fromhex(method['Code_hex'])).hexdigest()
        method['Code_SHA256'] = self.request['original_method_roots'][0]['Code_SHA256'] = digest
        self.request['calls'][0]['PC'] = 8
        member = dict(owner='Example', name='prepare', descriptor='()V', interface=False)
        self.request['calls'].insert(0, dict(caller=1, PC=0, opcode=184, kind='selected', constant=10,
                                             target=25, defining_class=4, member=member))
        self.parent['selected_methods']['25'] = dict(class_id=4, name='prepare', descriptor='()V', access=9,
                                                      source_sha256='a' * 64, code_sha256='e' * 64)
        self.units[0]['imports'].append('boom_m25')
        self.assertRaises(ValueError, self.create)
        self.machine['available_imports'].append('boom_m25')
        _, proof = self.create()
        self.assertEqual(proof['calls'][0]['label'], 'boom_m25')
        self.units[0]['imports'].remove('boom_m25')
        self.assertRaises(ValueError, self.create)

    def test_shared_adapter_keeps_both_positions_and_super_call(self):
        before = deepcopy(self.parent)
        delta, proof = self.create()
        current = D.PATCH.restore(delta, read=lambda _: self.parent)
        self.assertEqual(self.parent, before)
        self.assertEqual(current['selected_dispatch_tables'], before['selected_dispatch_tables'])
        self.assertEqual(proof['adapters']['unit']['exports'], [self.label])
        self.assertEqual([(r['caller'], r['PC'], r['label']) for r in proof['calls']],
                         [(1, 5, 'boom_m2'), (2, 2, self.label), (2, 6, self.label), (2, 10, 'boom_m4')])
        self.assertFalse(proof['execution_inferred'])

    def test_wrong_receiver_or_error(self):
        self.request['dispatch_sources'][1]['receivers'] = [5]
        self.assertRaises(ValueError, self.create)
        self.request['dispatch_sources'][1]['receivers'] = [4]
        self.request['virtual_sites'][1]['error_rows'] = []
        self.assertRaises(ValueError, self.create)

    def test_wrong_table_or_instruction(self):
        row = self.request['dispatch_sources'][0]
        row['table'] = 9
        self.assertRaises(ValueError, self.create)
        row.update(table=8, PC=6)
        self.assertRaises(ValueError, self.create)

    def test_missing_or_extra_groups(self):
        row = self.request['dispatch_sources'].pop()
        self.assertRaises(ValueError, self.create)
        self.request['dispatch_sources'].extend([row, dict(row, PC=3)])
        self.assertRaises(ValueError, self.create)

    def test_missing_receiver_implementation(self):
        del self.parent['selected_methods']['21']
        self.assertRaises(ValueError, self.create)

    def test_missing_constructor_or_incomplete_object(self):
        self.units[1]['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.create)
        self.units[1]['complete_COFF_equal'] = True
        self.ctors['retired'].clear()
        self.assertRaises(ValueError, self.create)

    def test_interface_or_unresolved_receiver_rejected(self):
        self.request['dispatch_sources'][0]['status'] = 'pending'
        self.assertRaises(ValueError, self.create)
        self.request['dispatch_sources'][0]['status'] = 'selected'
        self.table['interface'] = True
        self.assertRaises(ValueError, self.create)

    def test_redirected_declaration(self):
        self.request['calls'][2]['target'] = 21
        self.assertRaises(ValueError, self.create)

    def use_ordinary_stop(self):
        self.constructor_model = dict(verified=True, diagnostic_only=True, provided_Java_methods=0, rows=[])
        self.parent['unprovided_diagnostic_symbols'].append('boom_m2')
        self.ordinary['retired'].append(dict(symbol='boom_m2', ordinary_factory=False))
        return self.ctors['retired'].pop()

    def test_constructor_with_a_regular_diagnostic(self):
        self.use_ordinary_stop()
        delta, _ = self.create()
        self.assertEqual(delta['retired'], ['boom_m1', 'boom_m2'])
        self.assertEqual(delta['additions']['selected_methods']['2']['name'], '<init>')

    def test_ordinary_stop_cannot_hide_pending_constructor(self):
        row = self.use_ordinary_stop()
        self.constructor_model['rows'].append(row)
        self.assertRaises(ValueError, self.create)

    def test_ordinary_stop_requires_both_verified_banks(self):
        self.use_ordinary_stop()
        self.constructor_model['verified'] = False
        self.assertRaises(ValueError, self.create)
        self.constructor_model = None
        self.assertRaises(ValueError, self.create)


class RetainedVirtualEntries(unittest.TestCase):
    """An inherited accessor followed by an invokevirtual on a final class."""

    def setUp(self):
        fixture = DirectSelection()
        fixture.setUp()
        self.parent = fixture.parent
        self.request = fixture.request
        self.ordinary = fixture.ordinary
        self.methods = fixture.methods[:1]
        self.blocks = {1: fixture.blocks[1]}
        self.label = 'boom_batch_call_4_7_182'
        self.provided = {'boom_m23'}
        self.request['original_method_roots'] = fixture.roots[:1]
        code = bytes.fromhex('2a b6 00 07 b6 00 06 ac')
        for item in (self.methods[0], self.request['original_method_roots'][0]):
            item.update(name='read', descriptor='()I', Code_SHA256=sha256(code).hexdigest())
        inherited = dict(owner='Child', name='get', descriptor='()LNumber;', interface=False)
        direct = dict(owner='Number', name='value', descriptor='()I', interface=False)
        self.members = {7: inherited, 6: direct}
        self.classes = {}
        self.raw = {}
        for cid, name, parent, access, uid, member, body in [
                (4, 'Example', 'Child', 1, 1, dict(name='read', descriptor='()I'), code),
                (5, 'Child', 'Base', 1, None, None, None),
                (6, 'Base', None, 1, 22, inherited, b'\x01\xb0'),
                (7, 'Number', None, 17, 23, direct, b'\x03\xac')]:
            origin = dict(loader='bootstrap', sha256='a' * 64 if cid == 4 else str(cid) * 64)
            self.classes[cid] = dict(id=cid, name=name, access=access, origin=origin,
                                     method_ids=[uid] if uid else [])
            methods = [dict(name=member['name'], descriptor=member['descriptor'], access=1)] if uid else []
            self.raw[cid] = SimpleNamespace(name=name, parent=parent, access=access, methods=methods,
                                            member=self.members.get, code=lambda _, b=body: dict(bytes=b))
            if uid in (22, 23):
                self.parent['selected_methods'][str(uid)] = dict(
                    class_id=cid, name=member['name'], descriptor=member['descriptor'],
                    source_sha256=origin['sha256'], code_sha256=sha256(body).hexdigest())
        self.sources = SimpleNamespace(
            classes=self.classes, raw=lambda cls: self.raw[cls['id']], summary=dict(string_concat={}),
            lookup=lambda loader, name: next((c for c in self.classes.values() if c['name'] == name), None))
        dispatch = dict(symbolic_owner=5, receiver_constraint=5, resolved_owner=6,
                        resolved_index=0, interface=False)
        binding = dict(label=self.label, constant=7, caller_class=4, opcode=182,
                       descriptor='()LNumber;', dispatch=dispatch, resolved_method=22)
        self.site = dict(binding, class_sha256='a' * 64, caller_methods=[1], table=8, diagnostic=None)
        self.table = dict(id=8, resolved_method=22, interface=False, diagnostic=None,
                          rows=[dict(receiver=r, target=22, error=0) for r in (4, 5)])
        self.parent.update(selected_dispatch_sites={}, selected_dispatch_data_sha256={},
                           selected_dispatch_tables={'8': self.table}, dispatch_rows_pruned=False)
        self.methods[0].update(Code_hex=code.hex(), emitted_PCs=[0, 1, 4, 7], assembly_SHA256='b' * 64,
                               bindings=[dict(binding, caller_method=1, kind='virtual_dispatch')])
        self.units = [dict(UID=1, complete_COFF_equal=True, imports=[self.label, 'boom_m23'],
                           assembly=dict(digest=dict(sha256='b' * 64)))]
        site = dict(caller=1, PC=1, site=self.label, table=8, member=inherited.copy(), error_rows=[],
                    site_selected=False, table_selected=True,
                    inherited=dict(symbolic_owner=5, resolved_owner=6, resolved_index=0, resolved_method=22))
        self.request.update(
            execution_inferred=False, pending_interface_targets=[], verified_interface_calls=[],
            virtual_sites=[site], dispatch_sources=[dict(caller=1, PC=1, UID=22, receivers=[4, 5])],
            calls=[dict(caller=1, PC=1, kind='inherited-or-special-resolution', opcode=182,
                        constant=7, member=inherited.copy()),
                   dict(caller=1, PC=4, kind='selected', opcode=182, constant=6,
                        target=23, defining_class=7, member=direct.copy())])
        self.ready = D._load('original-ready-batch')
        adapter = self.ready.ADAPTERS
        proc = adapter._dispatch_body(self.label, '8')
        data = 'boom_batch_vconstraints_' + self.label
        self.proposal = dict(
            additions=dict(selected_dispatch_sites={self.label: self.site},
                           selected_dispatch_data_sha256={data: 'c' * 64},
                           selected_function_sha256={self.label: sha256(proc.encode()).hexdigest()}),
            procedures={self.label: proc}, retained_tables=['8'], inputs=[],
            positions=adapter.requests(self.methods, [self.label])[1], concat_data=None,
            dispatch_data=dict(complete_cached_data_replay=True, receiver_pruning=False,
                               tables=[], sites=[self.label], exports=[data], unselected_target_UIDs=[]))

    def create(self):
        load_module = D._load
        def module(name):
            return self.ready if name == 'original-ready-batch' else load_module(name)
        with (patch.object(D, '_load', side_effect=module),
              patch.object(self.ready.ADAPTERS, 'select', return_value=self.proposal)):
            return D.create_with_virtuals('base', self.request, self.methods, self.blocks,
                                          ordinary=self.ordinary, read=lambda _: self.parent,
                                          sources=self.sources, units=self.units, provided=self.provided)

    def test_one_new_adapter_and_one_final_call(self):
        before = deepcopy(self.parent)
        delta, proof = self.create()
        self.assertEqual(before, self.parent)
        self.assertEqual([(r['PC'], r['label']) for r in proof['calls']], [(1, self.label), (4, 'boom_m23')])
        self.assertEqual(proof['calls'][0]['inherited']['method'], 22)
        self.assertEqual(proof['adapters']['unit']['exports'], [self.label])
        current = D.PATCH.restore(delta, read=lambda _: self.parent)
        self.assertEqual(current['selected_dispatch_tables'], before['selected_dispatch_tables'])
        self.assertEqual(current['selected_dispatch_sites'], {self.label: self.site})

    def use_constructor(self):
        # new Number; dup; aload_0; invokevirtual get; invokespecial <init>; areturn
        code = bytes.fromhex('bb 00 08 59 2a b6 00 07 b7 00 06 b0')
        descriptor = '()LNumber;'
        self.raw[4].methods[0]['descriptor'] = descriptor
        self.raw[4].code = lambda _: dict(bytes=code)
        for row in (self.methods[0], self.request['original_method_roots'][0]):
            row.update(descriptor=descriptor, Code_SHA256=sha256(code).hexdigest())
        self.methods[0].update(Code_hex=code.hex(), emitted_PCs=[0, 3, 4, 5, 8, 11])
        for row in (self.request['virtual_sites'][0], self.request['dispatch_sources'][0],
                    self.request['calls'][0]):
            row['PC'] = 5
        body = bytes.fromhex('2a b7 00 01 b1')
        self.raw[7].code = lambda _: dict(bytes=body)
        self.parent['selected_methods']['23']['code_sha256'] = sha256(body).hexdigest()
        for row in (self.members[6], self.raw[7].methods[0], self.parent['selected_methods']['23']):
            row.update(name='<init>', descriptor='(LNumber;)V')
        self.request['calls'][1].update(PC=8, opcode=183, member=self.members[6].copy())
        self.proposal['positions'] = self.ready.ADAPTERS.requests(self.methods, [self.label])[1]

    def test_virtual_argument_and_selected_constructor_share_one_caller(self):
        self.use_constructor()
        before = deepcopy(self.parent)
        patch, proof = self.create()
        self.assertEqual(before, self.parent)
        self.assertEqual([(r['PC'], r['end_PC'], r['label']) for r in proof['calls']],
                         [(5, 8, self.label), (8, 11, 'boom_m23')])
        self.assertEqual(proof['adapters']['unit']['exports'], [self.label])
        self.assertNotIn('selected_dispatch_tables', patch['additions'])

    def test_constructor_requires_selected_code_and_provider(self):
        self.use_constructor()
        self.provided.clear()
        self.assertRaises(ValueError, self.create)
        self.provided.add('boom_m23')
        del self.parent['selected_methods']['23']
        self.assertRaises(ValueError, self.create)

    def test_constructor_cannot_be_redirected_to_another_import(self):
        self.use_constructor()
        self.request['calls'][1]['target'] = 22
        self.units[0]['imports'].append('boom_m22')
        self.provided.add('boom_m22')
        self.assertRaises(ValueError, self.create)

    def test_non_constructor_special_call_is_not_accepted(self):
        self.request['calls'][1]['opcode'] = 183
        self.assertRaisesRegex(ValueError, 'selected constructors', self.create)

    def test_preexisting_site_requires_no_new_adapter(self):
        self.parent['selected_dispatch_sites'][self.label] = self.site
        self.request['virtual_sites'][0]['site_selected'] = True
        delta, proof = self.create()
        self.assertNotIn('adapters', proof)
        self.assertNotIn('selected_dispatch_sites', delta['additions'])

    def test_inherited_owner_must_match_original_chain(self):
        self.request['virtual_sites'][0]['inherited']['resolved_owner'] = 5
        self.assertRaises(ValueError, self.create)

    def test_all_receivers_required(self):
        self.request['dispatch_sources'][0]['receivers'].pop()
        self.assertRaises(ValueError, self.create)

    def test_direct_target_requires_provider_and_caller_import(self):
        self.provided.clear()
        self.assertRaises(ValueError, self.create)
        self.provided.add('boom_m23')
        self.units[0]['imports'].remove('boom_m23')
        self.assertRaises(ValueError, self.create)

    def test_overridable_call_cannot_use_direct_target(self):
        self.classes[7]['access'] = self.raw[7].access = 1
        self.assertRaises(ValueError, self.create)

    def test_wrong_class_member_or_table_kind(self):
        self.table['interface'] = True
        self.assertRaises(ValueError, self.create)
        self.table['interface'] = False
        self.members[7]['name'] = 'other'
        self.assertRaises(ValueError, self.create)

    def test_cannot_omit_direct_edge_or_redirect_to_interface(self):
        edge = self.request['calls'].pop()
        self.assertRaises(ValueError, self.create)
        self.request['calls'].append(dict(edge, opcode=185, kind='interface-dispatch'))
        self.assertRaises(ValueError, self.create)


class DirectStrings(unittest.TestCase):
    def setUp(self):
        # Two loads use the same resolver but have different instruction widths.
        code = bytes.fromhex('12 09 57 13 00 09 57 b1')
        blob = class_file(code, b'hi')
        digest = sha256(blob).hexdigest()
        origin = dict(loader='bootstrap', sha256=digest)
        self.originals = {3: (dict(name='Example', id=3, origin=origin, method_ids=[41]), blob)}
        self.parent = dict.fromkeys(D.PATCH.SOURCE.IDENTITIES, 'locked')
        self.parent.update(selected_methods={}, selected_function_sha256={}, requested_method_roots=[],
                           exports=[], unprovided_diagnostic_symbols=['boom_m41', 'boom_m42'],
                           selected_classes=[dict(class_id=3, name='Example', source_sha256=digest, fields=[])])
        root = dict(UID=41, name='run', descriptor='()V', access=9, Code_SHA256=sha256(code).hexdigest())
        self.request = dict(verified=True, selection='parent', deferred_UIDs=[], dispatch_rows_pruned=False,
                            required_interface_sites=[], required_interface_tables=[],
                            original_method_roots=[dict(root, ClassID=3, Class='Example', owner='Example',
                                                        origin=origin, loader='bootstrap', already_selected_Code=False)])
        label = 'boom_batch_literal_load_3_9'
        binding = dict(kind='string_literal_resolution', caller_class=3, caller_method=41, constant=9,
                       resolved_method=None, descriptor='Ljava/lang/String;', label=label, protocol='java/lang/String')
        self.method = dict(root, Class=3, Class_SHA256=digest, declared_slot=0, Code_hex=code.hex(),
                           bindings=[dict(binding, opcode=op) for op in (18, 19)], emitted_PCs=[0, 2, 3, 6, 7],
                           deferred_types=[], original_handlers=[])
        self.units = [dict(UID=41, complete_COFF_equal=True, imports=[label, 'boom_trace_enter'])]
        self.procs = {41: {s: f'{s} PROC\n ret\n{s} ENDP\n' for s in ('boom_m41', 'boom_m41_body')}}
        self.arguments = dict(ordinary=dict(verified=True, retired=[dict(symbol='boom_m41', ordinary_factory=False)]),
                              constructors=dict(verified=True, retired=[]), read=lambda _: self.parent)
        self.alias = dict(class_id=3, constant=9, symbol=label, canonical=0)
        self.entry = dict(id=0, utf16=[104, 105], java_hash=3329)

    def create(self):
        index = BytesIO()
        with zipfile.ZipFile(index, 'w') as archive:
            archive.writestr('bindings.jsonl', json.dumps(self.alias))
            archive.writestr('canonical.jsonl', json.dumps(self.entry))
        metadata = dict(abi=1, compact_strings=True, canonical_strings=1, root_cells=2, entry_page_size=256)
        return D.create_with_strings('parent', self.request, [self.method], self.procs, originals=self.originals,
                                     metadata=metadata, index=index, units=self.units, **self.arguments)

    def test_distinct_load_positions_reuse_one_import(self):
        before = deepcopy(self.parent)
        patch, calls = self.create()
        self.assertEqual(self.parent, before)
        self.assertEqual([(row['PC'], row['end_PC'], row['canonical']) for row in calls], [(0, 2, 0), (3, 6, 0)])
        result = D.PATCH.restore(patch, read=self.arguments['read'])
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['boom_m42'])
        self.assertFalse(patch['classes'])
        self.assertEqual(result['exports'], ['boom_m41'])

    def test_plain_direct_mode_still_rejects_unverified_literals(self):
        self.assertRaises(ValueError, D.create, 'parent', self.request, [self.method], self.procs, **self.arguments)

    def test_missing_or_unrelated_resolver_import(self):
        label = self.alias['symbol']
        for imports in ([], [label, 'boom_batch_literal_load_3_8']):
            self.units[0]['imports'] = imports
            self.assertRaisesRegex(ValueError, 'caller imports', self.create)

    def test_unpaired_or_different_object(self):
        self.units[0]['complete_COFF_equal'] = False
        self.assertRaises(ValueError, self.create)
        self.units[0].update(UID=42, complete_COFF_equal=True)
        self.assertRaises(ValueError, self.create)

    def test_non_string_binding_is_not_admitted(self):
        self.method['bindings'][1]['kind'] = 'literal_resolution'
        self.assertRaises(ValueError, self.create)

    def test_missing_repeat_or_changed_original_instruction(self):
        self.method['bindings'].pop()
        self.assertRaises(ValueError, self.create)
        self.method['Code_hex'] = 'b1'
        self.assertRaises(ValueError, self.create)

    def test_changed_utf16_or_alias(self):
        self.entry['utf16'][0] = 105
        self.assertRaises(ValueError, self.create)
        self.entry['utf16'][0] = 104
        self.alias['canonical'] = 1
        self.assertRaises(ValueError, self.create)
