"""Join static Function linkage to all the original implementation calls."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    'linked_function', Path(__file__).resolve().parents[1] / 'scripts/original-static-lambda-implementation-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class CapturedIntBatch(unittest.TestCase):
    def setUp(self):
        contract = dict(interface=dict(name='java/util/function/ToIntFunction'), captures=['I'],
                        implementation=dict(reference_kind=6), implementation_member=dict(access=4106, method=10))
        record = dict(type_id=42, contract=contract, object_constructor=dict(method=5),
                      methods=[dict(id=uid, class_id=42) for uid in (61, 62, 63)])
        self.spec = dict(record=record, argument_type=9, bindings={'Arg': 9})
        self.callback = dict(receivers=[42], sites=[dict(factory=62)], tables=[dict(id=8)],
                             captured_to_int=[self.spec], dispatch={},
                             targets=[[61, 'boom_m5'], [62, 'boom_m61'], [63, 'boom_m10']])

    def test_replayed_targets_and_metadata(self):
        original = deepcopy(self.callback)
        result = M.captured_int_factory(self.callback)
        self.assertEqual(result['edges'], [(61, 5), (62, 61), (63, 10)])
        for key in ('captured_to_int', 'sites', 'tables', 'receivers'):
            self.assertEqual(result[key], original[key])
        self.assertEqual(self.callback, original)

    def test_mixed_or_indirect_factory(self):
        for change in (dict(receivers=[42, 43]), dict(captured_to_int=[]),
                       dict(dispatch={'virtual': 1}), dict(package_dispatch={'method': 2})):
            with self.subTest(change=change), self.assertRaises(ValueError):
                M.captured_int_factory(dict(self.callback, **change))

    def test_wrong_capture_or_instance_target(self):
        for change in (dict(captures=['J']), dict(implementation=dict(reference_kind=5)),
                       dict(implementation_member=dict(access=2, method=10))):
            callback = deepcopy(self.callback)
            callback['captured_to_int'][0]['record']['contract'].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                M.captured_int_factory(callback)

    def test_mismatched_entry_rejected_for_every_edge(self):
        for i in range(3):
            callback = deepcopy(self.callback)
            callback['targets'][i][1] += '_body'
            with self.subTest(edge=i), self.assertRaises(ValueError):
                M.captured_int_factory(callback)

    def test_bridge_checks_the_original_argument_type(self):
        factory = M.captured_int_factory(self.callback)
        linked = dict(edges=[dict(caller=63, callee=10)])
        with patch.object(M, '_load') as load:
            check = load.return_value.verify_captured_to_int
            check.return_value = dict(type_id=9, capture_bits=32)
            self.assertEqual(M._verify_int_bridges(1, {}, factory, linked), [check.return_value])
            check.assert_called_once_with(1, {}, self.spec['record'], self.spec['bindings'], linked)
            check.return_value = dict(type_id=8, capture_bits=32)
            self.assertRaises(ValueError, M._verify_int_bridges, 1, {}, factory, linked)


class FunctionImplementation(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('2ab60004b60005b80006b0')
        owner, digest = '1' * 64, sha256(code).hexdigest()
        descriptor = '(LO;)LO;'
        dispatch = dict(interface=False, symbolic_owner=6, receiver_constraint=6)
        self.label = label = 'boom_batch_call_2_4_182'
        site = dict(label=label, caller_class=2, constant=4, opcode=182, resolved_method=31,
                    descriptor='()LO;', dispatch=dispatch)
        self.method = dict(UID=10, Class=2, access=4106, Class_SHA256=owner, Code_SHA256=digest,
                           Code_hex=code.hex(), emitted_PCs=[0, 1, 4, 7, 10], name='f', descriptor=descriptor,
                           bindings=[dict(site, kind='virtual_dispatch', caller_method=10)])
        table = dict(id=90, resolved_method=31, diagnostic=None, interface=False,
                     array_target=None, rows=[dict(receiver=6, target=31, error=0)])
        self.selection = dict(dispatch_rows_pruned=False, selected_dispatch_tables={'90': table},
                              selected_dispatch_sites={label: dict(site, caller_methods=[10], class_sha256=owner,
                                                                   table=90, diagnostic=None)},
                              selected_methods={
                                  '10': dict(class_id=2, name='f', descriptor=descriptor,
                                             source_sha256=owner, code_sha256=digest),
                                  '32': dict(class_id=7, name='number', descriptor='()I',
                                             source_sha256='2' * 64, code_sha256='3' * 64),
                                  '33': dict(class_id=8, name='box', descriptor='(I)LO;')})
        self.request = dict(implementation_ids=[10], deferred_UIDs=[], dispatch_rows_pruned=False,
                            calls=[dict(caller=10, PC=1, opcode=182, constant=4, kind='virtual-dispatch',
                                        member=dict(name='get', descriptor='()LO;', interface=False), target=31),
                                   dict(caller=10, PC=4, opcode=182, constant=5, kind='selected',
                                        member=dict(name='number', descriptor='()I'), target=32,
                                        defining_class=7, inherited_final=True),
                                   dict(caller=10, PC=7, opcode=184, constant=6, kind='selected',
                                        member=dict(name='box', descriptor='(I)LO;'), target=33, defining_class=8)],
                            inherited_final_calls=[dict(caller=10, PC=4, end_PC=7, constant=5, resolved_owner=7,
                                                        resolved_method=32, label='boom_m32',
                                                        class_sha256='2' * 64, code_sha256='3' * 64)])
        self.factory = dict(receivers=[12], edges=[[100, 9], [101, 100], [102, 10]])

    def project(self):
        return M.project([self.method], self.selection, self.request, self.factory)

    def test_checked_invocations_preserve_pc_order(self):
        self.request['calls'].reverse()
        previous = deepcopy(self.request)
        plan = self.project()
        self.assertEqual(self.request, previous)
        self.assertEqual([(r['PC'], r['label']) for r in plan['steps']],
                         [(1, self.label), (4, 'boom_m32'), (7, 'boom_m33')])
        self.assertEqual(list(plan['dispatch']['tables']), ['90'])

    def test_reject_wrong_apply_target(self):
        self.factory['edges'][-1][-1] = 11
        self.assertRaises(ValueError, self.project)

    def test_reject_missing_duplicate_or_changed_direct_call(self):
        calls = self.request['calls']
        for rows in (calls[:-1], calls + calls[2:], calls[:2] + [dict(calls[2], constant=7)]):
            self.request['calls'] = rows
            self.assertRaises(ValueError, self.project)

    def test_reject_different_virtual_target(self):
        self.request['calls'][0]['target'] += 1
        self.assertRaises(ValueError, self.project)

    def test_reject_unproven_final_call(self):
        proof, = self.request['inherited_final_calls']
        for rows in ([], [proof, proof], [dict(proof, resolved_owner=10)], [dict(proof, code_sha256='0' * 64)]):
            self.request['inherited_final_calls'] = rows
            self.assertRaises(ValueError, self.project)
        self.request['calls'][1]['inherited_final'] = False
        self.assertRaises(ValueError, self.project)

    def test_reject_changed_body_or_pc_sequence(self):
        for edits in (dict(Code_hex='b1'), dict(access=1), dict(emitted_PCs=[0, 1, 4, 6, 7, 10]),
                      dict(emitted_PCs=[0, 1, 4, 7, 7, 10])):
            self.assertRaises(ValueError, M.project, [dict(self.method, **edits)], self.selection,
                              self.request, self.factory)


class CallbackOffsets(unittest.TestCase):
    def setUp(self):
        code = '2ab60004572ab6000457b1'
        self.method = dict(UID=12, Class=2, Class_SHA256='1' * 64, name='f',
                           descriptor='(LO;)V', access=8, Code_hex=code,
                           emitted_PCs=[0, 1, 4, 5, 6, 9, 10])
        self.label = 'boom_batch_call_2_4_182'
        self.plan = dict(bodies=[M._body(self.method)],
                         steps=[dict(caller=12, PC=p, end_PC=p + 3, label=self.label, target=31)
                                for p in (1, 6)])
        self.objects = dict(originals={12: self.pair()}, packed=self.pair(), guarded=self.pair(20))

    def pair(self, padding=0, canonical_padding=None):
        pcs = self.method['emitted_PCs']
        assembly = ''.join(f'boom_m12_body_L{p}:\n mov DWORD PTR [rsp+48], {p}\n' for p in pcs)

        def obj(prefix):
            body = bytearray(b'\x90' * prefix)
            relocs = []
            for pc in pcs:
                body.extend(b'\xc7\x44\x24\x30' + pc.to_bytes(4, 'little'))
                if pc in (1, 6):
                    relocs.append((len(body) + 1, 4, 4, (self.label, 0, 0, 32, 2)))
                    body.extend(b'\xe8\0\0\0\0')
            name = 'boom_m12_body'
            return SimpleNamespace(public={name: (name, 0, 1, 32, 2)},
                                   sections={1: dict(flags=0x60000000, size=len(body))},
                                   relocations=lambda _: relocs,
                                   bytes=lambda _, start, size: body[start:start+size])

        return assembly, obj(padding), obj(padding if canonical_padding is None else canonical_padding)

    def qualify(self):
        return M.qualify_call_offsets(self.plan, [self.method], **self.objects)

    def test_repeated_adapter_keeps_both_guarded_offsets(self):
        result = self.qualify()
        self.assertEqual([r['body_offset'] for r in result['original_steps']], [16, 45])
        self.assertEqual([r['body_offset'] for r in result['steps']], [36, 65])
        self.assertEqual([r['PC'] for r in result['steps']], [1, 6])
        self.assertNotIn('body_offset', self.plan['steps'][0])

    def replay(self, positions):
        plan = dict(self.plan, dispatch=dict(sites={self.label: dict(table=50)}))
        with patch.object(M, 'project_replayed', return_value=plan):
            return M.qualify_replayed_batch(None, {}, [self.method], {}, {}, {},
                                            positions=positions, **self.objects)

    def positions(self):
        return [dict(caller=12, PC=pc, end_PC=pc + 3, label=self.label, table=50, body_offset=offset)
                for pc, offset in ((1, 16), (6, 45))]

    def test_replay_checks_standalone_offsets_before_applying_guards(self):
        rows = self.positions()
        plan = self.replay(rows)
        self.assertEqual([r['body_offset'] for r in plan['steps']], [36, 65])
        self.assertEqual(rows, self.positions())

    def test_replay_rejects_missing_or_duplicated_call_to_same_adapter(self):
        a, b = self.positions()
        for rows in ([a], [a, a], [b, a], [a, b, b]):
            with self.assertRaisesRegex(ValueError, 'Standalone callback'):
                self.replay(rows)

    def test_replay_rejects_wrong_table_or_stale_offset(self):
        a, b = self.positions()
        for key, value in dict(table=51, label='other', end_PC=10, caller=13, body_offset=65).items():
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, 'Standalone callback'):
                self.replay([a, dict(b, **{key: value})])

    def test_reject_loss_or_reordering_of_repeated_invocations(self):
        rows = self.plan['steps']
        for altered in ([], rows[:1], rows[::-1], [rows[0], rows[0]]):
            self.plan['steps'] = altered
            with self.assertRaisesRegex(ValueError, 'invocation'):
                self.qualify()

    def test_reject_different_canonical_offsets_at_each_stage(self):
        for key in self.objects:
            original = self.objects[key]
            different = self.pair(0, 1)
            self.objects[key] = {12: different} if key == 'originals' else different
            with self.assertRaisesRegex(ValueError, 'paired objects'):
                self.qualify()
            self.objects[key] = original

    def test_reject_packing_that_moves_body_calls(self):
        self.objects['packed'] = self.pair(1)
        with self.assertRaisesRegex(ValueError, 'Packing'):
            self.qualify()

    def test_reject_changed_original_method(self):
        self.method['Code_hex'] = self.method['Code_hex'].replace('0004', '0005')
        with self.assertRaisesRegex(ValueError, 'inventory'):
            self.qualify()

    def test_reject_unknown_or_missing_object(self):
        for originals in ({}, {12: self.pair(), 13: self.pair()}):
            self.objects['originals'] = originals
            with self.assertRaisesRegex(ValueError, 'inventory'):
                self.qualify()


class CallbackDispatchViews(unittest.TestCase):
    def setUp(self):
        self.calls = [dict(caller=12, PC=pc, end_PC=pc + 3, label='boom_batch_call_2_4_182',
                           call_RVA=addr, adapter_RVA=900) for pc, addr in ((1, 120), (9, 210))]
        direct = dict(caller=12, PC=4, end_PC=7, label='boom_m40', target=40, call_RVA=145, adapter_RVA=850)
        self.steps = [dict(self.calls[0], target=31), direct, dict(self.calls[1], target=31)]

    def test_accepts_shared_adapter_with_interleaved_direct_call(self):
        M._verify_dispatch_calls(self.steps, dict(calls=self.calls))
        M._verify_dispatch_calls([self.steps[1]], None)

    def test_rejects_omitted_dispatch_or_collapsed_calls(self):
        a, b = self.calls
        for view in (None, dict(calls=[a]), dict(calls=[a, a]), dict(calls=[a, b, b])):
            self.assertRaises(ValueError, M._verify_dispatch_calls, self.steps, view)

    def test_rejects_different_adapter_at_same_call_address(self):
        a, b = self.calls
        for key, value in dict(label='other', adapter_RVA=901, call_RVA=120, end_PC=13).items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                M._verify_dispatch_calls(self.steps, dict(calls=[a, dict(b, **{key: value})]))

    def test_rejects_direct_call_in_virtual_path(self):
        self.assertRaises(ValueError, M._verify_dispatch_calls, self.steps,
                          dict(calls=[*self.calls, self.steps[1]]))


class ReplayedCallback(unittest.TestCase):
    def setUp(self):
        self.classes, self.files = [], {}
        members = {1: dict(owner='Child', name='get', descriptor='()LValue;', interface=False),
                   2: dict(owner='Value', name='number', descriptor='()I', interface=False)}
        code = bytes.fromhex('2ab60001b60002ac')

        def add(name, uid, method, descriptor, body, *, access=1, flags=1, parent=None):
            cid = len(self.classes)
            origin = dict(loader='vanilla-application', sha256=sha256(name.encode()).hexdigest())
            self.classes.append(dict(id=cid, origin=origin, name=name, access=access,
                                     method_ids=[] if uid is None else [uid]))
            methods = [] if uid is None else [dict(name=method, descriptor=descriptor, access=flags)]
            self.files[name] = SimpleNamespace(name=name, access=access, methods=methods, parent=parent,
                                               member=members.__getitem__, code=lambda _: dict(bytes=body))
            if uid is None:
                return
            return dict(class_id=cid, name=method, descriptor=descriptor,
                        code_sha256=sha256(body).hexdigest(), source_sha256=origin['sha256'])

        caller = add('Host', 10, 'read', '(LChild;)I', code, flags=9)
        value = add('Value', 12, 'number', '()I', bytes.fromhex('03ac'), access=17)
        base = add('Base', 11, 'get', '()LValue;', bytes.fromhex('01b0'))
        add('Child', None, None, None, None, parent='Base')
        old = {'11': base, '12': value}
        self.previous = dict(selected_methods=old, dispatch_rows_pruned=False)
        dispatch = dict(interface=False, symbolic_owner=3, receiver_constraint=3,
                        resolved_owner=2, resolved_index=0)
        label = 'boom_batch_call_0_1_182'
        binding = dict(caller_class=0, constant=1, opcode=182, descriptor='()LValue;',
                       resolved_method=11, label=label, dispatch=dispatch)
        self.method = dict(UID=10, Class=0, access=9, Class_SHA256=caller['source_sha256'],
                           name='read', descriptor='(LChild;)I', emitted_PCs=[0, 1, 4, 7],
                           bindings=[dict(binding, caller_method=10, kind='virtual_dispatch')],
                           Code_hex=code.hex(), Code_SHA256=caller['code_sha256'])
        site = dict(binding, caller_methods=[10], diagnostic=None, table=50, class_sha256=caller['source_sha256'])
        table = dict(id=50, diagnostic=None, resolved_method=11, interface=False, array_target=None,
                     rows=[dict(receiver=2, target=11), dict(receiver=3, target=11)])
        self.current = dict(selected_methods=deepcopy({**old, '10': caller}), dispatch_rows_pruned=False,
                            selected_dispatch_sites={label: site}, selected_dispatch_tables={'50': table})
        source = M.CALLS.SOURCE
        root, _, _ = source._method(self, self.classes[0], 0, old)
        walk = source.discover_roots(self, self.previous, [root])
        self.request = dict(walk, implementation_ids=[10], inherited_final_calls=[], dispatch_rows_pruned=False)
        self.factory = dict(receivers=[4], edges=[[20, 9], [21, 20], [22, 10]])

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['name'] == name and c['origin']['loader'] == loader), None)

    def project(self):
        return M.project_replayed(self, self.previous, [self.method], self.current, self.request, self.factory)

    def test_inherited_and_final_calls_keep_separate_positions(self):
        before = deepcopy(self.request)
        plan = self.project()
        self.assertEqual([(r['PC'], r['end_PC'], r['label'], r['target']) for r in plan['steps']],
                         [(1, 4, 'boom_batch_call_0_1_182', 11), (4, 7, 'boom_m12', 12)])
        self.assertEqual(plan['dispatch']['tables'], self.current['selected_dispatch_tables'])
        self.assertEqual(self.request, before)
        self.assertRaises(ValueError, M.project, [self.method], self.current, self.request, self.factory)

    def test_removing_final_invalidates_direct_call(self):
        self.classes[1]['access'] = self.files['Value'].access = 1
        self.assertRaises(ValueError, self.project)

    def test_changed_declaration_or_dispatch_fails(self):
        self.method['bindings'][0]['dispatch']['resolved_owner'] = 3
        self.assertRaises(ValueError, self.project)

    def test_changed_selected_direct_method_fails(self):
        self.current['selected_methods']['12']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.project)

    def test_replayed_call_cannot_forge_an_inherited_target(self):
        self.request['calls'][0]['target'] = 12
        self.assertRaises(ValueError, self.project)


class StaticDependencies(unittest.TestCase):
    def setUp(self):
        self.classes, self.files, self.methods = [], {}, []
        selected = {}
        # The helper is shared by two call sites. Its UID precedes the factory target.
        for name, uid, targets in [('Host', 30, ['Helper', 'Helper']), ('Helper', 10, ['Bridge']),
                                   ('Bridge', 20, ['Ready']), ('Ready', 40, []), ('Other', 50, ['Other'])]:
            cid = len(self.classes)
            code = bytes.fromhex('b80001' * len(targets) + 'b1')
            origin = dict(loader='vanilla-application', sha256=sha256(name.encode()).hexdigest())
            member = dict(name='run', descriptor='()V')
            refs = {1: dict(member, owner=targets[0], interface=False)} if targets else {}
            self.classes.append(dict(id=cid, name=name, origin=origin, access=1, method_ids=[uid]))
            self.files[name] = SimpleNamespace(name=name, access=1, parent=None, methods=[dict(member, access=9)],
                                               member=refs.__getitem__, code=lambda _, b=code: dict(bytes=b))
            digest = sha256(code).hexdigest()
            selected[str(uid)] = dict(member, class_id=cid, source_sha256=origin['sha256'], code_sha256=digest)
            self.methods.append(dict(member, UID=uid, Class=cid, access=9, Class_SHA256=origin['sha256'],
                                     Code_hex=code.hex(), Code_SHA256=digest, bindings=[],
                                     emitted_PCs=list(range(0, len(code), 3))))
        self.previous = dict(selected_methods={'40': selected['40']}, dispatch_rows_pruned=False)
        self.current = dict(selected_methods=deepcopy(selected), dispatch_rows_pruned=False)
        self.factory = dict(receivers=[5], edges=[[60, 9], [61, 60], [62, 30]])
        self.orphan = self.methods.pop()
        self.methods.pop()  # Already installed.
        self.methods.sort(key=lambda m: m['UID'])
        self.request = self.walk([0])

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['name'] == name and c['origin']['loader'] == loader), None)

    def walk(self, classes):
        source = M.CALLS.SOURCE
        roots = [source._method(self, self.classes[i], 0, self.previous['selected_methods'])[0] for i in classes]
        return dict(source.discover_roots(self, self.previous, roots), implementation_ids=[30],
                    inherited_final_calls=[], dispatch_rows_pruned=False)

    def project(self):
        return M.project_replayed(self, self.previous, self.methods, self.current, self.request, self.factory)

    def test_nested_calls_keep_original_positions_and_one_factory_target(self):
        plan = self.project()
        self.assertIsNone(plan['dispatch'])
        self.assertEqual([(s['caller'], s['PC'], s['label']) for s in plan['steps']],
                         [(10, 0, 'boom_m20'), (20, 0, 'boom_m40'), (30, 0, 'boom_m10'), (30, 3, 'boom_m10')])
        self.assertEqual([b['UID'] for b in plan['bodies']], [10, 20, 30])

    def test_plain_request_cannot_add_helpers(self):
        self.assertRaises(ValueError, M.project, self.methods, self.current, self.request, self.factory)

    def test_unreachable_cycle_fails_even_with_replayed_code(self):
        self.methods.append(self.orphan)
        self.request = self.walk([0, 4])
        with self.assertRaisesRegex(ValueError, 'unreachable'):
            self.project()

    def test_missing_helper_is_not_an_external_import(self):
        self.methods.pop(0)
        self.assertRaises(ValueError, self.project)

    def test_forged_local_target_fails(self):
        self.request['calls'][0]['target'] = 20
        self.assertRaises(ValueError, self.project)

    def test_changed_helper_selection_fails(self):
        self.current['selected_methods']['10']['code_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.project)

    def test_changed_external_target_fails(self):
        self.current['selected_methods']['40']['source_sha256'] = '0' * 64
        self.assertRaises(ValueError, self.project)


class StaticLeaf(unittest.TestCase):
    def setUp(self):
        from original_mixed_call_path import StaticEntry

        self.entry = StaticEntry()
        self.entry.setUp()
        digest = sha256(bytes.fromhex('03ac')).hexdigest()
        self.method = dict(UID=20, Class=2, access=4106, Class_SHA256='a' * 64, Code_SHA256=digest,
                           Code_hex='03ac', name='value', descriptor='(LO;)I', emitted_PCs=[0, 1])
        selection = dict(dispatch_rows_pruned=False, selected_methods={
            '20': dict(class_id=2, name='value', descriptor='(LO;)I', source_sha256='a' * 64,
                       code_sha256=digest)})
        request = dict(implementation_ids=[20], calls=[], inherited_final_calls=[],
                       deferred_UIDs=[], dispatch_rows_pruned=False)
        factory = dict(receivers=[12], edges=[[100, 9], [101, 100], [102, 20]])
        self.plan = M.project([self.method], selection, request, factory)
        self.assembly = ''.join(f'boom_m20_body_L{pc}:\n mov DWORD PTR [rsp+232], {pc}\n' for pc in (0, 1))
        self.code = bytearray.fromhex('c78424e8000000 00000000 90 c78424e8000000 01000000 c3')
        self.frames = [(4096, 4155, 0), (4800, 4800 + len(self.code), 0)]
        self.flags = 0x60000000

    def virtual_section(self, start, size):
        return dict(flags=self.flags) if start == 4800 else self.entry.virtual_section(start, size)

    def at(self, start, size):
        if start == 4800:
            return bytes(self.code[:size])
        return self.entry.at(start, size)

    def check(self, methods=None):
        with patch.object(M.FACTORY, 'verify', return_value={}):
            return M.verify(self, self.entry.symbols, self.plan, [self.method] if methods is None else methods,
                            self.assembly, factory_object={}, implementation_object=dict(runtime_functions=self.frames))

    def test_leaf_body_checked_without_synthetic_calls(self):
        result = self.check()
        self.assertFalse(result['execution_inferred'])
        self.assertEqual(result['implementations'], [])
        self.assertEqual(result['bodies'], [dict(UID=20, entry=4096, body=4800, owner=9000,
                                                 ensure=3000, trace_count=2)])

    def test_missing_duplicate_or_substituted_leaf(self):
        for methods in ([], [self.method] * 2, [dict(self.method, Code_hex='04ac')]):
            self.assertRaises(ValueError, self.check, methods)
        self.method['emitted_PCs'].pop()
        self.assertRaises(ValueError, self.check)

    def test_leaf_entry_must_call_its_body(self):
        self.entry.code[50] ^= 1
        self.assertRaises(ValueError, self.check)

    def test_wrong_linked_pc(self):
        self.code[-5] ^= 1
        self.assertRaises(ValueError, self.check)

    def test_wrong_trace_slot(self):
        self.assembly = self.assembly.replace('232', '236')
        self.assertRaises(ValueError, self.check)

    def test_duplicate_or_missing_body_frame(self):
        self.frames.append(self.frames[-1])
        self.assertRaises(ValueError, self.check)
        self.frames = self.frames[:1]
        self.assertRaises(ValueError, self.check)

    def test_writable_body(self):
        self.flags |= 0x80000000
        self.assertRaises(ValueError, self.check)


class CallbackConcat(unittest.TestCase):
    def setUp(self):
        from original_entry_dispatch_batch import ClassFile
        import original_method_call_plan as fixtures

        descriptor = '(I)Ljava/lang/String;'
        target = '(Ljava/lang/String;)Ljava/lang/Object;'
        self.host = ClassFile('Host', 0, [(10, 'map', '(I)Ljava/lang/Object;', 4106,
                                           '1a ba00020000 57 1a ba00020000 b80001 b0')])
        data = ClassFile('Data', 1, [(20, 'put', target, 9, '2a b0')])
        self.host.refs[1] = dict(owner='Data', name='put', descriptor=target, interface=False)
        self.files = {f.name: f for f in (self.host, data)}
        self.classes = [self.host.cls, data.cls]
        self.previous = {'20': data.selection(0)}
        self.methods, self.added = [], {}
        self.summary = dict(string_concat=dict(bootstrap=dict(conversion_methods={}), abi=1,
                                               pool_bytes=M.CONCAT.HEADER.size, context_bytes=32,
                                               source_layout={}))
        bootstrap = M.CALLS.CONCAT
        factory = dict(name='makeConcat', owner=bootstrap.OWNER, reference_kind=6,
                       interface=False, descriptor=bootstrap.BOOTSTRAPS['makeConcat'])
        self.source = dict(bootstrap=factory, descriptor=descriptor, arguments=[])
        self.host.symbol = {2: dict(InvokeDynamic=self.source)}.__getitem__
        start = M.CALLS.SOURCE._method(self, self.host.cls, 0, self.previous)[0]
        self.request = M.CALLS.SOURCE.discover_roots(self, dict(selected_methods=self.previous), [start])
        self.request.update(dispatch_rows_pruned=False, implementation_ids=[10], inherited_final_calls=[])
        fixtures.ExpandedCalls.add(self, self.host, 0)
        self.label = label = 'boom_batch_call_0_2_186'
        binding = dict(kind='invokedynamic', caller_method=10, caller_class=0, opcode=186, constant=2,
                       label=label, descriptor=descriptor, resolved_method=None,
                       protocol=factory['owner'] + '.' + factory['name'] + factory['descriptor'])
        self.methods[0]['bindings'] = [binding, deepcopy(binding)]
        self.site = dict(label=label, source=deepcopy(self.source), class_sha256=start['origin']['sha256'],
                         caller_methods=[10], caller_class=0, constant=2, descriptor=descriptor,
                         opcode=186, diagnostic=None, plan=bootstrap.expand(self.source, {}, {}, bootstrap.parser()))
        self.current = dict(selected_methods=self.previous | self.added, dispatch_rows_pruned=False,
                            selected_String_concat_sites={label: self.site})
        self.changes = dict(selected_methods=self.added, selected_dispatch_sites={},
                            selected_String_concat_sites={label: deepcopy(self.site)},
                            selected_concat_data_sha256={label: '4' * 64})
        self.machine = dict(verified=True, complete_COFF_equal=True, available_imports=['boom_m20'],
                            diagnostic_imports=[], absent_imports=[label])
        self.factory = dict(receivers=[3], edges=[[100, 9], [101, 100], [102, 10]])
        self.caller = dict(UID=10, label=label, PCs=[1, 8], Code_SHA256=self.methods[0]['Code_SHA256'])
        self.proof = dict(sites=[label], exports=[label + '_pool'], complete_cached_data_replay=True,
                          original_recipe_and_conversions_replayed=True, writable_data=False,
                          original_callers=[self.caller])

    def raw(self, cls):
        return self.files[cls['name']]

    def lookup(self, loader, name):
        if loader == 'bootstrap':
            return self.files[name].cls

    def project(self):
        delta = dict(verified_unchanged_prefix_and_explicit_additions=True, source_map_additions=self.changes)
        return M.project_concat(self, self.methods, dict(selected_methods=self.previous), self.current,
                                self.request, self.factory, delta, self.machine, self.proof)

    def test_concat_preserves_repeated_pcs_and_following_static_call(self):
        plan = self.project()
        self.assertEqual([(r['PC'], r['end_PC'], r['label']) for r in plan['steps']],
                         [(1, 6, self.label), (8, 13, self.label), (13, 16, 'boom_m20')])
        self.assertEqual(plan['concat']['proof']['exports'], [self.label + '_pool'])
        self.assertIsNone(plan['dispatch'])

    def test_unqualified_nested_factory_is_still_rejected(self):
        self.assertRaises(ValueError, M.project, self.methods, self.current, self.request, self.factory)

    def test_bootstrap_owner_must_match(self):
        self.source['bootstrap']['owner'] = 'OtherFactory'
        self.assertRaises(ValueError, self.project)

    def test_reject_updated_recipe_with_stale_data(self):
        self.site['plan']['parts'] = []
        self.assertRaises(ValueError, self.project)
        self.changes['selected_String_concat_sites'][self.label] = self.site
        self.assertRaises(ValueError, self.project)

    def test_reject_repeated_or_incomplete_caller_record(self):
        self.proof['original_callers'].append(self.caller)
        self.assertRaises(ValueError, self.project)
        self.proof['original_callers'].pop()
        self.caller['PCs'] = [1]
        self.assertRaises(ValueError, self.project)

    def test_reject_unrelated_caller_bytes(self):
        self.caller['Code_SHA256'] = '0' * 64
        self.assertRaises(ValueError, self.project)

    def test_missing_external_binding_fails(self):
        self.methods[0]['bindings'].pop()
        self.assertRaises(ValueError, self.project)

    def test_original_static_destination_must_match(self):
        self.request['calls'][-1]['target'] = 11
        self.assertRaises(ValueError, self.project)

    def test_reject_unrelated_factory_implementation(self):
        self.factory['edges'][-1][-1] = 11
        self.assertRaises(ValueError, self.project)

    def test_reject_writable_concat_data(self):
        self.proof['writable_data'] = True
        self.assertRaises(ValueError, self.project)


if __name__ == '__main__':
    unittest.main()
