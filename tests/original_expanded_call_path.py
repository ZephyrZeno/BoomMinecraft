"""Tests for emitted and previously linked call sites sharing a receiver inventory."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from struct import pack
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import original_call_path_linked as fixtures


spec = importlib.util.spec_from_file_location(
    'expanded_paths', Path(__file__).resolve().parents[1] / 'scripts/original-expanded-call-path.py')
X = importlib.util.module_from_spec(spec)
spec.loader.exec_module(X)


class GeneratedCaller(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules = {key: X.PATH._load(key) for key in (
            'original-entry-next-batch', 'original-initializer-dispatch', 'normal-lambda-instance-assembly')}

    def setUp(self):
        member = dict(owner='Entry', name='read', descriptor='()Ljava/lang/Object;', interface=True)
        method = dict(id=91, class_id=27)
        info = dict(class_sha256='a' * 64, method=13, class_id=7)
        contract = dict(implementation=dict(member, reference_kind=9), implementation_member=info,
                        ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False,
                                             class_sha256=info['class_sha256']))
        self.record = dict(methods=[method], contract=contract, class_file=dict(path='generated.class'))
        self.ns = dict(all_normal_additions=[self.record])
        self.location = dict(generated=method, member=member, operation=dict(
            pc=5, next=10, opcode=185, operand=dict(Interface=dict(constant=21, count=1))))
        position = dict(kind=0xb001, UID=91, PC=5, class_id=8, depth=1)
        target = dict(UID=35, ClassID=20, access=1, already_selected_Code=False, name='read',
                      descriptor=member['descriptor'], origin=dict(sha256='b' * 64), Code_SHA256='c' * 64)
        label = 'boom_batch_call_6_4_185'
        site = dict(caller_class=6, caller_methods=[18], label=label, opcode=185, constant=4,
                    descriptor=member['descriptor'], table=25, resolved_method=13, diagnostic=None,
                    dispatch=dict(symbolic_owner=7, receiver_constraint=7, resolved_owner=7, interface=True))
        table = dict(id=25, resolved_method=13, interface=True,
                     rows=[dict(receiver=20, target=35, error=0), dict(receiver=24, target=None, error=1)])
        self.stop = dict(verified=True, actual_build='old', actual_PE='pe', before_main=False,
                         direct_caller_inferred=False, next_is_original_Java_Code_gap=True, target=target,
                         failures=[position], class_failure_locations={'8': deepcopy(self.location)},
                         diagnostic=dict(row=9, canonical_symbol='boom_m35', DWORDs=[9, 1, 20, 35, 0, 0]))
        call = dict(caller=91, PC=5, end_PC=10, opcode=185, constant=21, label=label,
                    member=member, generated=True, call_RVA=81, adapter_RVA=44)
        self.binding = dict(verified=True, actual_build='old', actual_PE='pe', linked_new_body=False,
                            execution_inferred=False, position=position, matching_failures=[position],
                            invoke=call, site=site, table=table, possible_receivers=[20], diagnostic_row=9,
                            pending_diagnostic='boom_m35', dispatch=dict(tables=1, sites=1, rows=2))
        selected = dict(class_id=20, source_sha256='b' * 64, code_sha256='c' * 64,
                        name='read', descriptor=member['descriptor'])
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={'35': selected},
                              selected_dispatch_sites={label: site}, selected_dispatch_tables={'25': table})
        self.path = dict(sites={label: site}, tables={'25': deepcopy(table)}, linked=False,
                         generated_rows={}, execution_inferred=False, symbols=[label], inputs=[],
                         calls=[dict(caller=18, PC=2, end_PC=7, table=25, label=label)])

    def attach(self):
        entry = self.modules['original-entry-next-batch']
        with patch.object(X.PATH, '_load', side_effect=self.modules.__getitem__), \
                patch.object(entry, '_lambda_location', return_value=self.location):
            return X.with_generated_caller(None, self.selection, self.ns, self.path, self.stop, self.binding)

    def test_generated_instruction_reuses_original_site_without_changing_it(self):
        before = deepcopy((self.selection, self.path))
        result = self.attach()
        edge = result['calls'][-1]
        self.assertEqual(before, (self.selection, self.path))
        self.assertTrue(edge['generated'] and edge['incoming'] and not edge['outgoing'])
        self.assertEqual((edge['caller'], edge['PC'], edge['constant']), (91, 5, 21))
        self.assertEqual(result['sites'][edge['label']]['constant'], 4)
        self.assertNotIn('call_RVA', edge)
        self.assertIn('boom_m91_body', result['symbols'])
        self.assertIn(self.record['class_file'], result['inputs'])

    def test_original_constant_cannot_replace_the_generated_one(self):
        self.binding['invoke']['constant'] = 4
        self.assertRaises(ValueError, self.attach)

    def test_previous_image_or_invocation_changed(self):
        for key, value in [('actual_PE', 'other'), ('possible_receivers', [24]),
                           ('diagnostic_row', 10), ('linked_new_body', True)]:
            with self.subTest(key=key), patch.dict(self.binding, {key: value}):
                self.assertRaises(ValueError, self.attach)
        self.stop['class_failure_locations']['8']['operation']['pc'] += 1
        self.assertRaises(ValueError, self.attach)

    def test_duplicate_generated_caller_is_not_an_original_method(self):
        with patch.dict(self.selection['selected_methods'], {'91': {}}):
            self.assertRaises(ValueError, self.attach)
        self.ns['all_normal_additions'].append(self.record)
        self.assertRaises(ValueError, self.attach)

    def test_retained_table_and_selected_code_must_agree(self):
        with patch.dict(self.selection['selected_methods']['35'], code_sha256='d' * 64):
            self.assertRaises(ValueError, self.attach)
        self.path['tables']['25']['rows'].pop()
        self.assertRaises(ValueError, self.attach)


class PendingGeneratedCaller(unittest.TestCase):
    """Use a linked Win64 call, a shared adapter and a two-row receiver table."""

    @classmethod
    def setUpClass(cls):
        GeneratedCaller.setUpClass.__func__(cls)

    def setUp(self):
        GeneratedCaller.setUp(self)
        self.label = self.binding['site']['label']
        self.binding['table'].update(array_target=None, array_error=13, diagnostic=None)
        self.path['tables']['25'] = deepcopy(self.binding['table'])
        self.previous = dict(self.selection, selected_methods={}, unprovided_diagnostic_symbols=['boom_m35'])
        self.symbols = {
            'boom_m91_body': 64, self.label: 160, 'boom_batch_virtual_invoke': 192,
            'boom_m35': 224, 'boom_diagnostic_stop_context': 256,
            'boom_batch_vtable25': 320, 'boom_batch_vconstraints_' + self.label: 400,
            'boom_t7': 432, 'boom_diagnostic_pool': 480, 'boom_diagnostic_rows': 544,
        }
        self.data = bytearray(1024)
        base = 0x140000000
        self.image = SimpleNamespace(
            base=base, frames=[(64, 128, 0)],
            at=lambda rva, length: bytes(self.data[rva:rva + length]),
            virtual_section=lambda rva, length: dict(flags=0x20000000 if rva < 320 else 0))

        def emit(at, code):
            self.data[at:at + len(code)] = code
            return at + len(code)

        def relative(at, opcode, dest):
            return emit(at, bytes.fromhex(opcode) + pack('<i', dest - at - len(bytes.fromhex(opcode)) - 4))

        marker = bytes.fromhex('c7 84 24') + pack('<I', 280)
        at = emit(64, marker + pack('<I', 5))
        at = emit(at, bytes.fromhex('c7 43 04') + pack('<I', 5) + bytes.fromhex('c7 43 08') + pack('<I', 91))
        self.invoke = emit(at, bytes.fromhex('48 8b cb 48 8d 54 24 40'))
        emit(relative(self.invoke, 'e8', 160), marker + pack('<I', 10))
        relative(160, '4c 8d 05', 320)
        relative(167, '4c 8d 0d', 400)
        relative(174, 'e9', 192)
        relative(224, '48 8d 15', 928)
        relative(231, '4c 8d 05', 480)
        relative(238, 'e9', 256)
        emit(320, pack('<4I2Q2I', 0x56445350, 1, 2, 0, base + 360, 0, 13, 0))
        emit(360, pack('<2IQ2IQ', 20, 0, base + 224, 24, 1, 0))
        emit(400, pack('<2Q', base + 432, base + 432))
        emit(480, pack('<4IQ2I', 0x44535450, 1, 0, 9, base + 544, 48, 32))
        emit(928, pack('<6I3Q', 9, 1, 20, 35, 0, 0, base + 992, 0, 0))
        emit(992, b'boom_m35\0')

    def verify(self):
        entry = self.modules['original-entry-next-batch']
        with (patch.object(X.PATH, '_load', side_effect=self.modules.__getitem__),
              patch.object(entry, '_lambda_location', return_value=self.location)):
            return X.verify_generated_stop(None, self.previous, self.ns, self.stop, self.image, self.symbols)

    def test_replay_pending_call_against_promoted_target(self):
        before = deepcopy(self.previous)
        self.binding = self.verify()
        self.assertEqual(self.binding['invoke']['call_RVA'], self.invoke)
        self.assertEqual(self.binding['invoke']['constant'], 21)
        self.assertEqual(self.binding['site']['constant'], 4)
        self.assertEqual(self.binding['possible_receivers'], [20])
        self.assertEqual(self.binding['adapter']['constraint_RVA'], 400)
        self.assertFalse(self.binding['execution_inferred'])
        self.assertTrue(GeneratedCaller.attach(self)['calls'][-1]['generated'])
        self.assertEqual(before, self.previous)

    def test_wrong_call_or_generated_context(self):
        for offset in (78, 85, self.invoke + 1):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[offset] ^= 1

    def test_redirected_table_constraint_or_runtime(self):
        for offset in (163, 170, 175, 400):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[offset] ^= 1

    def test_changed_receiver_error_or_fallback(self):
        for offset in (352, 360, 368, 380):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[offset] ^= 1

    def test_changed_diagnostic_record_or_helper(self):
        for offset in (227, 239, 940, 992):
            with self.subTest(offset=offset):
                self.data[offset] ^= 1
                self.assertRaises(ValueError, self.verify)
                self.data[offset] ^= 1

    def test_previous_selection_cannot_already_supply_target(self):
        self.previous['selected_methods'] = self.selection['selected_methods']
        self.assertRaises(ValueError, self.verify)

    def test_old_caller_cannot_be_added_to_original_site(self):
        self.binding['site']['caller_methods'].append(91)
        self.assertRaises(ValueError, self.verify)

    def test_mismatched_generated_source(self):
        self.stop['class_failure_locations']['8']['generated']['id'] = 92
        self.assertRaises(ValueError, self.verify)

    def test_missing_or_duplicate_frame(self):
        self.image.frames *= 2
        self.assertRaises(ValueError, self.verify)
        self.image.frames.clear()
        self.assertRaises(ValueError, self.verify)


class RetainedAdapters(unittest.TestCase):
    def setUp(self):
        f = self.fixture = fixtures.CallPath()
        f.setUp()
        self.selection = f.selection
        sites = self.selection['selected_dispatch_sites']
        sites[f.iface]['dispatch']['resolved_owner'] = 4
        self.extra = [dict(receiver=12, target=57, error=0)]
        bodies = {name: name + ' PROC\n' for name in sites}
        functions = {k: sha256(v.encode('ascii')).hexdigest() for k, v in bodies.items()}
        constraints = {X.PATH.TABLES.CONSTRAINT + k: sha256(
            X.EXPANDED.T.D.constraint_source(v).encode('ascii')).hexdigest() for k, v in sites.items()}
        self.selection.update(selected_function_sha256=functions, selected_dispatch_data_sha256=constraints)
        additions = dict(selected_dispatch_sites=deepcopy(sites), selected_function_sha256=functions.copy(),
                         selected_dispatch_data_sha256=constraints.copy())
        data = dict(complete_cached_data_replay=True, target_machine_qualification_required=True,
                    receiver_pruning=False, writable_data=False, Code_emitted=False, Native_executed=False,
                    sites=list(sites), tables=[], exports=list(constraints))
        positions = [dict(caller=r['caller'], label=r['label'], PC=r['PC'], end_PC=r['end_PC'],
                          opcode=sites[r['label']]['opcode']) for r in f.outgoing]
        self.ready = dict(linked=False, executed=False, special={}, concat_data=None, dispatch_data=data,
                          procedures=bodies, additions=additions, positions=positions, retained_tables=['24', '25'])

    def replay(self):
        f = self.fixture
        sources = SimpleNamespace(lookup=lambda *_: dict(id=8))
        with patch.object(X.PATH.INCOMING, 'qualify', return_value=f.incoming), \
                patch.object(X.PATH.CALLS, 'qualify', return_value=f.outgoing), \
                patch.object(X.EXPANDED, 'receivers', return_value=[12]), \
                patch.object(X.EXPANDED, 'extension', return_value=[]), \
                patch.object(X.EXPANDED, 'interface_extension', return_value=(self.extra, [])) as extend:
            result = X.replay_retained(sources, self.selection, [dict(UID=30)], [dict(caller=30)],
                                       self.ready, {}, {})
        extend.assert_called_once()
        return result

    def test_repeated_calls_and_generated_receivers(self):
        before = deepcopy((self.selection, self.ready))
        path = self.replay()
        self.assertEqual([0, 6, 15], [r['PC'] for r in path['calls']])
        self.assertEqual(self.extra, path['generated_rows']['25'])
        self.assertIn('boom_m57', path['symbols'])
        self.assertEqual(before, (self.selection, self.ready))
        self.assertFalse(path['linked'] or path['execution_inferred'])

    def test_repeated_position_cannot_replace_another_call(self):
        self.ready['positions'][2] = self.ready['positions'][1]
        self.assertRaises(ValueError, self.replay)

    def test_wrong_opcode(self):
        self.ready['positions'][0]['opcode'] = 182
        self.assertRaises(ValueError, self.replay)

    def test_duplicate_or_missing_retained_table(self):
        for keys in (['24'], ['25', '24', '25']):
            self.ready['retained_tables'] = keys
            self.assertRaises(ValueError, self.replay)

    def test_new_table_cannot_replace_retained_table(self):
        self.ready['dispatch_data']['tables'] = ['25']
        self.assertRaises(ValueError, self.replay)

    def test_incomplete_or_mutable_receiver_data(self):
        data = self.ready['dispatch_data']
        for field in ('complete_cached_data_replay', 'target_machine_qualification_required',
                      'receiver_pruning', 'writable_data', 'Code_emitted', 'Native_executed'):
            with self.subTest(field=field), patch.dict(data, {field: not data[field]}):
                self.assertRaises(ValueError, self.replay)

    def test_changed_site(self):
        self.ready['additions']['selected_dispatch_sites'][self.fixture.label]['table'] = 25
        self.assertRaises(ValueError, self.replay)

    def test_missing_constraint(self):
        self.ready['dispatch_data']['exports'].pop()
        self.assertRaises(ValueError, self.replay)

    def test_changed_adapter_assembly(self):
        self.ready['procedures'][self.fixture.label] += ' ret\n'
        self.assertRaises(ValueError, self.replay)

    def test_stale_selected_constraint(self):
        key = self.ready['dispatch_data']['exports'][0]
        self.selection['selected_dispatch_data_sha256'][key] = '0' * 64
        self.assertRaises(ValueError, self.replay)


class ExpandedPath(unittest.TestCase):
    def setUp(self):
        f = self.fixture = fixtures.CallPath()
        f.setUp()
        self.retained = f.expanded()
        f.selection['selected_dispatch_sites'][f.iface]['dispatch']['resolved_owner'] = 4
        self.rows = [dict(receiver=12, target=57, error=0)]
        self.inputs = [dict(path='controller.class', digest='a')]
        self.proof = dict(verified=True, complete_cached_data_replay=True,
                          linked_receiver_check_required=True, receiver_pruning=False,
                          writable_data=False, Code_emitted=False,
                          sites=[f.label, f.iface], tables=['25'], new_tables=1,
                          retained_tables=[self.retained], retained_sites=[f.label],
                          new_interface_rows={'25': deepcopy(self.rows)}, generated_receiver_count=3)

    def project(self):
        f = self.fixture
        sources = SimpleNamespace(lookup=lambda *_: dict(id=8))
        with patch.object(X.EXPANDED, 'receivers', return_value=[12]), \
                patch.object(X.EXPANDED, 'extension', return_value=self.retained['extension_rows']), \
                patch.object(X.EXPANDED, 'interface_extension', return_value=(self.rows, self.inputs)):
            return X.project(sources, f.selection, f.incoming, f.outgoing, self.proof, {}, {})

    def test_mixed_path_and_repeated_positions(self):
        before = deepcopy(self.fixture.selection)
        plan = self.project()
        self.assertEqual([0, 6, 15], [r['PC'] for r in plan['calls']])
        self.assertEqual([False, True, True], [r['incoming'] for r in plan['calls']])
        self.assertEqual(plan['generated_rows']['25'], self.rows)
        self.assertEqual(len(plan['tables']['24']['rows']), 4)
        self.assertTrue({'boom_m47', 'boom_m57'} <= set(plan['symbols']))
        self.assertEqual(before, self.fixture.selection)
        self.assertFalse(plan['linked'] or plan['execution_inferred'])

    def test_older_adapter_can_have_an_extra_receiver(self):
        # Table 25 was linked in a previous batch, so its rows are absent from the new fragments.
        self.proof.update(sites=[self.fixture.label], tables=[], new_tables=0,
                          new_interface_rows={}, generated_receiver_count=2)
        plan = self.project()
        self.assertEqual(plan['tables']['25']['rows'][-1]['target'], 57)
        self.assertIn('boom_m57', plan['symbols'])

    def test_replay_expands_original_rows_once(self):
        f = self.fixture
        sources = SimpleNamespace(lookup=lambda *_: dict(id=8))
        methods, calls = [dict(UID=30)], [dict(caller=30)]
        before = deepcopy((f.selection, self.proof))
        with patch.object(X.PATH.INCOMING, 'qualify', return_value=f.incoming) as incoming, \
                patch.object(X.PATH.CALLS, 'qualify', return_value=f.outgoing) as outgoing, \
                patch.object(X.EXPANDED, 'receivers', return_value=[12]), \
                patch.object(X.EXPANDED, 'extension', return_value=self.retained['extension_rows']), \
                patch.object(X.EXPANDED, 'interface_extension', return_value=(self.rows, self.inputs)) as resolve:
            plan = X.replay(sources, f.selection, methods, calls, self.proof, {}, {})
        incoming.assert_called_once_with(sources, f.selection, [30])
        outgoing.assert_called_once_with(methods, f.selection, calls, sources=sources)
        self.assertEqual(resolve.call_args.args[1], f.selection['selected_dispatch_tables']['25'])
        self.assertEqual([r['receiver'] for r in plan['tables']['24']['rows']], [8, 9, 10, 11])
        self.assertEqual([r['receiver'] for r in plan['tables']['25']['rows']], [8, 9, 12])
        self.assertEqual(plan['inputs'], self.inputs)
        self.assertEqual(before, (f.selection, self.proof))

    def test_incoming_only_uses_generated_receivers_without_creating_an_adapter(self):
        f = self.fixture
        original = X.PATH.project(f.selection, f.incoming, [])
        before = deepcopy((f.selection, original))
        with patch.object(X.PATH, 'replay', return_value=original), \
                patch.object(X, '_extensions', return_value=({'24': self.rows}, self.inputs)), \
                patch.object(X.EXPANDED, 'receivers', return_value=[]):
            plan = X.replay_incoming(None, f.selection, [], [dict(opcode=184)], {}, {})
        self.assertEqual(plan['tables']['24']['rows'], original['tables']['24']['rows'] + self.rows)
        self.assertIn('boom_m57', plan['symbols'])
        self.assertEqual((f.selection, original), before)
        self.assertFalse(plan['execution_inferred'])

    def test_incoming_only_refuses_outgoing_dispatch_or_empty_evidence(self):
        f = self.fixture
        self.assertRaises(ValueError, X.replay_incoming, None, f.selection, [], [dict(opcode=185)], {}, {})
        for calls in ([], [dict(incoming=True, outgoing=True)], [dict(incoming=False, outgoing=False)]):
            with patch.object(X.PATH, 'replay', return_value=dict(calls=calls)):
                self.assertRaises(ValueError, X.replay_incoming, None, f.selection, [], [], {}, {})

    def test_replay_rejects_already_expanded_input(self):
        f = self.fixture
        prior = self.project()
        with patch.object(X.PATH, 'replay', return_value=prior), \
                patch.object(X.EXPANDED, 'receivers') as read:
            with self.assertRaisesRegex(ValueError, 'original receiver table'):
                X.replay(None, f.selection, [], [], self.proof, {}, {})
            read.assert_not_called()

    def test_replay_needs_both_sides_of_internal_call(self):
        f = self.fixture
        with patch.object(X.PATH.INCOMING, 'qualify', return_value=f.incoming), \
                patch.object(X.PATH.CALLS, 'qualify', return_value=f.outgoing[:-1]):
            with self.assertRaisesRegex(ValueError, 'Incomplete internal dispatch'):
                X.replay(None, f.selection, [dict(UID=30)], [], self.proof, {}, {})

    def test_interface_resolving_to_object_checks_overrides(self):
        f = self.fixture
        f.selection['selected_dispatch_sites'][f.iface]['dispatch']['resolved_owner'] = 8
        with patch.object(X.EXPANDED, 'interface_object_extension', return_value=self.rows) as overrides:
            plan = self.project()
        overrides.assert_called_once()
        self.assertEqual(overrides.call_args.args[2], f.selection['selected_dispatch_tables']['25'])
        self.assertEqual(plan['generated_rows']['25'], self.rows)
        self.assertIn('boom_m57', plan['symbols'])

    def test_missing_object_declaration(self):
        f = self.fixture
        f.selection['selected_dispatch_sites'][f.iface]['dispatch']['resolved_owner'] = 8
        f.selection['selected_dispatch_tables']['25']['resolved_method'] = 99
        f.selection['selected_dispatch_sites'][f.iface]['resolved_method'] = 99
        with self.assertRaisesRegex(ValueError, 'Missing Object declaration'):
            self.project()

    def test_wrong_proxy_target(self):
        self.rows[0]['target'] += 1
        self.assertRaises(ValueError, self.project)

    def test_missing_emitted_interface_call(self):
        self.fixture.outgoing.pop(0)
        self.assertRaises(ValueError, self.project)

    def test_duplicate_site(self):
        self.proof['sites'].append(self.fixture.label)
        self.assertRaises(ValueError, self.project)

    def test_table_claimed_twice(self):
        self.proof.update(tables=['24', '25'], new_tables=2)
        self.assertRaises(ValueError, self.project)

    def test_wrong_retained_adapter(self):
        self.proof['retained_sites'] = [self.fixture.iface]
        self.assertRaises(ValueError, self.project)

    def test_changed_retained_assembly(self):
        self.retained['complete_runtime_table_Source_SHA256'] = '0' * 64
        self.assertRaises(ValueError, self.project)

    def test_receiver_must_follow_original_rows(self):
        self.rows[0]['receiver'] = 9
        self.proof['new_interface_rows']['25'] = deepcopy(self.rows)
        self.assertRaises(ValueError, self.project)

    def test_mismatched_generated_count(self):
        self.proof['generated_receiver_count'] -= 1
        self.assertRaises(ValueError, self.project)

    def test_receiver_input_cannot_change(self):
        self.inputs.append(dict(path='controller.class', digest='b'))
        self.assertRaises(ValueError, self.project)

    def test_reject_partial_or_mutable_dispatch(self):
        for key in ('verified', 'complete_cached_data_replay', 'linked_receiver_check_required',
                    'receiver_pruning', 'writable_data', 'Code_emitted'):
            with self.subTest(key=key), patch.dict(self.proof, {key: not self.proof[key]}):
                self.assertRaises(ValueError, self.project)
