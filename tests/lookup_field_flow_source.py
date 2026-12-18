"""Regression tests for a runtime-defined static reference getter and its two builds."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch


table_path = Path(__file__).resolve().parents[1] / 'scripts' / 'lookup-field-flow-tables-source.py'
spec = importlib.util.spec_from_file_location('test_field_tables', table_path)
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)
D = T.R.D
F = D.FLOW
REQUEST = F.ROUTE.GROUPS.K.REQUEST


def example():
    obj = F.OBJECT
    refs = {
        1: (F.HANDLE, 'staticBase', f'({obj}){obj}'),
        2: (F.HANDLE, 'staticOffset', f'({obj})J'),
        3: ('java/lang/invoke/MethodHandleStatics', 'UNSAFE', 'L' + F.UNSAFE + ';'),
        4: (F.HANDLE, 'ensureInitialized', f'({obj})V'),
        6: (F.UNSAFE, 'getReference', f'({obj}J){obj}'),
        7: (F.HANDLE, 'checkCast', f'({obj}{obj}){obj}'),
    }

    def member(i):
        owner, name, descriptor = refs[i]
        return dict(owner=owner, name=name, descriptor=descriptor, **({} if i == 3 else dict(interface=False)))

    # Synthetic constant pool and bytecode. No local capture is needed.
    code = dict(handlers=[], max_locals=6, max_stack=4, bytes=bytes.fromhex(
        '2a b80001 4c 2a b80002 41 b20003 3a04 2a b80004 1904 c00005 2b 20 b60006 3a05 2a 1905 b80007 b0'))
    return SimpleNamespace(methods=[dict(name='invoke', access=8, descriptor=f'({obj}){obj}')],
                           code=lambda _: code, member=member, class_name=lambda _: F.UNSAFE,
                           cp=[None, (10,), (10,), (9,), (10,), (7,), (10,), (10,)])


class Getter(unittest.TestCase):
    def setUp(self):
        self.raw = example()
        self.shape = F.FIELD.entry_shape(self.raw)

    def test_field_route_preserves_long_offset_and_root_maps(self):
        self.assertEqual(F.ROUTE.family_for_raw(self.raw), 'field')
        self.assertEqual(F.getter(self.shape), dict(original_call_PCs=[1, 6, 16, 26, 34],
                                                    field_constant=3, return_PC=37))
        maps = {item['pc']: item for item in self.shape['expected_reference_maps']}
        self.assertEqual(maps[26]['local_slots'], [0, 1, 4])
        self.assertEqual(maps[26]['operand_values'], [0, 1])

    def test_field_route_checks_full_code(self):
        body = self.raw.code(None)
        body['bytes'] = body['bytes'][:-1]
        with self.assertRaises(ValueError):
            F.ROUTE.family_for_raw(self.raw)

    def test_static_getter_without_initialization(self):
        body = self.raw.code(None)
        body['bytes'] = body['bytes'][:15] + body['bytes'][19:]
        self.assertEqual(F.ROUTE.family_for_raw(self.raw), 'field')
        shape = F.FIELD.entry_shape(self.raw)
        self.assertEqual(F.getter(shape), dict(original_call_PCs=[1, 6, 22, 30],
                                               field_constant=3, return_PC=33))
        maps = {item['pc']: item for item in shape['expected_reference_maps']}
        self.assertEqual(maps[22]['local_slots'], [0, 1, 4])
        self.assertEqual(maps[22]['operand_values'], [0, 1])
        shape['result_expression']['arguments'][1]['arguments'].reverse()
        with self.assertRaisesRegex(ValueError, 'offset'):
            F.getter(shape)

    def test_call_inventory_cannot_hide_initialization(self):
        self.shape['calls'].pop(2)
        with self.assertRaisesRegex(ValueError, 'bytecode order'):
            F.getter(self.shape)

    def test_getter_still_requires_final_cast(self):
        self.shape['calls'].pop()
        with self.assertRaises(ValueError):
            F.getter(self.shape)

    def test_foreign_virtual_stays_on_existing_route(self):
        member = self.raw.member
        self.raw.member = lambda i: dict(member(i), owner='example/Reader')
        with patch.object(F.ROUTE.BATCH, 'family_for_raw', return_value='typed'):
            self.assertEqual(F.ROUTE.family_for_raw(self.raw), 'typed')

    def test_initialization_requires_original_handle(self):
        body = self.raw.code(None)
        body['bytes'] = body['bytes'][:15] + bytes([43]) + body['bytes'][16:]
        with self.assertRaisesRegex(ValueError, 'unmodified'):
            F.getter(F.FIELD.entry_shape(self.raw))

    def test_result_must_include_receiver_and_cast(self):
        self.shape['result_expression']['arguments'][1]['receiver'] = dict(parameter=0)
        with self.assertRaisesRegex(ValueError, 'receiver'):
            F.getter(self.shape)

    def test_duplication_and_changed_operand_fail(self):
        pcs = self.shape['calls'][2]['PCs']
        pcs.append(17)
        with self.assertRaises(ValueError):
            F.getter(self.shape)
        pcs.pop()
        self.shape['program'][1]['operand']['Constant'] = 2
        with self.assertRaises(ValueError):
            F.getter(self.shape)

    def test_static_entry_requires_its_matching_body(self):
        method = dict(method_uid=4, holder=10, native_provider_required=False, Java_body_required=True,
                      code_sha256='bar', original_Class_SHA256='foo', **self.shape['calls'][0])
        selected = dict(selected_methods={'4': dict(class_id=10, name='staticBase', code_sha256='bar',
                        descriptor=method['member']['descriptor'], source_sha256='foo')},
                        selected_function_sha256={'boom_m4': 'entry', 'boom_m4_body': 'body'})
        proof = dict(method_bindings=[method])
        self.assertEqual(F.static_dependencies(proof, selected)[0]['method_uid'], 4)
        del selected['selected_function_sha256']['boom_m4_body']
        with self.assertRaises(ValueError):
            F.static_dependencies(proof, selected)

    def test_native_load_must_be_separately_bound(self):
        method = dict(native_provider_required=True, code_sha256=None, **self.shape['calls'][3])
        self.assertEqual(F.static_dependencies(dict(method_bindings=[method]), {}), [])
        method['member']['name'] = 'getLong'
        with self.assertRaises(ValueError):
            F.static_dependencies(dict(method_bindings=[method]), {})


class SourceIsolation(unittest.TestCase):
    def setUp(self):
        argv = dict(credentials=False, rows=[dict(text='nogui')])
        self.parent = dict(verified=True, inputs_before_after_equal=True, entry_projection='entry',
                           server_argument='nogui', runtime='r', namespace='n', EXE='A', objects=['kernel'])
        self.actual = dict(self.parent, diagnostic_only=True, EXE='B', clean_PE='clean', clean_actual='target',
                           diagnostic_kernel_after_error_only=True)
        self.receipt = dict(actual_PE='diag', clean_execution='run', execution='capture-run', verified=True,
                            target_build='target', actual_build='observed', report='report')
        pe = dict(verified=True, EXE='A', actual_build='target', namespace='n', exported_entry_exact=True,
                  complete_named_relocation_closure=True, linked_object_count=1,
                  server_argv=dict(argc=1, argument='nogui'))
        run = dict(verified=True, actual_build='target', actual_PE='clean', EXE='A', Native_executed=True,
                   entry_progress_error=None, entry_progress=dict(main_called=True),
                   input_artifacts_verified_before_and_after=True, account_or_token_files_read=False,
                   natural_termination=True, timed_out=False)
        model = dict(kind='original_dedicated_server_main', method=20, class_id=10,
                     original_Java_Code_changed=False, host_writes_Java_argv=False, argv=argv)
        self.records = {
            'entry': dict(verified=True, contract='contract', projection=dict(main=20, class_id=10, argv=argv)),
            'contract': dict(verified=True, model=model),
            'clean': pe, 'run': run, 'diag': dict(pe, EXE='B', diagnostic_only=True, parent_PE='clean',
                                                actual_build='observed'),
            'capture-run': dict(run, actual_build='observed', actual_PE='diag', EXE='B', reports=['report']),
            'capture': dict(actual_observation_proof='receipt', parent_build='observed', classfile='class', pc=57),
            'receipt': self.receipt, 'observed': self.actual,
        }
        self.io = SimpleNamespace(read=self.records.__getitem__,
                                  checked=lambda k: SimpleNamespace(read_bytes=lambda: k.encode()))
        self.preflight = dict(verified=True, family='field', selected_target='target', selected_PE='clean',
                              observed_build='observed', clean_class_bytes_claimed=False,
                              proof=dict(verified=True, parent_build='observed', capture='capture', class_file='class'))

    def check_entry(self):
        return REQUEST.preserved_entry(self.io, 'target', self.parent, self.actual, self.receipt)

    def test_retained_entry_requires_successful_call(self):
        self.assertEqual(self.check_entry(), ['entry', 'contract', 'clean', 'run'])
        self.records['run']['entry_progress']['main_called'] = False
        with self.assertRaises(ValueError):
            self.check_entry()

    def test_explicit_rejection_is_final(self):
        self.parent['Original_Game_Main_call_preserved'] = False
        with self.assertRaises(ValueError):
            self.check_entry()
        self.parent['Original_Game_Main_call_preserved'] = True
        self.assertEqual(self.check_entry(), [])

    def test_different_parent_or_changed_arguments(self):
        self.records['diag']['parent_PE'] = 'unrelated'
        with self.assertRaises(ValueError):
            self.check_entry()
        self.records['diag']['parent_PE'] = 'clean'
        self.records['contract']['model']['argv']['credentials'] = True
        with self.assertRaises(ValueError):
            self.check_entry()

    def test_reservation_checks_bank_capacity_before_allocating(self):
        self.preflight.update(inputs=[], compiled=False, linked=False)
        self.records.update(preflight=self.preflight, proof=self.preflight['proof'])
        context = dict(actual_parent_ref='target', current_PE='clean', namespace_ref='n',
                       namespace=dict(templates=[{}], all_slots=[{}]))
        binding = dict(verified=True, namespace='n', actual_build='target', actual_PE='clean',
                       installed_templates=1, installed_slots=1, template_limit=2, slot_limit=8)
        for capacity in (0, -1, True, 8):
            with self.subTest(capacity=capacity), self.assertRaisesRegex(ValueError, 'reservation'):
                F.reserve(self.io, None, context, 'preflight', 'proof', binding, None, capacity=capacity)

    def test_diagnostic_owns_bytes(self):
        with patch.object(REQUEST, 'decode', return_value=(dict(pc=57), b'class')):
            self.assertEqual(D.definition(self.io, self.preflight, 'target', 'capture'), 'observed')
            self.records['capture']['pc'] = 58
            with self.assertRaises(ValueError):
                D.definition(self.io, self.preflight, 'target', 'capture')

    def test_report_only_belongs_to_its_process(self):
        self.records['capture-run']['reports'] = []
        with self.assertRaises(ValueError):
            D.definition(self.io, self.preflight, 'target', 'capture')

    def test_clean_run_cannot_own_diagnostic_payload(self):
        self.preflight['clean_class_bytes_claimed'] = True
        with self.assertRaises(ValueError):
            D.definition(self.io, self.preflight, 'target', 'capture')


class FieldTables(unittest.TestCase):
    def setUp(self):
        cls = dict(digest=dict(sha256='payload'))
        self.prep = dict(definition_source='proof', actual_parent='parent', capture='request',
                         namespace='candidate', template='template')
        template = dict(index=1, class_file=cls, ordinary_field_dataflow_source='proof',
                        definition_profile=F.FIELD.PROFILE)
        slot = dict(template_index=1, type_id=6, class_id=6, class_file=cls, source_sha256='payload',
                    ordinary_field_dataflow_source='proof', definition_profile=F.FIELD.PROFILE,
                    methods=[dict(id=20, class_id=6, name='invoke'), dict(id=21, class_id=6, name='<clinit>')],
                    static_field=dict(id=8, index=0))
        self.old = dict(templates=[{}], all_slots=[dict(type_id=4)],
                        all_named_additions=[dict(type_id=5)], all_normal_additions=[])
        self.ns = dict(class_file=cls, definition_source='proof', capture='request', parent='parent',
                       templates=[{}, template], slots=[slot], all_slots=self.old['all_slots'] + [slot],
                       source_families=['field'], old_type_capacity=6, type_capacity=7, old_method_capacity=20,
                       method_capacity=22, old_field_capacity=8, field_capacity=9, lookup_type=4925, flags=10,
                       initialize=1, new_failure_root_spans=[dict(symbol='boom_hidden_definition_roots_template1',
                                                                count=2)])
        policy = dict(profile=1, lookup_type_id=4925, loader_index=0, module_index=0, flags=10, initialize_mask=2,
                      class_data_mode=1, class_data_type_id=4925, class_flags=3, nullable_initializer=0,
                      static_root_cells=1, method_count=2)
        self.bank = dict(slots=self.old['all_slots'], templates=self.old['templates'], model=dict(
            template_internal_names=['old'], template_policies=[policy], template_sha256s=['old_hash'],
            template_defined_names=['old'], template_definition_sources=[None]))
        self.names = ['old', 'java/lang/invoke/LambdaForm$MH']

    def test_transient_group_preserves_original(self):
        view = T.R.group_view(self.ns, self.prep, 'preparation')
        self.assertNotIn('batch_groups', self.ns)
        self.assertNotIn('definition_source', view)
        self.assertEqual(view['batch_groups'][0]['definition_source'], self.ns['definition_source'])

    def test_foreign_slot_rejected(self):
        self.ns['slots'][0]['ordinary_field_dataflow_source'] = 'other'
        with self.assertRaises(ValueError):
            T.R.group_view(self.ns, self.prep, 'preparation')

    def test_missing_failure_root_rejected(self):
        self.ns['new_failure_root_spans'][0]['count'] = 1
        with self.assertRaises(ValueError):
            T.R.group_view(self.ns, self.prep, 'preparation')

    def test_capture_uses_scoped_receipt_reader(self):
        io = SimpleNamespace(read=lambda ref: ref, checked=lambda ref: ref)
        default = T.T.Bank
        binding = dict(template_limit=512, slot_limit=4096)
        old = default(io, binding).renderer.B
        current = T.Bank(io, binding).renderer.B
        self.assertIsNot(old.N.read, io.read)
        self.assertIs(current.N.read, io.read)
        self.assertIs(current.N.checked, io.checked)
        self.assertIs(current.validate_templates_v5.__globals__['C'], current.C)
        with patch.object(old.C, 'definition', return_value='replayed') as definition:
            self.assertEqual(current.C.definition('base', 'capture', 'source'), 'replayed')
            definition.assert_called_once_with('base', 'capture', 'source', namespace_api=current.N)

    def test_new_slot_retains_old_policy_and_avoids_named_classes(self):
        model, slots = T.append(self.bank, self.old, self.ns, self.names)
        self.assertEqual(model['template_policies'], self.bank['model']['template_policies'] * 2)
        self.assertEqual(model['template_sha256s'], ['old_hash', 'payload'])
        self.assertEqual([s['type_id'] for s in slots], [4, 6])
        self.assertEqual(slots[-1]['first_method_uid'], 20)
        self.assertEqual(slots[-1]['static_root_symbol'], 'boom_s6_0')
        self.assertEqual(self.bank['model']['template_internal_names'], ['old'])

    def test_named_collision_rejected(self):
        self.old['all_named_additions'][0]['type_id'] = 6
        with self.assertRaises(ValueError):
            T.append(self.bank, self.old, self.ns, self.names)


if __name__ == '__main__':
    unittest.main()
