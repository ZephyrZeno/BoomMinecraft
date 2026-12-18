"""Check the provenance of a direct, read-only hidden definition before translation."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import struct
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'lookup-direct-definition-source.py'
spec = importlib.util.spec_from_file_location('direct_definition', path)
direct = importlib.util.module_from_spec(spec)
spec.loader.exec_module(direct)


class DirectDefinition(unittest.TestCase):
    def setUp(self):
        # A short header is sufficient here. The class parser runs separately in qualify().
        self.raw = bytes.fromhex('cafebabe00000041')
        self.file = dict(path='input.class', digest='expected')
        self.pc = dict(kind=20, PC=57, UID=47313, depth=0)
        self.progress = dict(main_context=self.pc, main_called=False)
        self.ctx = struct.pack('<4I16x', 20, 57, 47313, 5).hex()
        argv = [0, 100, 200, 300, 0, len(self.raw), 0, 1, 10, 400]
        self.request = dict(verified=True, available=True, complete_original_arguments_observed=True,
                            after_unsupported_store=True, guest_code_Context_and_data_written=False,
                            parent_build='build', parent_PE='pe', classfile=self.file, argv=argv,
                            argv_hex=struct.pack('<10Q', *argv).hex(), Context32_hex=self.ctx,
                            actual_store_RVA=250, definition_flags=10, initialize=1,
                            name=dict(oop=200, text='java/lang/invoke/LambdaForm$MH'),
                            lookup_class=dict(oop=100, represented_type_id=4925, loader_index=0, module_index=0),
                            class_data=dict(oop=400, type_id=4925), loader_argument=dict(oop=0),
                            protection_domain=dict(oop=0), offset=0, length=len(self.raw),
                            source_byte_array=dict(oop=300, kind=1, tag=264, refs=0, shift=0, payload=len(self.raw)))
        self.row = dict(kind=20, actual_kind=20, in_hidden_pool=True, definition_request='request',
                        Context32_hex=self.ctx, Context_fields=dict(pc=57, method=47313, depth=5),
                        instruction_pointer=dict(is_main=True, RVA=250),
                        hidden=dict(array_size=8, length=8, source=self.file, offset=0, lookup=4925,
                                    flags=10, initialize=1, exact_matches=[], class_data=True, name_supplied=True,
                                    loader=False, protection_domain=False, templates=1, compared_index=0))
        exe, runtime = dict(digest='server'), dict(digest='runtime')
        actual = dict(verified=True, actual_build='build', actual_PE='pe')
        self.records = dict(
            request=self.request, ns=dict(templates=[dict(class_file=dict(digest='older'))]),
            build=dict(verified=True, EXE=exe, runtime=runtime, Original_Game_Main_call_preserved=True,
                       diagnostic_only=False, server_argument='nogui', inputs_before_after_equal=True, namespace='ns'),
            pe=dict(verified=True, actual_build='build', EXE=exe, complete_named_relocation_closure=True,
                    namespace='ns', server_argv=dict(argument='nogui')),
            pair=dict(verified=True, same_startup_reports=True, differences=[], launch='regular', observation='trace',
                      owner='owner', plan='plan', ordinary=dict(progress=self.progress), observed=dict(progress=self.progress)),
            regular=dict(**actual, owned_PID=1, Native_executed=True, natural_termination=True, timed_out=False,
                         account_or_token_files_read=False, input_artifacts_verified_before_and_after=True,
                         EXE=exe, entry_progress=self.progress, process_exit=70),
            trace=dict(**actual, timeline='timeline', execution='run', owned_process='owner', namespace='ns',
                       one_new_diagnostic_process=True, account_files_read=False, Context_writes=1, exit_code=70),
            timeline=dict(**actual, code_or_Context_or_Java_fields_written=False,
                          all_observed_Context_kind_writes_retained=True, rows=[self.row]),
            owner=dict(created_by_this_tool=True, debug_only_this_process=True, pid=2, executable=exe),
            plan=dict(executable=exe, runtime=runtime, input_pins=['build', 'pe', 'ns']),
            run=dict(owned_pid=2, timed_out=False, exit_event_seen=True, error=None, exit_code=70,
                     code_or_data_written=False, Context_kind_or_Java_fields_written=False))
        self.io = SimpleNamespace(read=self.records.__getitem__, artifact=lambda p: p,
                                  checked=lambda ref: SimpleNamespace(read_bytes=lambda: self.raw))

    def collect(self):
        return direct.collect(self.io, 'build', 'pe', ['pair'])

    def test_direct_source_requires_all_pins(self):
        refs, pins = self.collect()
        self.assertEqual(refs, ['request'])
        flight = dict(family='long', verified=True, selected_target='build', observed_build='build',
                      selected_PE='pe', observation_count=1, compiled=False, linked=False, clean_class_bytes_claimed=False,
                      proof=dict(verified=True, parent_build='build', capture='request', class_file=self.file),
                      inputs=pins, direct_observations=['pair'])
        self.assertEqual(direct.definition(self.io, flight, 'build', 'request', 'long'), 'build')
        pins.remove('timeline')
        with self.assertRaises(ValueError):
            direct.definition(self.io, flight, 'build', 'request', 'long')

    def test_repeated_observation(self):
        with self.assertRaises(ValueError):
            direct.collect(self.io, 'build', 'pe', ['pair', 'pair'])

    def test_control_cannot_be_traced_process(self):
        self.records['regular']['owned_PID'] = 2
        with self.assertRaises(ValueError):
            self.collect()

    def test_mismatched_image_or_runtime(self):
        for key in ('executable', 'runtime'):
            with self.subTest(key=key):
                saved = self.records['plan'][key]
                self.records['plan'][key] = dict(digest='different')
                with self.assertRaises(ValueError):
                    self.collect()
                self.records['plan'][key] = saved

    def test_reject_changed_process_or_partial_trace(self):
        for key, field, value in [('run', 'code_or_data_written', True), ('trace', 'Context_writes', 2),
                                  ('trace', 'actual_PE', 'unrelated'), ('regular', 'timed_out', True),
                                  ('pair', 'same_startup_reports', False), ('request', 'parent_build', 'foreign')]:
            with self.subTest(field=field):
                saved = self.records[key][field]
                self.records[key][field] = value
                with self.assertRaises(ValueError):
                    self.collect()
                self.records[key][field] = saved

    def test_argument_bytes_must_match_decoded_oops(self):
        self.request['argv'][1] += 1
        self.request['lookup_class']['oop'] += 1
        with self.assertRaises(ValueError):
            self.collect()

    def test_truncated_class(self):
        self.raw = self.raw[:-1]
        with self.assertRaises(ValueError):
            self.collect()

    def test_different_control_stop(self):
        self.pc['UID'] += 1
        with self.assertRaises(ValueError):
            self.collect()

    def nested_failure(self):
        self.pc.update(UID=62, PC=9)
        self.progress.update(process_context=self.pc)
        self.records['timeline']['exit_snapshot'] = dict(Context32_hex=struct.pack('<4I16x', 20, 9, 62, 0).hex())
        self.records['pe']['class_failures'] = dict(verified=True, count=3)
        self.records['directory'] = dict(candidates={'7': 8, '8': 16, '9': 24})
        self.ordinary = dict(path=str(Path('normal') / direct.FAILURE.FILE))
        self.trace = dict(path=str(Path('sample') / direct.FAILURE.FILE))
        self.records['regular'].update(temporary_directory='normal', reports=[self.ordinary])
        self.records['plan'].update(project='sample')
        self.records['pair'].update(failure_inventory='directory', inputs=['directory'], observed_reports=[self.trace])
        rows = struct.pack('<10I', 7, 20, 57, 47313, 4, 9, 20, 9, 62, 0)
        header = lambda ready: struct.pack('<8I', direct.FAILURE.MAGIC, 1, 3, 1-ready, 0, ready, 2, 0)
        self.files = {self.ordinary['path']: header(0) + rows, self.trace['path']: header(1) + rows}
        self.io.checked = lambda ref: SimpleNamespace(read_bytes=lambda: self.files.get(ref['path'], self.raw))

    def test_initializer_failure_survives_caller_unwind(self):
        self.nested_failure()
        refs, pins = self.collect()
        self.assertEqual(refs, ['request'])
        for pin in ('directory', self.ordinary, self.trace, direct.FAILURE.__file__):
            self.assertIn(pin, pins)

    def test_initializer_origin_must_match_both_processes(self):
        self.nested_failure()
        key = self.trace['path']
        self.files[key] = self.files[key][:40] + struct.pack('<I', 51) + self.files[key][44:]
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.collect()
        self.files[self.ordinary['path']] = self.files[key]
        with self.assertRaisesRegex(ValueError, 'explain'):
            self.collect()

    def test_equal_failure_depth_is_ambiguous(self):
        self.nested_failure()
        self.files = {k: v[:48] + bytes(4) + v[52:] for k, v in self.files.items()}
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            self.collect()

    def test_earlier_site_cannot_replace_trace_exit(self):
        self.nested_failure()
        self.records['timeline']['exit_snapshot']['Context32_hex'] = self.ctx
        with self.assertRaisesRegex(ValueError, 'Trace exit'):
            self.collect()

    def test_foreign_failure_report_is_rejected(self):
        self.nested_failure()
        self.records['pair']['observed_reports'] = [self.ordinary]
        with self.assertRaisesRegex(ValueError, 'report'):
            self.collect()

    def test_capture_not_at_definition(self):
        self.request['actual_store_RVA'] += 1
        with self.assertRaises(ValueError):
            self.collect()

    def test_installed_definition(self):
        self.records['ns']['templates'][0]['class_file'] = self.file
        with self.assertRaises(ValueError):
            self.collect()


class DirectLink(unittest.TestCase):
    def setUp(self):
        from lookup_field_flow_linked import PLAN
        self.plan = PLAN
        sample = DirectDefinition()
        sample.setUp()
        self.io, self.records = sample.io, sample.records
        captures, pins = sample.collect()
        self.proof = dict(verified=True, parent_build='build', capture=captures[0], class_file=sample.file)
        flight = dict(family='long', verified=True, selected_target='build', observed_build='build',
                      selected_PE='pe', observation_count=1, compiled=False, linked=False,
                      clean_class_bytes_claimed=False, proof=self.proof, inputs=pins, direct_observations=['pair'])
        generated = dict(preparation='prep', namespace='new', emission='emission', preflight='preflight')
        self.records.update(
            original=flight, preflight=dict(flight, validated_preflight='original'),
            assembly=dict(verified=True, complete_COFF_equal=True, actual_graph_installed=False, Native_executed=False,
                          actual_parent='build', actual_PE='pe', family='long', machine='machine', generated=generated,
                          original_call_relocations=['call'], carrier='slots', inputs=[*generated.values(), 'machine']),
            machine=dict(compiler_slots='slots'),
            emission=dict(verified=True, family='long', source_preparation='prep', namespace='new',
                          compiler_receipt='compiler', slots='slots', independent_reference_long_maps_equal=True))
        self.context = dict(actual_parent_ref='build', current_PE='pe', namespace_ref='new',
                            current_compiler='compiler', candidate_Source_proofs=dict(
                                direct_assembly='assembly', preparation='prep', machine='machine'))
        self.prep = dict(compiler_receipt='compiler', capture='request', raw_observation='timeline',
                         inputs=['original', 'preflight', 'pair', 'timeline'])

    def link(self):
        return self.plan.direct_link_inputs(self.io, self.context, self.prep, self.proof,
                                            dict(original_calls=['call']))

    def test_carries_original_observation_inputs(self):
        keys = self.link()
        for key in ('assembly', 'emission', 'preflight', 'original', 'pe', 'timeline', 'pair'):
            self.assertIn(key, keys)

    def test_direct_field_uses_original_preflight(self):
        for name in ('original', 'preflight', 'assembly', 'emission'):
            self.records[name]['family'] = 'field'
        self.records['assembly']['generated']['preflight'] = 'original'
        self.records['assembly']['inputs'].append('original')
        self.assertIn('original', self.link())
        self.records['original']['family'] = 'long'
        with self.assertRaises(ValueError):
            self.link()

    def test_original_preflight_must_select_this_image(self):
        self.records['original']['selected_PE'] = 'other'
        with self.assertRaises(ValueError):
            self.link()

    def test_replays_observation_at_link_time(self):
        self.records['run']['code_or_data_written'] = True
        with self.assertRaises(ValueError):
            self.link()

    def test_mismatched_timeline(self):
        self.prep['inputs'].append('alternate')
        self.prep['raw_observation'] = 'alternate'
        with self.assertRaises(ValueError):
            self.link()

    def test_different_code_or_original_sites(self):
        for field, value in [('machine', 'other'), ('original_call_relocations', []),
                             ('actual_parent', 'previous'), ('actual_graph_installed', True)]:
            with self.subTest(field=field):
                record = self.records['assembly']
                before, record[field] = record[field], value
                with self.assertRaises(ValueError):
                    self.link()
                record[field] = before

    def test_mismatched_maps_or_identity(self):
        for field, value in [('slots', 'other'), ('compiler_receipt', 'other'), ('namespace', 'old'),
                             ('independent_reference_long_maps_equal', False)]:
            with self.subTest(field=field):
                record = self.records['emission']
                before, record[field] = record[field], value
                with self.assertRaises(ValueError):
                    self.link()
                record[field] = before
