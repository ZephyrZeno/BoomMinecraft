"""Check BoomAOT launch proofs on small, local, independent x64 fixtures."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


spec = spec_from_file_location('entry_test', Path(__file__).resolve().parents[1] / 'scripts/boom-aot-entry.py')
A = module_from_spec(spec)
spec.loader.exec_module(A)
P, F = A.PE, A.FEEDBACK
H = P.B._load('boom-aot-home')
I = P.B._load('boom-aot-increment')
DEMAND = P.B._load('boom-aot-method-demand')
ADAPTERS = P.B._load('boom-aot-demand-adapters')
IMPLICIT = P.B._load('boom-aot-demand-implicit')
CACHE = P.B._load('boom-aot-demand-cache')
FACTORIES = P.B._load('boom-aot-demand-factories')


class FollowUp(unittest.TestCase):
    @staticmethod
    def restore():
        return {'feedback': dict(status='metadata_verified', metadata_checks='audit', metadata=1,
                                 members=2, storage=3, extension=4),
                'audit': dict(verified=True, parent='candidate', guards='guards',
                              metadata=1, members=2, storage=3, extension=4),
                'candidate': dict(verified=True), 'guards': dict(verified=True)}

    def test_complete_demand_receipt_triggers_automatic_link(self):
        feedback = dict(status='method_dependencies_paired', demand_constants=dict(path='constants'))
        with patch.object(A.R, 'load', return_value=feedback), patch.object(A.PE.B, '_load') as load:
            load.return_value.link.return_value = dict(candidate='new')
            result = A.follow_up('prior', Path('entry'), 'feedback')
            self.assertEqual(result, dict(candidate='new'))
            load.assert_called_once_with('boom-aot-demand-image')
            load.return_value.link.assert_called_once_with('prior', 'feedback', Path('entry/demand-image'))

    def test_paired_ordinary_batch_launches_only_with_directory_proof(self):
        case = dict(status='method_dependencies_paired', ordinary_directories=dict(path='registered'))
        with patch.object(A.R, 'load', return_value=case), patch.object(A.PE.B, '_load') as load:
            load.return_value.link.return_value = dict(candidate='new')
            self.assertEqual(A.follow_up('prior', Path('entry'), 'feedback'), dict(candidate='new'))
            load.assert_called_once_with('boom-aot-ordinary-image')
            load.return_value.link.assert_called_once_with('prior', 'feedback', Path('entry/ordinary-image'))
            case['ordinary_directories'] = dict(deferred='disk_space')
            self.assertIsNone(A.follow_up('prior', Path('entry'), 'feedback'))
            load.assert_called_once()

    def test_ambiguous_increment_never_relinks(self):
        case = dict(status='method_dependencies_paired', ordinary_directories=dict(path='registered'),
                    demand_constants=dict(path='pool'))
        with patch.object(A.R, 'load', return_value=case), patch.object(A.PE.B, '_load') as load:
            with self.assertRaisesRegex(ValueError, 'Ambiguous launch metadata'):
                A.follow_up('prior', Path('entry'), 'feedback')
            load.assert_not_called()

    def test_deferred_pool_never_relinks(self):
        result = dict(status='method_dependencies_paired', demand_constants=dict(deferred='disk_space'))
        with patch.object(A.R, 'load', return_value=result), patch.object(A.PE.B, '_load') as load:
            self.assertIsNone(A.follow_up('prior', Path('entry'), 'feedback'))
            load.assert_not_called()

    def test_unverified_or_observed_inputs_do_not_trigger_relink(self):
        self.assertIsNone(A.follow_up(None, None, None))
        for name in ('symbols_verified', 'method_dependencies_paired', 'callback_observed'):
            with patch.object(A.R, 'load', return_value=dict(status=name)):
                self.assertIsNone(A.follow_up(None, None, 'feedback'))

    def test_relaunch_cannot_use_another_build_or_repeat(self):
        for target, key in [('audit', 'parent'), ('audit', 'extension'), ('candidate', 'callback_audit')]:
            table = self.restore()
            table[target][key] = 'different'
            with patch.object(A.R, 'load', side_effect=table.__getitem__), self.assertRaises(ValueError):
                A.follow_up('candidate', None, 'feedback')

    def test_preserves_audit_on_low_space(self):
        table = self.restore()
        linker = SimpleNamespace(required_space=lambda *args: 99999)
        with patch.object(A.R, 'load', side_effect=table.__getitem__), \
                patch.object(A.PE.B, '_load', return_value=linker), \
                patch.object(A.shutil, 'disk_usage', return_value=SimpleNamespace(free=1)):
            result = A.follow_up('candidate', Path('entry'), 'feedback')
            self.assertEqual(result, dict(deferred='disk_space', required_bytes=99999, free_bytes=1, audit='audit'))

    def test_verified_link_and_heap_refresh_in_launch_flow(self):
        table = self.restore()
        linker = SimpleNamespace(required_space=lambda *args: 1,
                                 link=lambda audit, path: ('linked', audit, path))
        heap = SimpleNamespace(refresh=lambda ref, output: ('refreshed', ref))
        with patch.object(A.R, 'load', side_effect=table.__getitem__), \
                patch.object(A.PE.B, '_load', side_effect=[linker, heap]), \
                patch.object(A.shutil, 'disk_usage', return_value=SimpleNamespace(free=100)):
            result = A.follow_up('candidate', Path('entry'), 'feedback')
            self.assertEqual(result['candidate'], ('refreshed', ('linked', 'audit', Path('entry/callback-image'))))


class HeapRetry(unittest.TestCase):
    module = P.B._load('boom-aot-heap-retry')

    def setUp(self):
        self.heap = dict(budget=1 << 30, capacity=(1 << 30) - 128, remaining=32,
                         peak=(1 << 30) - 160, allocated=(1 << 30) - 160, collections=0, freed=0,
                         Main=[1, 1, 0], kind=3, native_error=20, exit_before_reports=70,
                         directory_report_status=170, diagnostic=0, cleanup=0)

    def test_only_exhausted_original_profile_can_retry(self):
        self.assertTrue(self.module.exhausted(self.heap))
        for key, value in [('budget', 1536 << 20), ('capacity', 1 << 30), ('remaining', 48), ('collections', 1),
                           ('freed', 32), ('kind', 7), ('Main', [0, 0, 0]), ('peak', self.heap['peak'] + 16),
                           ('native_error', 0), ('exit_before_reports', 86), ('directory_report_status', 0),
                           ('diagnostic', 1), ('cleanup', 1)]:
            with self.subTest(key=key):
                self.assertFalse(self.module.exhausted(dict(self.heap, **{key: value})))

    def test_retry_accepts_at_most_one_minimal_aligned_payload(self):
        for tail in (0, 16, 32, 33, 47, 48, 49, 64, 4096):
            allocated = self.heap['capacity'] - tail
            report = dict(self.heap, peak=allocated, allocated=allocated, remaining=tail)
            with self.subTest(tail=tail):
                self.assertEqual(self.module.exhausted(report), tail in (0, 32, 48))

    def test_retry_requires_verified_process_and_heap_from_same_candidate(self):
        report = dict(path='entry-heap.bin')
        run = dict(actual_build='build', actual_PE='pe', verified=True, process_exit=74, natural_termination=True,
                   input_artifacts_verified_before_and_after=True, Native_executed=True, account_or_token_files_read=False,
                   EXE='exe', timed_out=False, full_game_ready=False, reports=[report])
        build = dict(heap_budget=1 << 30, demand_audit='audit', EXE='exe', verified=True, linked=True,
                     development_only=True, server_argument='nogui', inputs_before_after_equal=True, full_game_ready=False)
        pe = dict(verified=True, complete_named_relocation_closure=True, actual_build='build', EXE='exe',
                  heap=dict(budget=1 << 30))
        inputs = dict(build=build, run=run, pe=pe, audit={})
        with patch.object(self.module, 'read', side_effect=inputs.__getitem__), patch.object(self.module, 'checked'), \
                patch.object(self.module.PROFILE, 'decode', return_value=self.heap):
            check = self.module.evidence
            self.assertEqual(check('build', 'run')['report'], report)
            for change in [dict(process_exit=86), dict(timed_out=True), dict(natural_termination=False), dict(reports=[]),
                           dict(reports=[report, report]), dict(reports=[report, dict(path='vm-entry-status.bin')])]:
                with patch.dict(run, change):
                    self.assertIsNone(check('build', 'run'))
            for change in [dict(actual_build='wrong'), dict(EXE='other'), dict(verified=False),
                           dict(Native_executed=False), dict(account_or_token_files_read=True)]:
                with patch.dict(run, change), self.assertRaises(ValueError):
                    check('build', 'run')
            with patch.dict(build, heap_budget=self.module.EXPANDED):
                self.assertIsNone(check('build', 'run'))

    def test_budget_is_explicit_and_reversible(self):
        profile = self.module.PROFILE
        root = Path(__file__).resolve().parents[1]
        text = (root / 'native/entry/vm_process.asm.inc').read_text('utf8')
        original = profile.project(text.replace('vpe_report:\n', profile.DIRECTORY + profile.FAILURE_CHECK), 1 << 30)
        with self.assertRaises(ValueError):
            profile.resize(original, 1 << 30, self.module.EXPANDED)
        updated = self.module.project('process_entry', original)
        self.assertIn('mov ecx,1610612736\n call boom_heap_create', updated)
        self.assertIn('112,1610612736\n', updated)
        self.assertEqual(profile.resize(updated, self.module.EXPANDED, 1 << 30, expanded=True), original)
        budget = self.module.EXPANDED
        raw = struct.pack('<4I6Q12I', 0x50454842, 1, 112, budget, budget - 128, *([0] * 17))
        self.assertEqual(profile.decode(raw, budget)['remaining'], budget - 128)
        with self.assertRaises(ValueError):
            profile.decode(raw, 1 << 30)

    def test_check_each_runtime_assembly_source_and_reject_ambiguous_limits(self):
        for role in (*self.module.DLL_ROLES, 'monitor_error_abort'):
            source = (self.module.RUNTIME / (role + '.asm')).read_text('utf8')
            with self.subTest(role=role):
                expanded = self.module.project(role, source)
                self.assertIn('060000000h', expanded)
                self.assertNotIn('040000000h', expanded)
                if role == 'heap':
                    self.assertIn('cmp rcx, 1610612736', expanded)
                for stale in (source + source, expanded):
                    self.assertRaises(ValueError, self.module.project, role, stale)

    def test_only_expected_immediates_may_change(self):
        check = self.module.verify_limits
        for role, prefix in [('monitor_error_abort', '4981fa'), ('class_loaders', '4881f9'),
                             ('array_table', '483d'), ('access_table', '483d'), ('process_entry', 'b9')]:
            before = bytes.fromhex(prefix + '00000040e8')
            after = bytes.fromhex(prefix + '00000060e8')
            with self.subTest(role=role):
                check(role, '.text$mn', before, after)
                for wrong in (before, after + b'0', after[:-1] + b'0'):
                    self.assertRaises(ValueError, check, role, '.text$mn', before, wrong)
                self.assertRaises(ValueError, check, role, '.text$mn', before * 2, after * 2)
        before = struct.pack('<4I', 0x50454842, 1, 112, 1 << 30)
        after = struct.pack('<4I', 0x50454842, 1, 112, 1536 << 20)
        check('process_entry', '.data', before, after)
        self.assertRaises(ValueError, check, 'heap', '.data', before, after)

    def test_start_retries_original_exit_once_and_preserves_the_first_execution(self):
        builds = dict(old=dict(main_owner='owner', demand_audit='first', heap_budget=1 << 30),
                      new=dict(main_owner='owner', demand_audit='second', heap_budget=1536 << 20))
        outcome = dict(natural_termination=True, process_exit=74, verified=True, Native_executed=True,
                       reports=[], timed_out=False, entry_progress=None, entry_progress_error=None)
        with tempfile.TemporaryDirectory() as base, patch.object(A.R, 'load', side_effect=builds.__getitem__), \
                patch.object(A.R, 'destination', side_effect=lambda p: p), patch.object(A.R, 'inspect'), \
                patch.object(A.R, 'artifact', side_effect=str), patch.object(A.R, 'write_json') as save, \
                patch.object(A.PE, 'verify', return_value='pe'), patch.object(A.PE.B, '_load') as load, \
                patch.object(A.LAUNCH, 'launch', return_value=outcome) as launch:
            output = Path(base) / 'run'
            load.return_value.retry.return_value = dict(candidate='new')
            result = A.start('old', output, development_prefix=True)
            self.assertEqual(result['process_exit'], 74)
            self.assertEqual(result['candidate'], 'new')
            self.assertFalse(result['full_game_ready'])
            self.assertEqual([call.args[0] for call in launch.call_args_list], ['old', 'new'])
            load.assert_called_once_with('boom-aot-heap-retry')
            load.return_value.retry.assert_called_once_with(
                'old', str(output / 'entry/execution.json'), output / 'heap-retry')
            self.assertEqual(save.call_args_list[1].args[1]['follow_up'], dict(candidate='new'))
            self.assertNotIn('follow_up', result)

    def test_no_link_attempt_if_space_is_insufficient(self):
        image = SimpleNamespace(RL=SimpleNamespace(required_space=lambda *args: 50))
        with patch.object(self.module, 'evidence', return_value=self.heap), \
                patch.object(self.module, 'read', return_value={'guard_plan': 'guards'}), \
                patch.object(self.module.B, '_load', return_value=image), \
                patch.object(self.module.shutil, 'disk_usage', return_value=SimpleNamespace(free=1024)):
            result = self.module.retry('candidate', 'execution', Path('entry/heap-retry'))
            self.assertEqual(result, dict(deferred='disk_space', required_bytes=50 + (128 << 20)))


class HeapContinuation(unittest.TestCase):
    module = P.B._load('boom-aot-heap-continuation')

    def setUp(self):
        c = self.module
        budget = c.H.EXPANDED
        self.history = dict(observation='obs', previous='previous')
        self.hit = dict(candidate='small', execution='failed', pe='original_pe', report='original_report')
        self.observation = dict(verified=True, actual_build='expanded', actual_PE='pe', execution='run',
                                first_diagnostic_row=53, main_source_row=53, Main_stages=[1, 1, 0],
                                process_exit=86, natural_termination=True, timed_out=False, full_game_ready=False)
        self.run = dict(self.observation, EXE='exe', Native_executed=True, account_or_token_files_read=False,
                        input_artifacts_verified_before_and_after=True, entry_progress_error=None,
                        entry_progress=dict(Main_stages=[1, 1, 0]), reports=[dict(path='entry-heap.bin')])
        self.build = dict(previous_build='parent', demand_audit='audit', heap_budget=budget, verified=True,
                          linked=True, inputs_before_after_equal=True, development_only=True, full_game_ready=False,
                          server_argument='nogui', runtime='dll', EXE='exe')
        self.audit = dict(parent='parent', feedback='previous', heap_retry='profile')
        self.profile = dict(evidence=self.hit, verified=True, budget=budget, full_game_ready=False, runtime='dll',
                            linked=dict(object=dict(dll='dll')))
        self.pe = dict(verified=True, complete_named_relocation_closure=True, actual_build='expanded',
                       EXE='exe', heap=dict(budget=budget))
        self.inputs = dict(obs=self.observation, run=self.run, expanded=self.build, pe=self.pe,
                           audit=self.audit, small=dict(previous_build='parent'), profile=self.profile)
        self.counters = dict(Main=[1, 1, 0], diagnostic=53, exit_before_reports=86, native_error=0,
                             directory_report_status=0)
        for mock in (patch.object(c, 'read', side_effect=self.inputs.__getitem__), patch.object(c, 'checked'),
                     patch.object(c.H, 'evidence', return_value=self.hit),
                     patch.object(c.H.PROFILE, 'decode', return_value=self.counters)):
            mock.start()
            self.addCleanup(mock.stop)

    def test_inherit_only_a_verified_matching_expanded_launch(self):
        check = self.module.predecessor
        self.assertEqual(check('parent', self.history)[:2], ('profile', self.profile))
        with patch.dict(self.audit, {'parent': 'parent', 'feedback': 'previous',
                                     'heap_continuation': 'profile'}, clear=True):
            self.assertEqual(check('parent', self.history)[0], 'profile')
        with patch.dict(self.build, heap_budget=1 << 30):
            self.assertIsNone(check('parent', self.history))
        with patch.object(self.module.H, 'evidence', return_value=None):
            self.assertRaises(ValueError, check, 'parent', self.history)

    def ordinary_batch(self):
        self.history.update(factory_symbols='factory')
        self.build.update(libraries=['lib'], linker='link', main_owner='Main', translation='asm')
        owner = dict(self.build, EXE='before')
        del self.build['demand_audit']
        self.build.update(ordinary_audit='step', previous_build='owner', guard_plan='guards')
        self.inputs.update(owner=owner, batch=dict(ordinary_directories='directories'),
                           step=dict(verified=True, parent='owner', feedback='batch', guards='guards',
                                     ordinary_directories='directories'),
                           factory=dict(verified=True, previous_feedback='batch', observation='obs',
                                        previous_image='exe', previous_guards='guards'))
        loader = patch.object(self.module.B, '_load')
        records = loader.start().return_value.records
        self.addCleanup(loader.stop)
        records.return_value = owner, {}, {}, dict(guards='guards')
        return records

    def test_ordinary_factory_uses_owner_heap_and_latest_process(self):
        records = self.ordinary_batch()
        profile, _, refs = self.module.predecessor('parent', self.history)
        records.assert_called_once_with('owner', self.inputs['batch'])
        self.assertEqual(profile, 'profile')
        self.assertTrue({'owner', 'step', 'batch', 'directories', 'factory', 'audit', 'expanded', 'exe'} <=
                        {r for r in refs if isinstance(r, str)})
        with patch.dict(self.run, EXE='before'):
            self.assertRaises(ValueError, self.module.predecessor, 'parent', self.history)

    def test_ordinary_heap_rejects_mixed_generations_and_changed_directories(self):
        self.ordinary_batch()
        changes = ((self.inputs['owner'], dict(runtime='other')), (self.inputs['owner'], dict(heap_budget=1 << 30)),
                   (self.inputs['owner'], dict(translation='different')), (self.inputs['step'], dict(parent='wrong')),
                   (self.inputs['step'], dict(guards='wrong')), (self.inputs['step'], dict(verified=False)),
                   (self.inputs['batch'], dict(ordinary_directories='wrong')),
                   (self.inputs['factory'], dict(previous_feedback='different')),
                   (self.inputs['factory'], dict(previous_image='before')),
                   (self.inputs['factory'], dict(observation='another')),
                   (self.inputs['factory'], dict(previous_guards='earlier')),
                   (self.build, dict(demand_audit='audit')), (self.history, dict(method_batch='methods')))
        for row, change in changes:
            with self.subTest(change=change), patch.dict(row, change):
                self.assertRaises(ValueError, self.module.predecessor, 'parent', self.history)

    def test_wrong_execution_report_or_parent_rejects_inheritance(self):
        changes = ((self.observation, dict(first_diagnostic_row=17)), (self.run, dict(actual_PE='other')),
                   (self.run, dict(account_or_token_files_read=True)), (self.run, dict(timed_out=True)),
                   (self.pe, dict(complete_named_relocation_closure=False)), (self.counters, dict(native_error=20)),
                   (self.counters, dict(diagnostic=54)), (self.counters, dict(directory_report_status=170)),
                   (self.inputs['small'], dict(previous_build='other')), (self.build, dict(server_argument='help')),
                   (self.audit, dict(heap_continuation='profile')), (self.audit, dict(feedback='other')),
                   (self.profile, dict(runtime='other')))
        for row, change in changes:
            with self.subTest(change=change), patch.dict(row, change):
                self.assertRaises(ValueError, self.module.predecessor, 'parent', self.history)

    def test_replacement_of_rebuilt_table_keeps_original_slot_and_all_other_units(self):
        collapse = self.module.collapse
        def unit(old, new):
            return dict(previous=dict(path=old), object=dict(path=new), complete_COFF_equal=True)
        table, unrelated = unit('table', 'current'), unit('other', 'other2')
        expanded, static = unit('current', 'expanded'), unit('seed', 'seed2')
        self.assertEqual(collapse([table, unrelated], [expanded, static]),
                         [unrelated, unit('table', 'expanded'), static])
        self.assertEqual(table['object']['path'], 'current')
        for bad in (dict(table, previous=None), dict(table, complete_COFF_equal=False),
                    dict(table, object=dict(path='current', digest='wrong'))):
            self.assertRaises(ValueError, collapse, [bad], [expanded])
        self.assertRaises(ValueError, collapse, [unrelated], [unit('seed', 'other2')])
        self.assertRaises(ValueError, collapse, [table, table], [expanded])


class OriginalStop(unittest.TestCase):
    def setUp(self):
        self.row = "boom_diagnostic_row8 DWORD 8,1,10,20,0,0\n QWORD 0\n"
        self.entry = ("PUBLIC boom_m20\nboom_m20 PROC\n lea rdx,boom_diagnostic_row8\n"
                      " lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m20 ENDP\n")

    def test_only_matching_diagnostic_and_entry(self):
        self.assertEqual(F.ordinary_stop(dict(main=8), self.row + self.entry), [8, 1, 10, 20, 0, 0])
        self.assertIsNone(F.ordinary_stop(dict(main=9), self.row + self.entry))

    def test_duplicate_row_or_misdirected_entry(self):
        for text in (self.row + self.row + self.entry, self.row + self.entry * 2,
                     self.row + self.entry.replace('row8', 'row9'), self.row.replace('8,1', '9,1') + self.entry):
            with self.assertRaises(ValueError):
                F.ordinary_stop(dict(main=8), text)

    def test_distinct_diagnostics_do_not_request_methods(self):
        change = dict(object='current')
        with patch.object(F, 'ordinary_source', return_value=(change, self.row + self.entry, [], 'ns')), \
                patch.object(F.B, '_load') as compiler:
            status = F.callback_observation({}, dict(main=8, distinct=True), Path('next'))
            self.assertEqual(status['status'], 'callback_observed')
            compiler.assert_not_called()


class DispatchPrefetch(unittest.TestCase):
    def setUp(self):
        self.frame = dict(UID=11, PC=1)
        self.root = dict(method_id=21, class_id=1, name='size', descriptor='()I')
        self.member = dict(name='size', descriptor='()I')
        self.body = dict(bytes=b'\x06\xac', handlers=[])
        self.method = dict(self.member, access=1)
        self.host = dict(bytes=bytes.fromhex('2ab60007ac'))
        raw = SimpleNamespace(methods=[{}], code=lambda method: self.host, symbol=lambda cp: dict(Method=self.member))
        peer = SimpleNamespace(methods=[self.method], code=lambda method: self.body)
        self.classes = [dict(id=n, method_ids=[10 * n + 11], origin=dict(source_id='archive', sha256=str(n)))
                        for n in range(3)]
        self.files = SimpleNamespace(classes=self.classes, raw=lambda c: raw if c['id'] == 0 else peer)
        label = 'boom_batch_call_0_7_182'
        self.site = dict(label=label, caller_class=0, class_sha256='0', caller_methods=[11], constant=7,
                         opcode=182, descriptor='()I', resolved_method=19, table=2)
        self.table = dict(id=2, resolved_method=19, interface=False,
                          rows=[dict(receiver=1, target=21, error=0), dict(receiver=2, target=31, error=0)])
        self.caller = dict(class_id=0, source_sha256='0', code_sha256=DEMAND.sha256(self.host['bytes']).hexdigest())
        self.selection = dict(selected_methods={'11': self.caller}, selected_dispatch_sites={label: self.site},
                              selected_dispatch_tables={'2': self.table},
                              selected_classes=[dict(class_id=c, source_sha256=str(c)) for c in range(3)])
        self.stops = {'boom_m31'}

    def peers(self, attempted=(21,), limit=8):
        return DEMAND.dispatch_peers(self.files, self.selection, self.root, self.frame,
                                     lambda names: (names - self.stops, names & self.stops), attempted, limit)

    def test_retained_batch_still_limits_object_hash_and_comparison_calls(self):
        for owner, name, desc, expected in [
                ('java/lang/Object', 'equals', '(Ljava/lang/Object;)Z', {}),
                ('java/lang/Object', 'hashCode', '()I', {}),
                ('Other', 'equals', '(Ljava/lang/Object;)Z', None),
                ('Other', 'size', '()I', None)]:
            with self.subTest(owner=owner, name=name), patch.dict(self.root, name=name, descriptor=desc), \
                    patch.dict(self.member, owner=owner, name=name, descriptor=desc), patch.dict(self.site, descriptor=desc), \
                    patch.object(DEMAND, 'receiver_requests', return_value=([], [])) as request:
                DEMAND.dispatch_peers(self.files, self.selection, self.root, self.frame,
                                      lambda names: (set(), set()), {21}, 8, carried={100})
                self.assertEqual(request.call_args.kwargs['later'], expected)

    def test_original_call_and_pending_leaf_with_matching_descriptor(self):
        result = self.peers()
        self.assertEqual((result['caller'], result['PC'], result['table'], result['observed']), (11, 1, 2, 21))
        self.assertEqual(result['requests'], [dict(method_id=31, class_id=2, name='size', descriptor='()I',
                                                   class_sha256='2', code_sha256=DEMAND.sha256(b'\x06\xac').hexdigest())])
        self.assertIsNone(self.peers((21, 31)))
        self.assertIsNone(self.peers(limit=0))
        self.stops.clear()
        self.assertIsNone(self.peers())

    def test_interface_site_keeps_all_receiver_rows(self):
        self.host['bytes'] = bytes.fromhex('2ab900070100ac')
        self.caller['code_sha256'] = DEMAND.sha256(self.host['bytes']).hexdigest()
        self.site.update(label='boom_batch_call_0_7_185', opcode=185)
        self.selection['selected_dispatch_sites'] = {self.site['label']: self.site}
        self.table['interface'] = True
        self.table['rows'].append(dict(receiver=9, target=31, error=0))
        before = [dict(r) for r in self.table['rows']]
        self.assertEqual([r['method_id'] for r in self.peers()['requests']], [31])
        self.assertEqual(self.table['rows'], before)

    def test_no_pruning_or_guessing_from_nearby_code(self):
        for change in (dict(PC=0), dict(PC=3), dict(UID=12)):
            with patch.dict(self.frame, change):
                self.assertIsNone(self.peers())
        with patch.dict(self.selection, dispatch_rows_pruned=True):
            self.assertIsNone(self.peers())
        with patch.dict(self.site, caller_methods=[]):
            self.assertIsNone(self.peers())
        with patch.dict(self.table['rows'][0], target=22):
            self.assertIsNone(self.peers())
        with patch.dict(self.table['rows'][1], error=14):
            self.assertIsNone(self.peers())

    def test_reject_unrelated_class_and_table(self):
        with patch.dict(self.caller, code_sha256='other'), self.assertRaisesRegex(ValueError, 'dispatch caller'):
            self.peers()
        with patch.dict(self.table, resolved_method=51), self.assertRaisesRegex(ValueError, 'selected dispatch site'):
            self.peers()
        with patch.dict(self.classes[2]['origin'], sha256='wrong'), self.assertRaisesRegex(ValueError, 'receiver Class'):
            self.peers()

    def test_skip_uninstalled_owners_and_methods_with_dependencies(self):
        for change in (dict(source_id='elsewhere'), dict(generated=True), dict(transformed=True)):
            with patch.dict(self.classes[2]['origin'], change):
                self.assertIsNone(self.peers())
        for change in (dict(access=8), dict(access=0x20), dict(access=0x100), dict(name='clear')):
            with patch.dict(self.method, change):
                self.assertIsNone(self.peers())
        with patch.dict(self.body, bytes=bytes.fromhex('2ab40001ac')):
            self.assertIsNone(self.peers())
        self.selection['selected_classes'].pop()
        self.assertIsNone(self.peers())

    def test_only_constant_returns_without_handlers(self):
        for value in ('b1', '01b0', '02ac', '09ad', '0dae', '0faf', '10fcac', '110100ac'):
            self.assertTrue(DEMAND.leaf_return(dict(bytes=bytes.fromhex(value), handlers=[])))
        for value in ('', '02b0', 'b80001b1', '1100ac', '1201b0', '03acb1'):
            self.assertFalse(DEMAND.leaf_return(dict(bytes=bytes.fromhex(value), handlers=[])))
        self.assertFalse(DEMAND.leaf_return(dict(bytes=b'\xb1', handlers=[{}])))

    def test_frame_tied_to_observed_build(self):
        observation = dict(verified=True, natural_termination=True, timed_out=False, process_exit=86,
                           actual_build='build', first_diagnostic_row=12, main_source_row=12,
                           class_failures=dict(rows=[self.frame]))
        build = dict(EXE='current')
        with patch.object(DEMAND, 'read', side_effect={'event': observation, 'build': build}.__getitem__):
            self.assertEqual(DEMAND.observed_frame('event', build, [12]), self.frame)
            with self.assertRaisesRegex(ValueError, 'dispatch observation'):
                DEMAND.observed_frame('event', dict(EXE='other'), [12])
            observation['timed_out'] = True
            with self.assertRaisesRegex(ValueError, 'dispatch observation'):
                DEMAND.observed_frame('event', build, [12])


    def test_class_order_does_not_override_the_deepest_source_location(self):
        build = dict(EXE='ordinary')
        inner = dict(depth=12, kind=7, UID=14, PC=22, class_id=9)
        outer = dict(depth=3, kind=7, UID=61, PC=0, class_id=1)
        observed = dict(verified=True, natural_termination=True, timed_out=False, process_exit=86,
                        actual_build='image', main_source_row=77, first_diagnostic_row=77,
                        class_failures=dict(rows=[outer, inner]))
        with patch.object(DEMAND, 'read', side_effect={'event': observed, 'image': build}.__getitem__):
            for rows in ([outer, inner], [inner, outer], [outer, inner, dict(inner, class_id=14)]):
                observed['class_failures']['rows'] = rows
                self.assertEqual(DEMAND.observed_frame('event', build, [77]), inner)
            for update in (dict(PC=12), dict(UID=30), dict(kind=8)):
                observed['class_failures']['rows'] = [inner, dict(inner, **update)]
                self.assertIsNone(DEMAND.observed_frame('event', build, [77]))

    def test_only_verified_following_virtual_calls_in_the_same_original_method(self):
        cls = self.classes[0]
        raw = SimpleNamespace(symbol=lambda index: dict(Method=dict(name='get', descriptor='()I')))
        code = dict(bytes=bytes.fromhex('2ab600072ab600082ab900090100ac'))
        later = DEMAND.following_sites
        for opcode, cp, pc in [(182, 8, 5), (185, 9, 9)]:
            label = f'boom_batch_call_0_{cp}_{opcode}'
            site = dict(self.site, label=label, constant=cp, opcode=opcode)
            selected = dict(self.selection, selected_dispatch_sites={label: site})
            self.assertEqual(later(selected, cls, raw, code, 11, 1), {label: dict(PC=pc, name='get')})
            self.assertFalse(later(selected, cls, raw, code, 11, pc))
            self.assertFalse(later(selected, cls, raw, code, 12, 1))
            with patch.dict(site, diagnostic=8):
                self.assertFalse(later(selected, cls, raw, code, 11, 1))
            with patch.dict(site, constant=77), self.assertRaisesRegex(ValueError, 'subsequent dispatch'):
                later(selected, cls, raw, code, 11, 1)


class ReceiverRequests(unittest.TestCase):
    def setUp(self):
        self.classes = []
        self.parsed = {}
        self.selected = dict(selected_methods={}, selected_dispatch_sites={}, selected_dispatch_tables={})
        self.table = dict(id=9, resolved_method=51, interface=True, rows=[])
        self.site = dict(label='invoke', opcode=185, descriptor='()I', resolved_method=51, table=9, caller_methods=[6])
        self.selected['selected_dispatch_sites']['invoke'] = self.site
        self.selected['selected_dispatch_tables']['9'] = self.table
        self.classes_by_id = {}
        self.sources = SimpleNamespace(classes=self.classes, raw=lambda c: self.parsed[c['id']])
        self.add('Queue', [10, 11], [b'\x03\xac', bytes.fromhex('bb000859b700095703ac')])
        self.add('Child', [], [], parent='Parent')
        self.add('Parent', [30], [b'\x04\xac'])
        self.add('Other', [40, 41], [b'\x05\xac', b'\x06\xac'])
        self.table['rows'] = [dict(receiver=0, error=0, target=11), dict(receiver=1, error=0, target=30),
                              dict(receiver=3, error=0, target=41)]
        self.roots = [dict(class_id=0, method_id=10, code_sha256=DEMAND.sha256(b'\x03\xac').hexdigest())]
        self.rows = [dict(receiver=0, target=10, error=0), dict(receiver=3, target=41, error=0)]
        self.stops = {'boom_m11', 'boom_m30', 'boom_m41'}

    def add(self, name, ids, bodies, parent=''):
        cid = len(self.classes)
        self.classes.append(dict(id=cid, name=name, superclass=parent, method_ids=ids,
                                 origin=dict(source_id='server/libraries/example.jar', loader='app', sha256=name)))
        methods = [dict(name='operation', descriptor='()I', access=1, body=data) for data in bodies]
        self.parsed[cid] = SimpleNamespace(methods=methods, code=lambda method: dict(bytes=method['body'], handlers=[]),
                                           symbol=lambda index: {'Class': 'Child'} if index == 8 else {})
        self.classes_by_id[cid] = name

    def request(self, limit=16, carried=(), attempted=(10,)):
        return DEMAND.receiver_requests(self.sources, self.selected, self.roots, self.rows, self.classes_by_id,
                                        lambda symbols: (symbols - self.stops, symbols & self.stops),
                                        attempted, limit, set(carried))

    def test_field_getter_requires_exact_field_owner_type_and_opcode(self):
        field = dict(owner='Owner', name='value', descriptor='I')
        declared = dict(name='value', descriptor='I', access=0)
        raw = SimpleNamespace(name='Owner', fields=[declared], symbol=lambda i: dict(Field=field))
        method = dict(descriptor='()I')
        code = dict(bytes=bytes.fromhex('2ab40011ac'), handlers=[])
        for desc, opcode in [('I', 172), ('Z', 172), ('J', 173), ('F', 174), ('D', 175), ('[I', 176)]:
            with patch.dict(field, descriptor=desc), patch.dict(declared, descriptor=desc), \
                    patch.dict(method, descriptor='()' + desc), patch.dict(code, bytes=code['bytes'][:4] + bytes([opcode])):
                self.assertTrue(DEMAND.field_reader(raw, method, code))
        for record, edits in [(field, dict(owner='Other')), (declared, dict(access=8)), (field, dict(name='other')),
                              (code, dict(handlers=[{}])), (code, dict(bytes=bytes.fromhex('2bb40011ac'))),
                              (code, dict(bytes=bytes.fromhex('2ab40011ad'))), (method, dict(descriptor='(I)I'))]:
            with patch.dict(record, edits):
                self.assertFalse(DEMAND.field_reader(raw, method, code))

    def test_inherited_receiver_prefers_a_getter_called_in_the_requested_body(self):
        label = 'boom_batch_call_0_7_182'
        site = dict(self.site, caller_class=0, class_sha256='Queue', label=label, opcode=182, constant=7,
                    table=19, caller_methods=[10])
        self.selected['selected_dispatch_sites'][label] = site
        self.selected['selected_dispatch_tables']['19'] = dict(self.table, id=19, interface=False,
                                                               rows=[dict(receiver=3, error=0, target=40)])
        original_symbol = self.parsed[0].symbol
        self.parsed[0].symbol = lambda i: dict(Method=dict(name='operation', descriptor='()I')) if i == 7 else original_symbol(i)
        target = self.parsed[3]
        target.name = 'Other'
        target.fields = [dict(name='value', descriptor='I', access=1)]
        target.symbol = lambda index: dict(Field=dict(owner='Other', name='value', descriptor='I'))
        target.methods[0]['body'] = bytes.fromhex('2ab40006ac')
        self.rows[1]['target'] = 10
        self.stops.add('boom_m40')

        def read(data):
            self.parsed[0].methods[0]['body'] = data
            self.roots[0]['code_sha256'] = DEMAND.sha256(data).hexdigest()
            return self.request()

        body = bytes.fromhex('2ab60007ac')
        requests, proof = read(body)
        self.assertEqual([r['method_id'] for r in requests], [40])
        self.assertEqual((proof[0]['caller_UID'], proof[0]['caller_PC'], proof[0]['receiver']), (10, 1, 3))
        for record, edits in [(self.rows[1], dict(target=41)), (site, dict(caller_methods=[])),
                              (target.methods[0], dict(body=bytes.fromhex('2ab60001ac'))),
                              (self.classes[3]['origin'], dict(loader='different'))]:
            with patch.dict(record, edits):
                self.assertNotIn(40, [r['method_id'] for r in read(body)[0]])
        self.assertNotIn(40, [r['method_id'] for r in read(bytes.fromhex('2bb60007ac'))[0]])

    def test_hash_comparison_site_is_bound_to_a_verified_source_method(self):
        label = 'boom_batch_call_0_7_182'
        descriptor = '(Ljava/lang/Object;)Z'
        raw, host = self.parsed[0], self.classes[0]
        member = dict(name='equals', descriptor=descriptor, owner='java/lang/Object')
        raw.symbol = lambda _: dict(Method=member)
        raw.methods[0]['body'] = bytes.fromhex('2a2bb60007ac')
        method = dict(class_id=0, source_sha256='Queue', code_sha256=DEMAND.sha256(raw.methods[0]['body']).hexdigest())
        self.selected['selected_methods']['10'] = method
        site = dict(self.site, label=label, caller_class=0, class_sha256='Queue', constant=7,
                    descriptor=descriptor, caller_methods=[10], opcode=182)
        self.selected['selected_dispatch_sites'][label] = site
        actual = DEMAND.comparison_site
        self.assertEqual(actual(self.selected, host, raw), {label: dict(caller=10, PC=2, name='equals')})
        for record, edits in [(member, dict(owner='Other')), (member, dict(name='compare')),
                              (site, dict(diagnostic=2)), (site, dict(caller_methods=[12]))]:
            with patch.dict(record, edits):
                self.assertFalse(actual(self.selected, host, raw))
        with patch.dict(method, code_sha256='stale'), self.assertRaisesRegex(ValueError, 'equality caller'):
            actual(self.selected, host, raw)

    def test_first_request_does_not_walk_unrelated_tables_or_allocations(self):
        def selected(sites):
            return DEMAND.receiver_requests(self.sources, self.selected, self.roots, self.rows, self.classes_by_id,
                                            lambda names: (set(), names & self.stops), [10], 16, set(), later=sites)

        self.assertEqual(selected({'other': dict(PC=11, name='operation')}), ([], []))
        rows, proof = selected({'invoke': dict(PC=24, name='operation')})
        self.assertEqual([r['method_id'] for r in rows], [11])
        self.assertEqual(proof[0]['caller_PC'], 24)
        with self.assertRaisesRegex(ValueError, 'receiver target descriptor'):
            selected({'invoke': dict(PC=24, name='wrong')})

    def test_receiver_and_inherited_target_from_real_allocation(self):
        requested, evidence = self.request()
        self.assertEqual([(r['method_id'], r['class_id']) for r in requested], [(11, 0), (30, 2)])
        self.assertEqual(evidence[0]['site'], 'invoke')
        self.assertIsNone(evidence[0]['allocation'])
        self.assertEqual(evidence[1]['allocation'], dict(caller=11, PC=0, constant=8))
        self.assertEqual(evidence[1]['receiver'], 1)
        self.assertEqual(len(self.table['rows']), 3)
        self.assertEqual(self.request(limit=0), ([], []))
        self.assertEqual([r['method_id'] for r in self.request(limit=1)[0]], [11])

    def test_previous_pack_only_reaches_related_receivers(self):
        rows, proof = self.request(carried=[40])
        self.assertEqual([r['method_id'] for r in rows], [11, 41, 30])
        self.assertEqual(proof[1]['retained'], 40)
        with patch.dict(self.rows[1], error=1):
            self.assertEqual(self.request(carried=[40]), self.request())
        self.rows.pop()
        self.assertEqual(self.request(carried=[40]), self.request())

    def test_no_pending_target_without_concrete_anchor(self):
        for change in (dict(receiver=1), dict(target=22), dict(error=7)):
            with patch.dict(self.rows[0], change):
                self.assertEqual(self.request(carried=[40]), ([], []))
        with patch.dict(self.selected, dispatch_rows_pruned=True):
            self.assertEqual(self.request(), ([], []))
        self.assertEqual(self.request(attempted=(10, 11)), ([], []))
        self.assertEqual(self.request(carried=[11]), ([], []))
        self.stops.clear()
        self.assertEqual(self.request(), ([], []))

    def test_isolate_loader_versions_and_transformed_classes(self):
        for key in (1, 2):
            for change in (dict(source_id='server/libraries/other.jar'), dict(loader='other'),
                           dict(transformed=True), dict(generated=True)):
                with patch.dict(self.classes[key]['origin'], change):
                    self.assertEqual([r['method_id'] for r in self.request()[0]], [11])
        self.classes_by_id.pop(1)
        self.assertEqual([r['method_id'] for r in self.request()[0]], [11])

    def test_skip_unrelated_and_special_methods(self):
        for change in (dict(access=0x20), dict(access=2), dict(access=8), dict(access=0x100),
                       dict(name='<init>'), dict(body=b'\0' * 65)):
            with patch.dict(self.parsed[0].methods[1], change):
                self.assertEqual(self.request(), ([], []))
        with patch.dict(self.table['rows'][0], error=1):
            self.assertEqual(self.request(), ([], []))
        with patch.dict(self.table, diagnostic=99):
            self.assertEqual(self.request(), ([], []))
        with patch.dict(self.site, caller_methods=[]):
            self.assertEqual(self.request(), ([], []))
        self.selected['selected_methods']['11'] = {}
        self.assertEqual(self.request(), ([], []))

    def test_reject_changed_dispatch_source_or_descriptor(self):
        with patch.dict(self.classes_by_id, {1: 'changed'}), self.assertRaisesRegex(ValueError, 'class source'):
            self.request()
        with patch.dict(self.site, resolved_method=50), self.assertRaisesRegex(ValueError, 'receiver dispatch'):
            self.request()
        with patch.dict(self.site, descriptor='()V'), self.assertRaisesRegex(ValueError, 'target descriptor'):
            self.request()
        with patch.dict(self.roots[0], code_sha256='other'), self.assertRaisesRegex(ValueError, 'allocation caller'):
            self.request()


class ReceiverContinuation(unittest.TestCase):
    def run_batch(self, first, second=None):
        path = Path('out')
        with patch.object(DEMAND, 'compile_methods', side_effect=[first, second]) as compiler, \
                patch.object(DEMAND.B, 'write', return_value='trial') as saved:
            actual = DEMAND.compile_observed(path, 'parent', ['stop'], F.Sources, {}, {}, ordinary='asm',
                                             retained='prior', receipt='event')
        for call in compiler.call_args_list:
            self.assertEqual(call.args[1:3], ('parent', ['stop']))
            self.assertEqual(call.kwargs['receipt'], 'event')
            self.assertEqual(call.kwargs['retained'], 'prior')
        return actual, compiler.call_args_list, saved

    def test_replay_only_observed_group_if_siblings_are_open(self):
        for exp in (None, dict(reason='no_new_methods'), dict(ordinary_symbols=dict(deferred='unsupported'))):
            first = dict(dispatch_prefetch=dict(receivers=[{}]), expansion=exp)
            actual, calls, saved = self.run_batch(first, dict(status='ready'))
            self.assertEqual(actual, dict(status='ready', deferred_receivers='trial'))
            self.assertEqual([c.kwargs['receivers'] for c in calls], [True, False])
            self.assertEqual([c.args[0] for c in calls], [Path('out'), Path('out/observed')])
            saved.assert_called_once_with(Path('out/receiver-attempt.json'), first)

    def test_no_retry_for_verified_group_disk_shortfall_or_existing_method_path(self):
        for first in (dict(expansion=None), dict(dispatch_prefetch=dict(requests=[{}])),
                      dict(dispatch_prefetch=dict(receivers=[{}]), expansion=dict(ordinary_symbols=dict(path='ok'))),
                      dict(dispatch_prefetch=dict(receivers=[{}]), expansion=dict(reason='disk_space'))):
            actual, calls, saved = self.run_batch(first)
            self.assertIs(actual, first)
            self.assertEqual(len(calls), 1)
            saved.assert_not_called()

    def test_retained_batch_accepts_a_complete_class_storage_projection(self):
        first = dict(dispatch_prefetch=dict(receivers=[{}]), expansion=dict(classes={'storage': 'pending'}))
        with patch.object(DEMAND.B, '_load', return_value=SimpleNamespace(class_batch=lambda e: True)):
            actual, calls, saved = self.run_batch(first)
        self.assertEqual(actual, first)
        self.assertEqual(len(calls), 1)
        saved.assert_not_called()

    def test_first_batch_may_install_verified_original_class_storage(self):
        first = dict(dispatch_prefetch=dict(receivers=[{}]), expansion=dict(classes={'storage': 'pending'}))
        for supported in (False, True):
            cumulative = SimpleNamespace(class_batch=lambda exp: supported)
            with patch.object(DEMAND.B, '_load', return_value=cumulative), \
                    patch.object(DEMAND.B, 'write', return_value='trial'), \
                    patch.object(DEMAND, 'compile_methods', side_effect=[first, {}]) as replay:
                result = DEMAND.compile_observed(Path('out'), 'parent', ['stop'], F.Sources, {}, {},
                                                 ordinary='asm', receipt='event')
                self.assertEqual(result, first if supported else dict(deferred_receivers='trial'))
                self.assertEqual(replay.call_count, 1 if supported else 2)

    def test_invalid_input_is_never_silently_retried(self):
        with self.assertRaisesRegex(ValueError, 'wrong proof'):
            self.run_batch(ValueError('wrong proof'))


class MethodDemand(unittest.TestCase):
    def setUp(self):
        self.graph = {k: dict(method_id=k, requires=v) for k, v in [(3, [4, 5]), (4, [6, 3]), (5, [4, 6])]}

    def test_cycle_and_duplicate_requirements(self):
        self.assertEqual(DEMAND.closure(self.graph, 3, 10), ([3, 4, 5], [6]))

    def test_expansion_cap_preserves_boundary(self):
        self.assertEqual(DEMAND.closure(self.graph, 3, 2), ([3, 4], [5, 6]))

    def test_unrelated_and_malformed_graphs_rejected(self):
        with self.assertRaises(ValueError):
            DEMAND.closure(self.graph, 6, 2)
        self.graph[4]['requires'] = [False]
        with self.assertRaises(ValueError):
            DEMAND.closure(self.graph, 3, 10)


class DemandAdapters(unittest.TestCase):
    def setUp(self):
        self.methods = [dict(UID=2, Class=0, declared_slot=0, name='run', descriptor='()V',
                             Class_SHA256='cls', Code_SHA256='code', assembly_SHA256='asm')]
        self.classes = [dict(id=0, method_ids=[2], origin=dict(sha256='cls'))]
        self.units = [dict(UID=2, complete_COFF_equal=True, assembly=dict(digest=dict(sha256='asm')),
                           imports=['boom_batch_call_0_4_182', 'boom_batch_call_0_9_186'])]
        self.selection = dict(selected_methods={})

    def test_provisional_callers_do_not_modify_installed_selection(self):
        result = ADAPTERS.include_callers(self.selection, self.methods, self.units, self.classes)
        self.assertEqual(result['selected_methods']['2']['code_sha256'], 'code')
        self.assertEqual(self.selection, {'selected_methods': {}})
        with self.assertRaises(ValueError):
            ADAPTERS.include_callers(result, self.methods, self.units, self.classes)

    def test_changed_class_or_unpaired_object(self):
        for key, value in [('Class_SHA256', 'other'), ('assembly_SHA256', 'other'), ('UID', 3)]:
            with self.assertRaises(ValueError):
                ADAPTERS.include_callers(self.selection, [dict(self.methods[0], **{key: value})],
                                         self.units, self.classes)
        self.units[0]['complete_COFF_equal'] = False
        with self.assertRaises(ValueError):
            ADAPTERS.include_callers(self.selection, self.methods, self.units, self.classes)

    def test_dynamic_call_keeps_its_positions(self):
        names = self.units[0]['imports']
        rows = {name: dict(callers={2}, identity=dict(opcode=int(name[-3:]))) for name in names}
        pcs = [dict(label=names[1], caller=2, PC=pc) for pc in (3, 9)]
        with patch.object(ADAPTERS.A, 'requests', return_value=(rows, pcs)):
            active, pending = ADAPTERS.candidates(self.methods, self.units, names + ['boom_m3'])
            self.assertEqual(active, names[:1])
            self.assertEqual(pending, [dict(label=names[1], identity=dict(opcode=186), callers=[2], positions=pcs)])
            rows[names[1]]['callers'].add(3)
            with self.assertRaises(ValueError):
                ADAPTERS.candidates(self.methods, self.units, names)

    def test_concat_requires_matching_original_bootstrap_and_callers(self):
        label = self.units[0]['imports'][1]
        identity = dict(opcode=186, caller_class=0, constant=9)
        rows = {label: dict(callers={2}, identity=identity)}
        pcs = [dict(label=label, caller=2, PC=pc) for pc in (3, 9)]
        api = ADAPTERS.A.CONCAT.V
        bootstrap = dict(owner=api.OWNER, name='makeConcat', descriptor=api.BOOTSTRAPS['makeConcat'],
                         reference_kind=6, interface=False)
        site = dict(class_id=0, constant=9, bootstrap=bootstrap, string_concat=True, positions=pcs)
        with patch.object(ADAPTERS.A, 'requests', return_value=(rows, pcs)):
            def collect(proof):
                return ADAPTERS.candidates(self.methods, self.units, [label], {label: proof})

            self.assertEqual(collect(site), ([label], []))
            for change in (dict(constant=8), dict(class_id=1), dict(positions=pcs[:1]),
                           dict(bootstrap=dict(bootstrap, owner='other')),
                           dict(bootstrap=dict(bootstrap, descriptor='other'))):
                with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'Different original concat'):
                    collect(dict(site, **change))
            active, pending = collect(dict(site, string_concat=False))
            self.assertFalse(active)
            self.assertEqual(pending[0]['positions'], pcs)

    def test_array_receiver_needs_separate_extension(self):
        plan = dict(additions=dict(selected_dispatch_sites={'site': {}},
                                   selected_dispatch_tables={'8': dict(array_target=0)}))
        self.assertEqual(ADAPTERS.receiver_data(None, {}, plan, None, None),
                         dict(deferred='array_receiver_extension'))
        plan = dict(additions={}, dispatch_data=None, retained_tables=[])
        self.assertIsNone(ADAPTERS.receiver_data(None, {}, plan, None, None))

    def test_receiver_constraints_keep_both_types(self):
        site = dict(label='call', dispatch=dict(symbolic_owner=4, receiver_constraint=6))
        name = 'boom_batch_vconstraints_call'
        data = f'.const\nALIGN 8\nPUBLIC {name}\n{name} QWORD OFFSET boom_t4,OFFSET boom_t6\n'
        plan = dict(additions=dict(selected_dispatch_sites={'call': site}),
                    dispatch_data=dict(assembly=data, exports=[name]))
        result = ADAPTERS.constraints(plan)
        self.assertEqual(result['imports'], ['boom_t4', 'boom_t6'])
        self.assertEqual(result['exports'], [name])
        for changed in (data + data, data.replace('boom_t6', 'boom_t4')):
            plan['dispatch_data']['assembly'] = changed
            with self.assertRaises(ValueError):
                ADAPTERS.constraints(plan)

    def test_target_limit_preserves_other_methods_and_stops(self):
        closure = dict(absent_imports=['boom_class9', 'boom_m13', 'boom_s2_0', 'boom_m2'],
                       diagnostic_imports=['boom_m9'])
        self.assertEqual(DEMAND.frontier(closure, set(), 2), ([2, 9], [13]))
        self.assertEqual(DEMAND.frontier(closure, {2, 13}, 2), ([9], []))
        self.assertEqual(DEMAND.frontier(closure, set(), 0), ([], [2, 9, 13]))
        for name in ('boom_m09', 'boom_m2'):
            with self.assertRaises(ValueError):
                DEMAND.frontier(dict(closure, diagnostic_imports=[name]), set(), 2)

    def test_only_methods_need_no_dispatch_data(self):
        pairs = dict(units=self.units, absent_imports=['boom_m1'], diagnostic_imports=['boom_m4'],
                     complete_COFF_equal=True, diagnostic_replacements_required=['boom_m2'],
                     all_imports_resolved=False)
        result = ADAPTERS.prepare(None, None, None, None, self.methods, pairs, None, None)
        self.assertEqual(result['status'], 'no_dispatch')
        self.assertEqual(result['closure']['retire'], ['boom_m2'])
        self.assertEqual(DEMAND.frontier(result['closure'], set(), 4), ([1, 4], []))
        self.assertFalse(result['linked'] or result['executed'])

    def test_loop_stops_before_running_out_of_disk(self):
        closure = dict(absent_imports=['boom_m3'], diagnostic_imports=[])
        module = SimpleNamespace(context=lambda *args: (None, None, None), F=SimpleNamespace(LAMBDA=None),
                                 prepare=lambda *args: dict(closure=closure), discover=lambda *args: dict(requests=[]))
        with tempfile.TemporaryDirectory() as scratch, patch.object(DEMAND.B, '_load', return_value=module), \
                patch.object(DEMAND.shutil, 'disk_usage', return_value=SimpleNamespace(free=1)), \
                patch.object(DEMAND, 'emit') as compiler:
            result = DEMAND.extend(Path(scratch), None, None, None, None, None, None,
                                   dict(original_methods=self.methods), dict(units=self.units, available_imports=[]))
            compiler.assert_not_called()
            self.assertEqual(result['reason'], 'disk_space')
            self.assertEqual(result['boundary'], [3])
            receipt = DEMAND.read(result['adapters'])
            self.assertEqual(DEMAND.read(receipt['implicit']), dict(requests=[]))
            self.assertEqual(receipt, dict(closure=closure, implicit=receipt['implicit']))

    def test_unsupported_inputs_remain_in_closure(self):
        closure = dict(absent_imports=['boom_m7'], diagnostic_imports=['boom_m3'])
        module = SimpleNamespace(context=lambda *args: (None, None, None), F=SimpleNamespace(LAMBDA=None),
                                 prepare=lambda *args: dict(closure=closure), discover=lambda *args: dict(requests=[]))
        with tempfile.TemporaryDirectory() as scratch, patch.object(DEMAND.B, '_load', return_value=module), \
                patch.object(DEMAND.shutil, 'disk_usage', return_value=SimpleNamespace(free=2 << 30)), \
                patch.object(DEMAND, 'request_rows', return_value=([], {3: 'outside_server_inputs'}, {})), \
                patch.object(DEMAND, 'emit') as compiler:
            result = DEMAND.extend(Path(scratch), None, None, None, None, None, None,
                                   dict(original_methods=self.methods), dict(units=self.units, available_imports=[]), budget=1)
            compiler.assert_not_called()
            self.assertEqual(result['reason'], 'no_emission')
            self.assertEqual(result['closure'], closure)
            self.assertEqual(result['boundary'], [7])
            self.assertEqual(DEMAND.read(result['batches'][0])['skipped'], {'3': 'outside_server_inputs'})

    def test_unrelated_inputs_never_read(self):
        sources = SimpleNamespace(classes=[
            dict(method_ids=[k], origin=dict(source_id=source))
            for k, source in enumerate(['jdk:java.base', 'other.jar', 'server/libraries/dependency.jar'])])
        rows, skipped, paths = DEMAND.request_rows(sources, [0, 1, 2])
        self.assertEqual((rows, set(skipped), paths), ([], {0, 1, 2}, {}))
        with self.assertRaises(ValueError):
            DEMAND.request_rows(sources, [3], include_libraries=True)


class LibraryDemandRoots(unittest.TestCase):
    def setUp(self):
        self.archive = 'server/libraries/example/library.jar'
        blob = b'fixture'
        origin = dict(source_id=self.archive, sha256=DEMAND.sha256(blob).hexdigest())
        self.cls = dict(id=0, method_ids=[31], origin=origin, name='example/T', access=1)
        self.sources = SimpleNamespace(classes=[self.cls], files=SimpleNamespace(read=lambda cls: blob),
                                       archive_records={self.archive: 'locked-jar'})
        self.member = dict(access=1, name='size', descriptor='()I')
        self.raw = SimpleNamespace(name='example/T', access=1, methods=[self.member],
                                   code=lambda method: dict(bytes=b'\x03\xac'))

    def test_library_root_must_match_the_class_and_pinned_archive(self):
        with patch.object(DEMAND.B.REPLAY.RAW, 'Source', return_value=self.raw):
            rows, skipped, archives = DEMAND.root_rows(self.sources, [31], 0, Path('root'), external=True)
            self.assertEqual((rows[0]['method_id'], rows[0]['class_id'], skipped), (31, 0, {}))
            self.assertEqual(rows[0]['code_sha256'], DEMAND.sha256(b'\x03\xac').hexdigest())
            self.assertEqual(archives, {self.archive: 'locked-jar'})
            self.sources.archive_records.clear()
            with self.assertRaisesRegex(ValueError, 'Missing pinned server input'):
                DEMAND.root_rows(self.sources, [31], 0, Path('root'), external=True)

    def test_reject_unrelated_owner_and_multiple_roots(self):
        for wanted, cid in (([33], 0), ([31], -1), ([31], 1), ([31, 33], 0)):
            with self.subTest(wanted=wanted, cid=cid), self.assertRaises(ValueError):
                DEMAND.root_rows(self.sources, wanted, cid, Path('root'), external=True)

    def test_external_request_cannot_bypass_original_server_inventory(self):
        for update in (dict(source_id=DEMAND.B.SERVER), dict(source_id='other.jar'),
                       dict(transformed=True), dict(generated=True)):
            with patch.dict(self.cls['origin'], update), patch.object(self.sources.files, 'read') as read:
                rows, reasons, archives = DEMAND.root_rows(self.sources, [31], 0, Path('root'), external=True)
                read.assert_not_called()
                self.assertEqual((rows, list(reasons), archives), ([], [31], {}))

    def test_native_or_abstract_root_keeps_a_diagnostic(self):
        self.raw.code = lambda method: None
        for flag in (0x100, 0x400):
            with patch.dict(self.member, access=flag), patch.object(DEMAND.B.REPLAY.RAW, 'Source', return_value=self.raw):
                rows, skipped, _ = DEMAND.root_rows(self.sources, [31], 0, Path('root'), external=True)
                self.assertEqual((rows, skipped), ([], {31: 'no_Java_Code'}))

    def test_jdk_class_uses_the_existing_pinned_system_stager(self):
        with patch.dict(self.cls['origin'], source_id='jdk:java.base', jar_entry='java.base/example/T.class'), \
                patch.object(DEMAND.B.REPLAY.RAW, 'Source', return_value=self.raw), \
                patch.object(DEMAND, 'stage_system_class', return_value='staged') as stage:
            self.sources.catalog = {}
            rows, skipped, archives = DEMAND.root_rows(self.sources, [31], 0, Path('root'), external=True)
            stage.assert_called_once_with(Path('root'), self.cls, self.sources.catalog, b'fixture')
            self.assertEqual((rows[0]['method_id'], skipped, archives), (31, {}, {'java.base/example/T.class': 'staged'}))


class ImplicitTargets(unittest.TestCase):
    def test_duplicate_targets_require_identical_original_source(self):
        row = dict(method_id=2, class_sha256='source', code_sha256='code')
        self.assertEqual(IMPLICIT.combined([row], [row.copy()], {}), [row])
        with self.assertRaises(ValueError):
            IMPLICIT.combined([row], [dict(row, code_sha256='other')], {})
        with self.assertRaises(ValueError):
            IMPLICIT.combined([row], [], {2: row})

    def test_symbol_and_implicit_targets_are_scheduled_once(self):
        closure = dict(absent_imports=['boom_class8', 'boom_m6'], diagnostic_imports=['boom_m9'])
        self.assertEqual(DEMAND.frontier(closure, {3}, 2, [3, 6, 7, 10]), ([6, 7], [9, 10]))
        self.assertEqual(closure['diagnostic_imports'], ['boom_m9'])

    def test_shared_factory_only_requests_missing_callers_of_same_constant(self):
        cls = dict(method_ids=[1, 2, 3, 4])
        raw = SimpleNamespace(code=lambda value: dict(bytes=value), methods=[7, 7, 7, 8])
        sources = SimpleNamespace(classes=[cls], raw=lambda host: raw)
        method = lambda source, host, slot, old: (dict(UID=slot + 1, already_selected_Code=False), None,
                                                 raw.code(raw.methods[slot]))
        ir = SimpleNamespace(stream=lambda value: [dict(opcode=186, operand=dict(Constant=value))] * 2)
        entry = SimpleNamespace(D=SimpleNamespace(CODE=SimpleNamespace(IR=ir, _method=method)),
                                _requests=lambda records: [row['UID'] for row in records])
        sites = {'boom_batch_call_0_7_186': dict(class_id=0, constant=7, target=15)}
        self.assertEqual(IMPLICIT.shared_callers(entry, sources, {'1': {}}, {2}, sites), [3])
        sites['boom_batch_call_0_7_186']['constant'] = 8
        with self.assertRaisesRegex(ValueError, 'coordinate'):
            IMPLICIT.shared_callers(entry, sources, {}, {}, sites)

    def test_implicit_targets_need_no_method_import(self):
        closure = dict(absent_imports=['boom_class8'], diagnostic_imports=[])
        row = dict(method_id=4, class_id=8, name='<clinit>', code_sha256='code')
        module = SimpleNamespace(context=lambda *args: (None, None, None), F=SimpleNamespace(LAMBDA=None),
                                 prepare=lambda *args: dict(closure=closure),
                                 discover=lambda *args: dict(requests=[row]))
        with tempfile.TemporaryDirectory() as scratch, patch.object(DEMAND.B, '_load', return_value=module), \
                patch.object(DEMAND.shutil, 'disk_usage', return_value=SimpleNamespace(free=2 << 30)), \
                patch.object(DEMAND, 'request_rows', return_value=([dict(row, code_sha256='other')], {}, {})), \
                patch.object(DEMAND, 'emit') as compiler:
            with self.assertRaisesRegex(ValueError, 'implicit method source'):
                DEMAND.extend(Path(scratch), None, None, None, None, None, None,
                              dict(original_methods=[dict(UID=5)]), dict(units=[], available_imports=[]))
            compiler.assert_not_called()


class OrdinaryMethodReplay(unittest.TestCase):
    module = P.B._load('boom-aot-ordinary-replay')

    def setUp(self):
        self.old = dict(groups=['first'], key='old', methods=2, **P.B.FLAGS)
        self.delta = dict(groups=['second'], key='current', methods=1, **P.B.FLAGS)
        self.closure = dict(retire=['boom_m5', 'boom_m8'], absent_imports=[], diagnostic_imports=[])
        self.expansion = dict(adapters='dispatch', methods=3, closure=self.closure)
        self.dispatch = dict(closure=self.closure, receiver_pruning=False)
        self.words = [77, 1, 3, 8, 0, 0]
        self.fields = dict(main=77, first_process=77, distinct=False, context={'PC': 0})
        self.evidence = dict(verified=True, natural_termination=True, timed_out=False, process_exit=86,
                             Main_stages=[1, 1, 0], original_Context={'PC': 0}, main_source_row=77,
                             first_diagnostic_row=77, actual_build='latest')
        self.refs = dict(dispatch=self.dispatch, physical=self.evidence, latest=dict(verified=True),
                         first=dict(units=[dict(UID=5), dict(UID=7)]), second=dict(units=[dict(UID=8)]),
                         state=self.delta)
        reader = patch.object(self.module, 'read', side_effect=self.refs.__getitem__)
        reader.start()
        self.addCleanup(reader.stop)

    def test_merge_preserves_prior_groups_without_changing_cache(self):
        result = self.module.merge(self.old, self.delta, {5, 7}, {8}, self.expansion, 8)
        self.assertEqual(result, dict(key='old', groups=['first', 'second'], methods=3, **P.B.FLAGS))
        self.assertEqual((self.old['groups'], self.delta['groups']), (['first'], ['second']))

    def test_overlapping_unrelated_or_unverified_methods_cannot_merge(self):
        for prior, added, uid in (({5, 8}, {8}, 8), ({5}, {8}, 8), ({5, 7}, {9}, 8)):
            with self.assertRaises(ValueError):
                self.module.merge(self.old, self.delta, prior, added, self.expansion, uid)
        for entry, changes in ((self.expansion, dict(methods=2)), (self.closure, dict(retire=['boom_m5'])),
                               (self.closure, dict(retire=['boom_m8', 'boom_m9'])),
                               (self.closure, dict(retire=['boom_m8', 'boom_m8'])),
                               (self.dispatch, dict(receiver_pruning=True)), (self.dispatch, dict(closure={}))):
            with patch.dict(entry, changes), self.assertRaises(ValueError):
                self.module.merge(self.old, self.delta, {5, 7}, {8}, self.expansion, 8)

    def test_match_both_observations_and_actual_program(self):
        check = self.module.isolated_stop
        check('physical', self.refs['latest'], self.fields, self.words)
        for entry, edits in ((self.fields, dict(distinct=True)), (self.fields, dict(main=78)),
                             (self.evidence, dict(first_diagnostic_row=78)), (self.evidence, dict(process_exit=0)),
                             (self.evidence, dict(timed_out=True)), (self.evidence, dict(Main_stages=[1, 1, 1])),
                             (self.evidence, dict(actual_build='first'))):
            with patch.dict(entry, edits), self.assertRaises(ValueError):
                check('physical', self.refs['latest'], self.fields, self.words)
        for words in ([], [77, True, 3, 8, 0, 0], [77, 3, 3, 8, 0, 186], [77, 1, 3, 8, 2, 0]):
            self.assertRaises(ValueError, check, 'physical', self.refs['latest'], self.fields, words)

    def test_delta_starts_at_observed_method_in_correct_generation(self):
        args = ({}, {}, self.words, dict(inputs=[], inventory={}), 'state')
        with patch.object(self.module.C, 'identity', return_value='current'):
            self.assertEqual(self.module.checkpoint(*args), (self.delta, {8}))
            for changes in (dict(key='other'), dict(methods=2), dict(groups=['first']), dict(linked=True)):
                with patch.dict(self.delta, changes), self.assertRaises(ValueError):
                    self.module.checkpoint(*args)
            with patch.dict(self.delta, groups=['first', 'second'], methods=3), self.assertRaises(ValueError):
                self.module.checkpoint(*args)

    def test_separate_cache_identity_for_ordinary_program(self):
        ref = dict(digest={'sha256': 'x'})
        build = dict(EXE=ref, runtime=ref, current_link_map=ref)
        args = (self.words, dict(object=ref), [ref], ref)
        a = CACHE.identity(dict(build, ordinary_audit=ref), *args)
        b = CACHE.identity(dict(build, demand_audit=ref), *args)
        self.assertNotEqual(a, b)
        self.assertRaises(ValueError, CACHE.identity, dict(build, ordinary_audit=ref, demand_audit=ref), *args)

    def test_registered_directories_cannot_use_another_stop_or_another_group(self):
        self.refs['latest'].update(ordinary_audit='audit', previous_build='common')
        self.refs['audit'] = dict(feedback='prior')
        case = dict(status='method_dependencies_paired', inputs=[], inventory='inventory',
                    observation='original', diagnostic={}, words=[42, 1, 1, 5, 0, 0], method=5,
                    bank='first-bank', previous_feedback='first-feedback', checkpoint='first-state', **P.B.FLAGS)
        history = dict(observation='physical', previous='prior', delta='state', prior='first-state', words=self.words)
        batch = dict(case, checkpoint='combined-state', expansion=self.expansion, continuation=history)
        state = dict(key='old', methods=3, groups=['first', 'second'], **P.B.FLAGS)
        stage = dict(batch, ordinary_directories='directories')
        self.refs.update({'prior': case, 'combined-state': state, 'batch': batch, 'stage': stage})
        payload = dict(status='ordinary_methods_paired', registered='stage', combined='batch', diagnostic=self.fields,
                       observation='physical', words=self.words, method=8, bank='bank', inputs=[], inventory='inventory',
                       checkpoint='state', previous_feedback='prior', expansion=self.expansion, **P.B.FLAGS)
        retained = dict(bank=dict(object='bank'), methods={5, 7})
        with patch.object(self.module, 'source', return_value=(case, self.old, retained, {}, {}, {}, '')), \
                patch.object(self.module.C, 'identity', return_value='current'):
            self.assertEqual(self.module.confirm('latest', payload), 'common')
            for record, edits in ((payload, dict(method=5)), (payload, dict(bank='first-bank')),
                                  (payload, dict(previous_feedback='other')), (history, dict(observation='original')),
                                  (history, dict(delta='first-state')), (history, dict(prior='other')),
                                  (stage, dict(observation='physical')), (stage, dict(linked=True)),
                                  (state, dict(groups=['second', 'first'])), (state, dict(methods=1))):
                with patch.dict(record, edits), self.assertRaises(ValueError):
                    self.module.confirm('latest', payload)

    def test_relaunch_uses_common_parent_only_after_verifying_current_receipt(self):
        wrapper = dict(status='ordinary_methods_paired', registered='registered')
        paired = dict(status='method_dependencies_paired', ordinary_directories=dict(path='directories'))
        records = dict(outer=wrapper, registered=paired)
        with patch.object(A.R, 'load', side_effect=records.__getitem__), patch.object(A.PE.B, '_load') as modules:
            modules.return_value.confirm.return_value = 'previous'
            self.assertEqual(A.follow_up('actual', Path('run'), 'outer'), modules.return_value.link.return_value)
            modules.return_value.confirm.assert_called_once_with('actual', wrapper)
            modules.return_value.link.assert_called_once_with('previous', 'registered', Path('run/ordinary-image'))
            modules.return_value.link.reset_mock()
            modules.return_value.confirm.side_effect = ValueError('unrelated')
            self.assertRaises(ValueError, A.follow_up, 'actual', Path('run'), 'outer')
            modules.return_value.link.assert_not_called()


class MethodCheckpoint(unittest.TestCase):
    def setUp(self):
        root = CACHE.B.PAIR.ROOT
        if root.is_dir():
            folder = tempfile.TemporaryDirectory(dir=root)
            self.path = Path(folder.name)
            directory = CACHE.directory
            redirect = patch.object(CACHE, 'directory', side_effect=lambda key: self.path / directory(key).name)
        else:
            folder = tempfile.TemporaryDirectory()
            self.path = Path(folder.name).resolve() / '.boom'
            self.path.mkdir()
            redirect = patch.object(CACHE.B.PAIR, 'ROOT', self.path)
        self.addCleanup(folder.cleanup)
        redirect.start()
        self.addCleanup(redirect.stop)
        self.rows = [{'method_id': 1}]
        request = CACHE.B.write(self.path / 'requests.json', self.rows)
        self.key = dict(program='test')
        self.first = dict(units=[dict(UID=1)], artifacts=[request])
        self.second = dict(units=[dict(UID=2)], artifacts=[])
        self.results = (dict(failed_methods=[]), {})

    def test_identity_binds_stop_runtime_and_compiler(self):
        inputs = [dict(digest={'sha256': n}) for n in 'abcdefgh']
        build = dict(zip(('EXE', 'runtime', 'current_link_map', 'callback_audit'), inputs))
        change = dict(object=inputs[4])

        def key(stop=4, tools=inputs):
            return CACHE.directory(CACHE.identity(build, [stop], change, tools, inputs[5]))

        expected = key()
        self.assertNotEqual(expected, key(stop=5))
        self.assertNotEqual(expected, key(tools=inputs[:-1]))
        build['runtime'] = inputs[6]
        self.assertNotEqual(expected, key())

    def test_callback_and_installed_batches_have_distinct_identities(self):
        ref = dict(digest=dict(sha256='same'))
        base = dict(EXE=ref, runtime=ref, current_link_map=ref)
        args = ([8], dict(object=ref), [ref], ref)
        first = CACHE.identity(dict(base, callback_audit=ref), *args)
        second = CACHE.identity(dict(base, demand_audit=ref), *args)
        self.assertNotEqual(CACHE.directory(first), CACHE.directory(second))
        self.assertEqual(second['demand'], ref['digest'])
        for build in (base, dict(base, callback_audit=ref, demand_audit=ref)):
            with self.assertRaisesRegex(ValueError, 'Ambiguous replay generation'):
                CACHE.identity(build, *args)

    def test_growth_reuses_groups_and_keeps_the_largest_valid_checkpoint(self):
        a = CACHE.store(self.key, [self.first])
        b = CACHE.store(self.key, [self.first, self.second])
        self.assertEqual(CACHE.read(a)['groups'][0], CACHE.read(b)['groups'][0])
        self.assertEqual(len(list(CACHE.directory(self.key).glob('group-*.json'))), 2)
        with patch.object(CACHE, 'restore', return_value=self.results):
            self.assertEqual(CACHE.resume(self.key, None, [], {}, self.rows)[0], b)
            self.assertIsNone(CACHE.resume(self.key, None, [], {}, [{'method_id': 5}]))
            self.assertIsNone(CACHE.resume(dict(program='other'), None, [], {}, self.rows))

    def test_changed_group_falls_back_to_the_previous_checkpoint(self):
        a = CACHE.store(self.key, [self.first])
        b = CACHE.store(self.key, [self.first, self.second])
        Path(CACHE.read(b)['groups'][1]['path']).write_bytes(b'{}')
        with patch.object(CACHE, 'restore', return_value=self.results):
            self.assertEqual(CACHE.resume(self.key, None, [], {}, self.rows)[0], a)
        with patch.object(CACHE, 'restore', side_effect=ValueError('changed COFF')):
            self.assertIsNone(CACHE.resume(self.key, None, [], {}, self.rows))

    def test_broken_group_and_checkpoint_can_be_rebuilt_without_overwriting(self):
        state = CACHE.store(self.key, [self.first])
        old = Path(CACHE.read(state)['groups'][0]['path'])
        old.write_bytes(b'broken')
        repaired = CACHE.store(self.key, [self.first])
        self.assertNotEqual(repaired, state)
        self.assertEqual(old.read_bytes(), b'broken')
        Path(repaired['path']).write_bytes(b'')
        newest = CACHE.store(self.key, [self.first])
        self.assertNotEqual(newest, repaired)
        self.assertEqual(newest, CACHE.store(self.key, [self.first]))
        with patch.object(CACHE, 'restore', return_value=self.results):
            self.assertEqual(CACHE.resume(self.key, None, [], {}, self.rows)[0], newest)

    def test_metadata_reuse_rechecks_object_and_recomputes_symbol_delta(self):
        ml = CACHE.B.write(self.path / 'tool', 'ml')
        previous = CACHE.B.write(self.path / 'owner', 'first')
        obj = CACHE.B.write(self.path / 'new', 'second')
        data = b'assembly'
        digest = CACHE.sha256(data).hexdigest()
        pair = dict(assembler_sha256=ml['digest']['sha256'], projected_sha256=digest,
                    object_bytes=obj['digest']['size'], source_bytes=len(data),
                    normalized_sha256='normalized', paired_sha256='normalized',
                    object_sha256=[obj['digest']['sha256'], 'other'])
        unit = dict(role='data', object=obj, previous=previous, projected_sha256=digest, streamed_pair=pair,
                    logs=[], complete_COFF_equal=True, add_exports=['added'], add_imports=['ref'], removed_imports=[])
        ref = CACHE.remember(ml, unit)
        key = CACHE.object_key(ml, 'data', digest, len(data), previous)
        with patch.object(CACHE.B.PAIR, '_normalized', return_value='normalized'), \
                patch.object(CACHE.B.COFF, 'link_symbols', side_effect=[({'old'}, set()), ({'old', 'added'}, {'ref'}),
                                                                       ({'old'}, set()), ({'old'}, set())]):
            result = CACHE.streamed(None, None, ml, 'data', data, previous, reserve_bytes=0)
            self.assertEqual(result, dict(unit, reused_from=ref))
            with self.assertRaisesRegex(ValueError, 'symbol changes'):
                CACHE.verify_unit(key, previous, unit)
        Path(obj['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            CACHE.verify_unit(key, previous, unit)

    def test_metadata_identity_separates_source_tool_role_and_physical_owner(self):
        a, b = dict(digest='a'), dict(digest='b')
        expected = CACHE.object_key(a, 'r', 's', 1, a)
        for args in ((b, 'r', 's', 1, a), (a, 'q', 's', 1, a), (a, 'r', 't', 1, a),
                     (a, 'r', 's', 2, a), (a, 'r', 's', 1, b)):
            self.assertNotEqual(CACHE.object_key(*args), expected)

    def test_repeated_method_cannot_supply_an_object_twice(self):
        with self.assertRaises(ValueError):
            CACHE.store(self.key, [self.first, self.first])

    def test_staged_system_class_must_match_catalog_and_bytes(self):
        blob = b'example'
        origin = dict(source_id='jdk:java.base', binary_name='java.lang.Example',
                      jar_entry='java.base/java/lang/Example.class', sha256=DEMAND.sha256(blob).hexdigest())
        catalog = dict(mode='resolved_system_classes', classes={origin['binary_name']: origin.copy()})
        cls = dict(name='java/lang/Example', origin=origin)
        ref = DEMAND.stage_system_class(self.path, cls, catalog, blob)
        self.assertEqual(Path(ref['path']).read_bytes(), blob)
        self.assertEqual(DEMAND.stage_system_class(self.path, cls, catalog, blob), ref)
        with self.assertRaises(ValueError):
            DEMAND.stage_system_class(self.path, cls, catalog, blob + b'x')
        Path(ref['path']).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            DEMAND.stage_system_class(self.path, cls, catalog, blob)

    def test_malformed_catalog_path_rejected_before_staging(self):
        for name in ('../escape', 'java/./Example', 'java//Example', 'a:b', r'x\y'):
            unit = dict(source_id='jdk:java.base', binary_name=name.replace('/', '.'),
                        jar_entry='java.base/' + name + '.class', sha256=DEMAND.sha256(b'x').hexdigest())
            catalog = dict(mode='resolved_system_classes', classes={unit['binary_name']: unit})
            with self.assertRaises(ValueError):
                DEMAND.stage_system_class(self.path, dict(name=name, origin=unit), catalog, b'x')
        self.assertFalse((self.path / 'image').exists())


class CumulativeLaunch(unittest.TestCase):
    module = P.B._load('boom-aot-cumulative')
    label = 'boom_batch_call_18_5_186'

    def test_union_is_exact_and_leaves_each_installed_generation_intact(self):
        one = {'tables': {'7': 'a'}, 'procedures': {'body': 1}}
        two = {'tables': {'10': 'b'}, 'sites': {'20': 'site'}}
        merged = self.module.dispatch_union(one, two)
        self.assertEqual(merged['tables'], {'7': 'a', '10': 'b'})
        self.assertEqual(merged['sites'], two['sites'])
        self.assertEqual(merged['procedures'], one['procedures'])
        self.assertEqual(one['tables'], {'7': 'a'})
        with self.assertRaisesRegex(ValueError, 'Overlapping'):
            self.module.dispatch_union(one, one)

    def test_no_duplicate_diagnostic_in_separate_batches(self):
        earlier = [dict(removed_exports=['a', 'c'])]
        newest = [dict(removed_exports=['b'])]
        self.assertEqual(self.module.retired(earlier, newest), ['a', 'b', 'c'])
        with self.assertRaisesRegex(ValueError, 'Repeated physical'):
            self.module.retired(earlier, newest, earlier)

    def test_class_ids_survive_a_new_factory_with_an_earlier_host_id(self):
        factory = self.module.G
        sources = SimpleNamespace(summary=dict(class_literals=dict(index='mirrors')))
        original = dict(binding_label='existing', host=dict(class_id=31), constant=9)
        additional = dict(binding_label='observed', host=dict(class_id=8), constant=6)
        records = [dict(contract=original, type_id=77, class_file='first'),
                   dict(contract=additional, type_id=78, class_file='second')]
        replay = dict(groups=[dict(records=[r], mirror_index='mirrors', capacities='capacity') for r in records],
                      observed=dict(observed=[11, 3, 8, 5, 6, 186]))
        checked = [dict(binding=k) for k in ('observed', 'existing')]
        proof = dict(contracts=[additional, original], selected_callers=checked, original_targets=checked)
        with patch.object(factory.CAP.PROFILE, 'preflight', return_value=proof), \
                patch.object(factory, 'mirrors_for'), patch.object(factory, 'checked'), \
                patch.object(factory, 'assemble') as assemble:
            context = (None, None, {}, {}, {})
            factory.regroup('out', sources, context, {}, [(31, 9)], 'ml', replay)
            self.assertEqual(assemble.call_args.args[-2], checked[::-1])
            self.assertEqual(assemble.call_args.args[-1],
                             [dict(binding='existing', type_id=77), dict(binding='observed', type_id=78)])
            with self.assertRaisesRegex(ValueError, 'Different retained'):
                factory.regroup('out', sources, context, {}, [], 'ml', replay)
            proof['contracts'][0] = dict(additional, constant=8)
            with self.assertRaisesRegex(ValueError, 'Changed retained'):
                factory.regroup('out', sources, context, {}, [(31, 9)], 'ml', replay)

    def test_no_link_or_write_when_space_is_below_reserve(self):
        with patch.object(self.module.shutil, 'disk_usage', return_value=SimpleNamespace(free=0)), \
                patch.object(self.module, 'inputs') as load, patch.object(Path, 'mkdir') as mkdir:
            result = self.module.prepare(Path('cumulative'), 'receipt', 'symbols')
            self.assertEqual(result['deferred'], 'disk_space')
            self.assertGreater(result['required_bytes'], self.module.P.RESERVE)
            load.assert_not_called()
            mkdir.assert_not_called()

    def test_deferred_registration_cannot_relaunch(self):
        data = dict(result=dict(status='factory_symbols_paired', cumulative=dict(deferred='disk_space')))
        with patch.object(A.R, 'load', side_effect=data.__getitem__), patch.object(P.B, '_load') as load:
            self.assertIsNone(A.follow_up('new', Path('entry'), 'result'))
            load.assert_not_called()

    def test_only_an_actual_caller_may_own_the_retired_factory(self):
        link = self.module.P
        plan = dict(binding_label=self.label, host=dict(class_id=18), constant=5,
                    source_instruction=dict(method=81), source_instructions=[dict(method=81), dict(method=82)])
        group = dict(records=[dict(contract=plan)])
        words = [12, 3, 18, 82, 5, 186]
        factory = dict(group=group, observed_factories={self.label: words})
        self.assertEqual(link.observed_factories(factory), {self.label: words})
        self.assertEqual(link.observed_factories(dict(group=group)), {})
        for i, invalid in enumerate((-1, 1, 88, 83, 9, 182)):
            change = words[:]
            change[i] = invalid
            with self.subTest(index=i), self.assertRaises(ValueError):
                link.observed_factories(dict(factory, observed_factories={self.label: change}))
        with self.assertRaises(ValueError):
            link.observed_factories(dict(factory, observed_factories={'foreign': words}))

    def test_cumulative_stop_removal_preserves_the_method_and_factory_identities(self):
        link = self.module.P

        def stub(name, row):
            return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')

        keep = stub('boom_m20', 4)
        rows = ('boom_diagnostic_row12 DWORD 12,3,18,82,5,186\n QWORD 0\n'
                'boom_diagnostic_row10 DWORD 10,1,18,23,0,0\n QWORD 0\n')
        source = keep + stub(self.label, 12) + stub('boom_m23', 10) + rows
        targets = [self.label, 'boom_m23']
        methods = {23: dict(name='apply', Class=18)}
        observed = {self.label: [12, 3, 18, 82, 5, 186]}
        data, changes = link.retirement(link.ORDINARY, source, targets, methods, {}, factories=observed)
        self.assertEqual(data.decode(), keep + rows)
        self.assertEqual(link.B.BANKS.ORDINARY.restore(data.decode(), changes), source)
        for bad in (source.replace('3,18,82', '3,18,83'), source.replace('5,186', '5,182'), source + rows):
            with self.assertRaises(ValueError):
                link.retirement(link.ORDINARY, bad, targets, methods, {}, factories=observed)
        with self.assertRaises(ValueError):
            link.retirement(link.CTOR, source, targets, methods, {}, factories=observed)

    def test_only_declared_factory_exports_can_replace_factory_stops(self):
        link = self.module.P
        stop = dict(previous='old', object='new', role=link.ORDINARY, complete_COFF_equal=True,
                    add_exports=[], add_imports=[], removed_imports=[], removed_exports=[self.label])
        unit = dict(object='group', role='factories', exports=[self.label], imports=[])
        with patch.object(link, 'checked', side_effect=lambda x: x), \
                patch.object(link.B.COFF, 'link_symbols', return_value=({self.label}, set())):
            with self.assertRaises(ValueError):
                link.symbol_projection([stop], [unit], [self.label])
            _, owners = link.symbol_projection([stop], [unit], [self.label], factories=[self.label])
            self.assertEqual(owners, {self.label: 'group'})
            with self.assertRaises(ValueError):
                link.symbol_projection([stop], [dict(unit, role='calls')], [self.label], factories=[self.label])

    def test_relaunch_checks_latest_candidate_but_links_the_recorded_origin(self):
        history = dict(observation='latest', factory_symbols='group')
        ref = dict(path='case')
        data = dict(result=dict(history, status='factory_symbols_paired', cumulative=ref),
                    case=dict(cumulative=history, observation='initial'),
                    latest=dict(actual_build='new'), initial=dict(actual_build='origin'))
        with patch.object(A.R, 'load', side_effect=lambda key: data['case' if key == ref else key]), \
                patch.object(P.B, '_load') as load:
            self.assertIsNone(A.follow_up('new', Path('entry'), 'result'))
            load.assert_not_called()
            data['case']['demand_constants'] = dict(path='checked')
            with self.assertRaises(ValueError):
                A.follow_up('old', Path('entry'), 'result')
            A.follow_up('new', Path('entry'), 'result')
            load.return_value.link.assert_called_once_with('origin', ref, Path('entry/cumulative-image'))


class FactoryLookahead(unittest.TestCase):
    module = P.B._load('boom-aot-factory-demand')

    def setUp(self):
        self.link = self.module.P
        self.anchor = 'boom_batch_call_12_7_186'
        self.label = 'boom_batch_call_12_8_186'
        self.first = dict(method=13, pc=0, code_sha256='original')
        self.second = dict(self.first, pc=5)
        self.plan = dict(binding_label=self.anchor, source_instruction=self.first, host=dict(class_id=12),
                         constant=7, captures=[], implementation=dict(reference_kind=6))
        self.next = dict(self.plan, binding_label=self.label, constant=8, source_instruction=self.second,
                         implementation_member=dict(method=41))
        self.observed = [37, 3, 12, 13, 7, 186]
        self.words = [42, 3, 12, 13, 8, 186]
        self.group = dict(records=[dict(contract=self.plan), dict(contract=self.next)])
        self.later = dict(after=self.anchor, words=self.words)
        self.case = dict(group=self.group, observed_factories={self.anchor: self.observed},
                         prefetched_factories={self.label: self.later})

    def test_retirement_includes_the_later_row_without_changing_observed_stops(self):
        self.assertEqual(self.link.factory_diagnostics(self.case), {self.anchor: self.observed, self.label: self.words})
        self.assertEqual(self.link.observed_factories(self.case), {self.anchor: self.observed})
        with patch.dict(self.case, prefetched_factories={}):
            self.assertEqual(self.link.factory_diagnostics(self.case), {self.anchor: self.observed})

    def test_prefetch_requires_a_unique_later_non_capturing_static_target(self):
        for obj, changes in ((self.second, dict(pc=0)), (self.second, dict(code_sha256='stale')),
                             (self.second, dict(method=99)), (self.next, dict(captures=['I'])),
                             (self.next, dict(implementation=dict(reference_kind=5))),
                             (self.next, dict(source_instructions=[self.second, self.first])),
                             (self.later, dict(after=self.label)), (self.later, dict(words=[37, *self.words[1:]])),
                             (self.later, dict(words=[42, 3, 12, 13, 6, 186]))):
            with patch.dict(obj, changes), self.assertRaises(ValueError):
                self.link.factory_diagnostics(self.case)
        with patch.object(self.link, 'FACTORY_LOOKAHEAD', 0), self.assertRaises(ValueError):
            self.link.factory_diagnostics(self.case)

    def test_ordinary_factory_group_uses_both_installed_targets_without_an_extra_launch(self):
        producer = self.module.Q
        observed = dict(plan=self.plan)
        other = dict(plan=self.next)
        later = {self.label: dict(source=other, diagnostic=dict(DWORDs=self.words))}
        installed = dict(selected_function_sha256={'boom_m41': 'entry', 'boom_m41_body': 'body'})
        with patch.object(producer, 'following_factories', return_value=later) as scan, \
                patch.object(producer.D, 'emit', return_value=self.group) as emit, \
                patch.object(producer, 'confirm', side_effect=[self.anchor, self.label]) as confirm:
            group, ahead = producer.emit_group('out', 'files', 'ctx', installed, 'ml', observed, self.observed,
                                               'bank', 'text', installed=installed)
        scan.assert_called_once_with('files', self.plan, self.observed, installed, 'bank', 'text', {self.anchor})
        emit.assert_called_once_with('out', 'files', 'ctx', installed, [(12, 7), (12, 8)], 'ml')
        self.assertEqual(group, self.group)
        self.assertEqual(ahead, {self.label: self.later})
        self.assertEqual([call.args[1] for call in confirm.call_args_list], [observed, other])
        self.assertEqual([call.kwargs['nested'] for call in confirm.call_args_list], [{self.label}, {self.anchor}])

    def test_ordinary_group_retirement_is_reversible_and_requires_every_original_row(self):
        def stub(name, row):
            return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')

        keep = stub('boom_m20', 4)
        first = stub(self.anchor, 37)
        second = stub(self.label, 42)
        rows = ('boom_diagnostic_row37 DWORD 37,3,12,13,7,186\n QWORD 0\n'
                'boom_diagnostic_row42 DWORD 42,3,12,13,8,186\n QWORD 0\n')
        source = keep + first + second + rows
        prior = dict(canonical_symbol=self.anchor, canonical_stop=first, row=37, DWORDs=self.observed)
        labels = [self.anchor, self.label]
        ahead = {self.label: self.later}
        retire = self.module.Q.factory_retirement
        data, proof = retire(source, prior, self.group, ahead, labels)
        self.assertEqual(data.decode(), keep + rows)
        self.assertEqual(P.B.BANKS.ORDINARY.restore(data.decode(), proof), source)
        for text, diagnostic, names in ((source, prior, labels[:1]), (source, prior, [*labels, 'boom_m20']),
                                        (source, dict(prior, canonical_stop=second), labels),
                                        (source.replace('13,8,186', '14,8,186'), prior, labels)):
            self.assertRaises(ValueError, retire, text, diagnostic, self.group, ahead, names)

    def test_cumulative_replay_requires_matching_group_closure_and_bank(self):
        cumulative = P.B._load('boom-aot-cumulative')
        labels = [self.anchor, self.label]
        request = dict(diagnostic=dict(canonical_symbol=self.anchor, DWORDs=self.observed),
                       group=self.group, prefetched_factories={self.label: self.later}, coff=dict(verified=True),
                       closure=dict(all_imports_resolved=True, retire=labels), retirement=dict(removed_exports=labels))
        self.assertEqual(cumulative.installed_labels(request), labels)
        for row, changes in ((request, dict(prefetched_factories={})), (request['closure'], dict(retire=labels[:1])),
                             (request['retirement'], dict(removed_exports=labels[:1])),
                             (request['closure'], dict(all_imports_resolved=False)),
                             (request['coff'], dict(verified=False)), (self.second, dict(pc=0)),
                             (self.group, dict(records=self.group['records'] * 2))):
            with self.subTest(changes=changes), patch.dict(row, changes):
                self.assertRaises(ValueError, cumulative.installed_labels, request)
        with patch.dict(request, prefetched_factories={}, group=dict(records=self.group['records'][:1]),
                        closure=dict(all_imports_resolved=True, retire=labels[:1]),
                        retirement=dict(removed_exports=labels[:1])):
            self.assertEqual(cumulative.installed_labels(request), labels[:1])

    def test_scan_uses_the_actual_caller_and_a_complete_installed_entry(self):
        bootstrap = dict(owner='java/lang/invoke/LambdaMetafactory', name='metafactory')
        indy = dict(bootstrap=bootstrap, descriptor='()LAction;', arguments=[1, 2, 3])
        handle = dict(reference_kind=6)
        raw = SimpleNamespace(methods=[{}], code=lambda _: dict(bytes=bytes.fromhex('ba00070000ba00080000b1')),
                              symbol=lambda _: dict(InvokeDynamic=indy))
        files = SimpleNamespace(classes={12: dict(method_ids=[13])}, raw=lambda _: raw)
        module = self.module
        source = dict(plan=self.next)
        diagnostic = dict(DWORDs=self.words)

        def scan(symbols, excluded=(), present=True):
            selected = dict(selected_function_sha256=dict.fromkeys(symbols))
            text = f'PUBLIC {self.label}\n' if present else ''
            return module.Q.following_factories(files, self.plan, self.observed, selected, 'bank', text, excluded)

        both = ['boom_m41', 'boom_m41_body']
        with patch.object(module.G.CAP.PROFILE, 'instructions', side_effect=lambda p: [p['source_instruction']]), \
                patch.object(module.F.LAMBDA.STATIC.C, 'handle', return_value=handle), \
                patch.object(module.G.CAP, 'site', return_value=self.next) as parse, \
                patch.object(module.G.CAP, 'domain', return_value=True), \
                patch.object(module.F.LAMBDA, '_diagnostics', return_value={self.label: diagnostic}) as read, \
                patch.object(module.Q, 'source', return_value=source):
            self.assertFalse(scan(both[:1]))
            self.assertFalse(scan(both[1:]))
            self.assertFalse(scan(both, {self.label}))
            self.assertFalse(scan(both, present=False))
            parse.reset_mock()
            for obj, change in [(bootstrap, dict(name='altMetafactory')), (indy, dict(arguments=[])),
                                (indy, dict(descriptor='(I)LAction;')), (handle, dict(reference_kind=5))]:
                with patch.dict(obj, change):
                    self.assertFalse(scan(both))
            parse.assert_not_called()
            read.assert_not_called()
            self.assertEqual(scan(both), {self.label: dict(source=source, diagnostic=diagnostic)})
            read.assert_called_once_with(f'PUBLIC {self.label}\n', 'bank', {self.label: [12, 13, 8]})


class NestedMethodFactories(unittest.TestCase):
    module = P.B._load('boom-aot-cumulative')

    def setUp(self):
        self.label = 'boom_batch_call_2_4_186'
        self.site = dict(class_id=2, constant=4, target=12, implementation=dict(reference_kind=9),
                         positions=[dict(caller=10, PC=8)])
        self.call = dict(label=self.label, identity=dict(opcode=186, caller_class=2, constant=4), callers=[10],
                         positions=[dict(caller=10, PC=8)])
        self.closure = dict(absent_imports=[self.label], diagnostic_imports=[], all_imports_resolved=False)
        self.dispatch = dict(implicit='work', status='dispatch_paired', receiver_pruning=False,
                             deferred_calls=[self.call], closure=self.closure, **P.B.FLAGS)
        self.work = dict(required_class_states=[], required_initializers=[], dynamic=dict(sites={self.label: self.site}))
        plan = dict(binding_label=self.label, host=dict(class_id=2), constant=4, captures=['Lp/X;'],
                    implementation=self.site['implementation'], implementation_member=dict(method=12))
        self.record = dict(type_id=8, class_id=8, contract=plan, class_file='blob',
                           layout=dict(fields=[dict(id=5)]), methods=[dict(id=n) for n in range(31, 34)])
        self.group = dict(records=[self.record], mirror_index='mirror',
                          capacities=dict(type_capacity=9, method_capacity=34, field_capacity=6))
        self.prior = dict(records=[], mirror_index='mirror',
                          capacities=dict(type_capacity=8, method_capacity=31, field_capacity=5))
        self.expansion = dict(reason='no_new_methods', boundary=[], adapters='adapter',
                              nested_factories='new', closure=self.closure)
        self.refs = dict(adapter=self.dispatch, work=self.work, new=dict(dispatch='adapter', group=self.group, **P.B.FLAGS))

    def test_all_missing_calls_must_belong_to_the_original_sites(self):
        self.assertEqual(FACTORIES.nested_calls(self.dispatch, self.work), {self.label})
        for record, edits in ((self.dispatch, dict(receiver_pruning=True)),
                              (self.dispatch, dict(deferred_calls=[self.call, self.call])),
                              (self.closure, dict(diagnostic_imports=['boom_m9'])),
                              (self.closure, dict(absent_imports=[self.label, 'other'])),
                              (self.work, dict(required_class_states=[1])),
                              (self.work, dict(required_initializers=[2])),
                              (self.call, dict(callers=[11])),
                              (self.call, dict(positions=[dict(caller=10, PC=7)])),
                              (self.call['identity'], dict(opcode=182)), (self.site, dict(string_concat=True))):
            with patch.dict(record, edits):
                self.assertFalse(FACTORIES.nested_calls(self.dispatch, self.work))

    def test_nested_sites_must_exactly_cover_the_remaining_implementation_imports(self):
        factory = P.B._load('boom-aot-factory-demand')
        self.work.update(P.B.FLAGS)
        self.expansion.update(classes=None, factories=None, proposal=None)
        batch = dict(status='method_dependencies_paired', checkpoint='checkpoint', expansion=self.expansion)
        with patch.object(factory, 'read', side_effect=self.refs.__getitem__):
            self.assertTrue(factory.ready(batch))
            self.assertEqual(factory.nested_sites(self.expansion), {self.label: self.site})
            for value, edits in ((self.dispatch, dict(receiver_pruning=True)),
                                 (self.work, dict(required_initializers=[21])),
                                 (self.work, dict(required_class_states=[{}])),
                                 (self.work, dict(linked=True)), (self.site, dict(string_concat=True)),
                                 (self.expansion, dict(boundary=[32])),
                                 (self.closure, dict(absent_imports=[self.label, 'boom_m16'])),
                                 (self.closure, dict(diagnostic_imports=['boom_m17']))):
                with patch.dict(value, edits):
                    self.assertFalse(factory.ready(batch))
            with patch.dict(self.expansion, closure=dict(self.closure, retire=['other'])):
                self.assertFalse(factory.ready(batch))

    def class_dependencies(self):
        state = dict(class_id=9, initializer=dict(method=41), fields=[dict(index=3)], diagnostic=None)
        self.work.update(required_class_states=[state], required_initializers=[41], **P.B.FLAGS)
        self.expansion.update(classes=dict(storage=dict(deferred='demand_class_storage')), factories=None, proposal=None)
        self.closure.update(absent_imports=[self.label, 'boom_class9', 'boom_s9_3'])
        return state, dict(status='method_dependencies_paired', checkpoint='checkpoint', expansion=self.expansion)

    def test_combined_class_and_factory_imports_require_both_owners(self):
        factory = P.B._load('boom-aot-factory-demand')
        state, batch = self.class_dependencies()
        with patch.object(factory, 'read', side_effect=self.refs.__getitem__):
            self.assertFalse(FACTORIES.nested_calls(self.dispatch, self.work))
            self.assertTrue(factory.ready(batch))
            self.assertEqual(factory.requirements(self.expansion), ([state], {self.label: self.site}))
            for name in ('boom_class8', 'boom_s9_4', 'boom_m41', self.label):
                with patch.dict(self.closure, absent_imports=self.closure['absent_imports'] + [name]):
                    self.assertFalse(factory.ready(batch))
            for record, change in ((self.expansion, dict(classes=None)),
                                   (self.expansion['classes']['storage'], dict(linked=True)),
                                   (self.expansion['classes']['storage'], dict(path='other')),
                                   (self.work, dict(required_class_states=[state, state])),
                                   (self.work, dict(required_initializers=[42])),
                                   (state, dict(diagnostic=8)), (state, dict(vm_post_initializer=True)),
                                   (self.closure, dict(absent_imports=['boom_s9_3'])),
                                   (self.dispatch, dict(receiver_pruning=True))):
                with patch.dict(record, change):
                    self.assertFalse(factory.ready(batch))

    def test_class_only_implementation_still_requires_exact_storage_imports(self):
        factory = P.B._load('boom-aot-factory-demand')
        state, batch = self.class_dependencies()
        self.dispatch.update(deferred_calls=[])
        with patch.object(factory, 'read', side_effect=self.refs.__getitem__):
            self.assertFalse(factory.ready(batch))
            self.closure.update(absent_imports=['boom_s9_3'])
            self.assertTrue(factory.ready(batch))
            self.assertEqual(factory.requirements(self.expansion), ([state], {}))
            self.closure.update(diagnostic_imports=['boom_m1'])
            self.assertFalse(factory.ready(batch))

    def test_factory_replay_requires_the_initializers_in_its_own_checkpoint(self):
        factory = P.B._load('boom-aot-factory-demand')
        _, batch = self.class_dependencies()
        outer = 'boom_batch_call_2_5_186'
        group = dict(records=[self.record, dict(contract=dict(binding_label=outer))])
        with patch.object(factory, 'read', side_effect=self.refs.__getitem__), \
                patch.object(factory.G.CAP.PROFILE, 'instructions', return_value=[dict(method=10, pc=8)]), \
                patch.object(factory.G.CAP, 'domain', return_value=True):
            self.assertEqual(factory.confirm_nested(group, outer, batch, {10, 41}), {self.label})
            with self.assertRaisesRegex(ValueError, 'Missing factory class initializer'):
                factory.confirm_nested(group, outer, batch, {10})

    def test_observed_and_nested_bindings_are_unique_and_callers_are_in_the_batch(self):
        factory = P.B._load('boom-aot-factory-demand')
        self.work.update(P.B.FLAGS)
        outer = 'boom_batch_call_2_5_186'
        group = dict(records=[self.record, dict(contract=dict(binding_label=outer))])
        batch = dict(expansion=self.expansion)
        with patch.object(factory, 'read', side_effect=self.refs.__getitem__), \
                patch.object(factory.G.CAP.PROFILE, 'instructions', return_value=[dict(method=10, pc=8)]), \
                patch.object(factory.G.CAP, 'domain', return_value=True):
            self.assertEqual(factory.confirm_nested(group, outer, batch, {10}), {self.label})
            with self.assertRaisesRegex(ValueError, 'nested factory caller'):
                factory.confirm_nested(group, outer, batch, {11})
            for records in ([self.record], group['records'] * 2, group['records'][1:] * 2):
                with self.assertRaisesRegex(ValueError, 'dependency set'):
                    factory.confirm_nested(dict(records=records), outer, batch, {10})
            with self.assertRaisesRegex(ValueError, 'dependency set'):
                factory.confirm_nested(group, self.label, batch, {10})
            with patch.dict(self.site, target=15), self.assertRaisesRegex(ValueError, 'original Lambda'):
                factory.confirm_nested(group, outer, batch, {10})

    def test_nested_and_observed_classes_use_consecutive_identifiers(self):
        next_record = dict(self.record, type_id=9, class_id=9, methods=[dict(id=n) for n in range(34, 37)],
                           layout=dict(fields=[]), contract=dict(self.record['contract'], captures=[]))
        group = dict(records=[self.record, next_record],
                     capacities=dict(type_capacity=10, method_capacity=37, field_capacity=6))
        cap = self.module.G.CAP
        with patch.object(self.module, 'checked', return_value=SimpleNamespace(read_bytes=lambda: b'code')), \
                patch.object(cap.PROFILE, 'generated_class', return_value=b'code'), \
                patch.object(cap, 'domain', return_value=True):
            self.module.check_appended(self.prior, group)
            for update in (dict(class_id=8), dict(methods=self.record['methods']), dict(layout=self.record['layout'])):
                with patch.dict(next_record, update), self.assertRaisesRegex(ValueError, 'declaration or ID'):
                    self.module.check_appended(self.prior, group)
            with patch.dict(group['capacities'], field_capacity=7), self.assertRaisesRegex(ValueError, 'capacities'):
                self.module.check_appended(self.prior, group)

    def test_append_only_after_all_installed_ids(self):
        cap = self.module.G.CAP
        with patch.object(self.module, 'read', side_effect=self.refs.__getitem__), \
                patch.object(self.module, 'checked', return_value=SimpleNamespace(read_bytes=lambda: b'code')), \
                patch.object(cap.PROFILE, 'generated_class', return_value=b'code'), \
                patch.object(cap.PROFILE, 'instructions', return_value=[dict(method=10, pc=8)]), \
                patch.object(cap, 'domain', return_value=True):
            self.assertEqual(self.module.nested_group(self.expansion, self.prior, {10}), self.group)
            self.assertRaises(ValueError, self.module.nested_group, self.expansion, self.prior, {11})
            for record, edits in ((self.group, dict(mirror_index='other')), (self.record, dict(type_id=7)),
                                  (self.record['methods'][1], dict(id=34)), (self.record['layout']['fields'][0], dict(id=6)),
                                  (self.group['capacities'], dict(method_capacity=37)),
                                  (self.expansion, dict(boundary=[1])), (self.refs['new'], dict(dispatch='elsewhere')),
                                  (self.prior, dict(records=[self.record]))):
                with patch.dict(record, edits):
                    self.assertRaises(ValueError, self.module.nested_group, self.expansion, self.prior, {10})

    def test_retain_deferred_abstract_call_without_original_dispatch(self):
        raw = SimpleNamespace(symbol=lambda i: dict(InvokeDynamic=dict(name='apply',
                                                                      descriptor='(Lp/X;)Ljava/util/function/IntFunction;')))
        sources = SimpleNamespace(classes=[{}, {}, {}], raw=lambda host: raw)
        self.site.update(deferred='no-original-code',
                         implementation=dict(reference_kind=9, interface=True, descriptor='(I)Ljava/lang/Object;'))
        missing = FACTORIES.CAP.PUBLIC.A.MissingDispatch
        with patch.object(FACTORIES.CAP, 'site', side_effect=missing('missing table')):
            self.assertEqual(FACTORIES.classify(sources, {}, [self.label], self.work['dynamic']['sites']),
                             ([], {self.label: 'missing table'}))


class RecordClassReplay(unittest.TestCase):
    module = P.B._load('boom-aot-cumulative')

    def setUp(self):
        self.label = 'boom_batch_call_12_7_186'
        words = [32, 3, 12, 43, 7, 186]
        self.plan = dict(binding_label=self.label, host=dict(class_id=12), constant=7, new_Java_IDs=0,
                         new_Java_classes=0, source=dict(bootstrap=dict(owner='java/lang/runtime/ObjectMethods')),
                         source_instructions=[dict(method=43)])
        evidence = dict(contracts=[self.plan], observed_symbol=self.label, diagnostics={self.label: words})
        self.unit = dict(role='record-methods', exports=[self.label], complete_COFF_equal=True)
        self.step = dict(verified=True, evidence=evidence, unit=self.unit, words=words,
                         closure=dict(retire=[self.label], all_imports_resolved=True),
                         retirement=dict(removed_exports=[self.label]), **self.module.B.FLAGS)

    def test_retain_record_binding_under_distinct_role(self):
        with patch.object(self.module.P, 'read', return_value=self.step):
            records, adapters = self.module.P.record_bindings(dict(record_adapters=['receipt']))
            self.assertEqual(records, {self.label: self.step['words']})
            self.assertEqual(adapters, [dict(self.unit, role='record-methods-0')])
            self.assertEqual(self.unit['role'], 'record-methods')
            with self.assertRaisesRegex(ValueError, 'repeated Record'):
                self.module.P.record_bindings(dict(record_adapters=['one', 'two']))

    def test_record_adapter_cannot_claim_a_factory_or_a_new_class(self):
        with patch.object(self.module.P, 'read', return_value=self.step):
            for update in (dict(new_Java_classes=1), dict(constant=9), dict(source_instructions=[dict(method=44)]),
                           dict(source=dict(bootstrap=dict(owner='java/lang/invoke/LambdaMetafactory')))):
                with patch.dict(self.plan, update), self.assertRaisesRegex(ValueError, 'Record instruction'):
                    self.module.P.record_bindings(dict(record_adapters=['receipt']))

    def test_record_rows_keep_their_non_factory_identity(self):
        row = dict(row=32, symbol=self.label, ordinary_factory=False)
        text = 'boom_diagnostic_row32 DWORD 32,3,12,43,7,186\n QWORD 0\n'
        records = {self.label: self.step['words']}
        self.module.P.validate_rows(text, [row], {}, {}, records=records)
        with self.assertRaisesRegex(ValueError, 'original diagnostic row'):
            self.module.P.validate_rows(text.replace('43,7', '41,7'), [row], {}, {}, records=records)
        with self.assertRaisesRegex(ValueError, 'Wrong Record row'):
            self.module.P.validate_rows(text, [dict(row, row=4)], {}, {}, records=records)

    def test_only_known_class_storage_can_trigger_replay(self):
        state = dict(class_id=4, fields=[dict(index=2)])
        closure = dict(absent_imports=['boom_class4', 'boom_s4_2'], diagnostic_imports=[])
        dispatch = dict(implicit='work', deferred_calls=[], status='dispatch_paired', closure=closure)
        refs = dict(adapter=dispatch, work=dict(required_class_states=[state]))
        expansion = dict(classes=dict(storage=dict(deferred='demand_class_storage')), adapters='adapter',
                         reason='no_new_methods', boundary=[], closure=closure)
        with patch.object(self.module, 'read', side_effect=refs.__getitem__):
            self.assertTrue(self.module.class_batch(expansion))
            self.assertFalse(self.module.class_batch(dict(expansion, boundary=[2])))
            self.assertFalse(self.module.class_batch(dict(expansion, reason='disk_space')))
            for field in ('boom_class5', 'boom_s4_3', 'boom_m55'):
                with patch.dict(closure, absent_imports=[field]):
                    self.assertFalse(self.module.class_batch(expansion))
            with patch.dict(dispatch, receiver_pruning=True):
                self.assertFalse(self.module.class_batch(expansion))

    def test_class_relaunch_requires_the_same_method_receipt(self):
        history = dict(observation='actual', method_batch='new-methods')
        values = dict(feedback=dict(history, status='method_dependencies_paired', cumulative=dict(path='case')),
                      case=dict(cumulative=history, observation='origin', demand_constants=dict(path='verified')),
                      actual=dict(actual_build='current'), origin=dict(actual_build='base'))
        with patch.object(A.R, 'load', side_effect=lambda r: values[r['path'] if isinstance(r, dict) else r]), \
                patch.object(P.B, '_load') as loader:
            A.follow_up('current', Path('entry'), 'feedback')
            loader.return_value.link.assert_called_once_with('base', dict(path='case'), Path('entry/cumulative-image'))
            with patch.dict(history, method_batch='foreign'), self.assertRaises(ValueError):
                A.follow_up('current', Path('entry'), 'feedback')


class RecordMethodOrigins(unittest.TestCase):
    @staticmethod
    def chain():
        original = dict(demand_audit='methods', translation='ir', runtime='asm', guard_sites=11,
                        objects=['entry', 'old', 'directory', 'guard'])
        image = dict(record_audit='record', previous_build='parent', guard_plan='guards', guard_sites=11,
                     verified=True, linked=True, inputs_before_after_equal=True, development_only=True,
                     full_game_ready=False, translation='ir', runtime='asm',
                     objects=['entry', 'current', 'directory', 'record_code', 'guard'])
        audit = dict(verified=True, record='adapter', parent='parent', guards='guards',
                     feedback='recent', **CACHE.B.FLAGS)
        label = 'boom_batch_call_5_9_186'
        step = dict(verified=True, parent='parent', evidence=dict(diagnostics={label: [7, 3, 5, 16, 9, 186]}),
                    retirement=dict(role=CACHE.B.BANKS.ORDINARY_BANK, previous='old', object='current',
                                    removed_exports=[label]),
                    unit=dict(role='record-methods', exports=[label], object='record_code'))
        return image, dict(record=audit, parent=original, adapter=step, methods=dict(feedback='earlier'))

    def test_select_predecessor_methods_but_bind_physical_feedback(self):
        image, refs = self.chain()
        with patch.object(CACHE, 'read', side_effect=refs.__getitem__):
            self.assertIs(CACHE.method_origin(image), refs['parent'])
            self.assertEqual(CACHE.previous_feedback(image), 'recent')
            self.assertEqual(CACHE.previous_feedback(refs['parent']), 'earlier')
            self.assertEqual(image['objects'][-2], 'record_code')

    def test_reordered_or_missing_adapter_rejected(self):
        image, refs = self.chain()
        with patch.object(CACHE, 'read', side_effect=refs.__getitem__):
            for index in (0, 1, 2, 3, 4):
                units = image['objects'].copy()
                units[index] = 'unrelated'
                with self.assertRaisesRegex(ValueError, 'method directory'):
                    CACHE.method_origin(dict(image, objects=units))

    def test_changed_record_generation_or_guard_count_rejected(self):
        image, refs = self.chain()
        with patch.object(CACHE, 'read', side_effect=refs.__getitem__):
            for update in (dict(translation='foreign'), dict(guard_sites=10), dict(guard_plan='another'),
                           dict(demand_audit='methods'), dict(inputs_before_after_equal=False)):
                with self.assertRaisesRegex(ValueError, 'method predecessor'):
                    CACHE.method_origin(dict(image, **update))

    def test_record_method_cache_has_a_separate_physical_identity(self):
        ref = dict(digest=dict(sha256='same'))
        base = dict(EXE=ref, runtime=ref, current_link_map=ref)
        args = ([8], dict(object=ref), [ref], ref)
        key = CACHE.identity(dict(base, record_audit=ref), *args)
        original = CACHE.identity(dict(base, demand_audit=ref), *args)
        self.assertEqual(key['record'], ref['digest'])
        self.assertNotEqual(CACHE.directory(key), CACHE.directory(original))
        with self.assertRaisesRegex(ValueError, 'Ambiguous replay'):
            CACHE.identity(dict(base, record_audit=ref, demand_audit=ref), *args)


class RecordImages(unittest.TestCase):
    image = P.B._load('boom-aot-record-image')

    def setUp(self):
        self.words = [7, 3, 18, 81, 5, 186]
        self.plan = dict(host=dict(class_id=18), constant=5, source_instructions=[dict(method=81, pc=1)])
        hit = dict(depth=4, UID=81, PC=1, kind=0xb001)
        self.sites = [dict(hit, class_id=i) for i in (10, 12)]
        self.event = dict(verified=True, natural_termination=True, timed_out=False, process_exit=86,
                          Main_stages=[1, 1, 0], main_source_row=7, first_diagnostic_row=7,
                          original_Context=dict(depth=0, UID=70, PC=0, kind=0xb001),
                          class_failures=dict(rows=self.sites))

    def test_propagated_failures_identify_one_record_instruction(self):
        self.sites.append(dict(self.sites[0], PC=2, depth=1))
        self.assertEqual(self.image.position(self.event, self.words, self.plan), dict(method=81, pc=1))

    def test_distinct_deepest_instructions_cannot_authorize_a_record_adapter(self):
        self.sites[0]['PC'] = 4
        with self.assertRaisesRegex(ValueError, 'Ambiguous Record'):
            self.image.position(self.event, self.words, self.plan)

    def test_same_uid_requires_the_reported_pc(self):
        plan = dict(self.plan, source_instructions=[dict(method=81, pc=6)])
        with self.assertRaisesRegex(ValueError, 'Unrelated Record'):
            self.image.position(self.event, self.words, plan)

    def test_record_stop_without_class_failure_uses_original_context(self):
        event = dict(self.event, class_failures=dict(rows=[]), original_Context=self.sites[0])
        self.assertEqual(self.image.position(event, self.words, self.plan)['pc'], 1)

    def test_foreign_record_or_incomplete_process_rejected(self):
        for update in (dict(main_source_row=5), dict(first_diagnostic_row=8), dict(natural_termination=False),
                       dict(process_exit=0), dict(timed_out=True), dict(Main_stages=[1, 0, 0])):
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, 'Record process'):
                self.image.position(dict(self.event, **update), self.words, self.plan)
        for row in ([7, 3, 18, 81, 6, 186], [7, 3, 17, 81, 5, 186], [7, 3, 18, 81, 5, 182]):
            with self.assertRaisesRegex(ValueError, 'Record process'):
                self.image.position(self.event, row, self.plan)

    def test_record_replacement_keeps_the_original_java_method(self):
        def stub(name, row):
            return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')

        label = 'boom_batch_call_18_5_186'
        keep = stub('boom_m81', 3)
        source = keep + stub(label, 7) + 'boom_diagnostic_row7 DWORD 7,3,18,81,5,186\n QWORD 0\n'
        after, changes = self.image.removal(source, dict(diagnostics={label: self.words}))
        self.assertIn(keep.encode(), after)
        self.assertNotIn(label.encode(), after)
        self.assertFalse(changes['retired'][0]['ordinary_factory'])
        self.assertEqual(self.image.R.RETIRE.restore(after.decode(), changes), source)
        with self.assertRaises(ValueError):
            self.image.removal(source, dict(diagnostics={label: [12, *self.words[1:]]}))

    def test_deferred_record_receipt_does_not_link(self):
        row = dict(status='record_objects_paired', record=dict(deferred='disk_space'))
        with patch.object(A.R, 'load', return_value=row), patch.object(P.B, '_load') as loader:
            self.assertIsNone(A.follow_up('build', Path('entry'), 'feedback'))
            loader.assert_not_called()

    def test_verified_record_stage_links_with_the_actual_parent(self):
        ref = dict(path='verified')
        with patch.object(A.R, 'load', return_value=dict(status='record_objects_paired', record=ref)), \
                patch.object(P.B, '_load') as loader:
            A.follow_up('build', Path('entry'), 'feedback')
            loader.assert_called_once_with('boom-aot-record-image')
            loader.return_value.link.assert_called_once_with('build', 'feedback', Path('entry/record-image'))


class StaticFactoryDemand(unittest.TestCase):
    factory = P.B._load('boom-aot-factory-demand')
    reader = P.B._load('normal-lambda-static-cohort-source')
    cumulative = P.B._load('boom-aot-cumulative')
    words = [17, 3, 0, 43, 7, 186]

    def setUp(self):
        origin = dict(loader='app', source_id='archive', java_class_major=65)
        self.host = dict(id=0, name='p/Root', origin=origin, access=0x601)
        self.target = dict(id=1, name='p/Helper', origin=origin, access=0x21)
        sources = SimpleNamespace(classes=[self.host, self.target],
                                  summary={'class_literals': dict(loader_keys=['app'], index='original')})
        sources._original_package_mirror_rows = {
            c['id']: dict(loader=0, module=2, major=65, raw_access=c['access']) for c in sources.classes}
        self.raw = [SimpleNamespace(attrs=[('NestMembers', struct.pack('>HH', 1, 4))],
                                    class_name=lambda index: self.target['name']),
                    SimpleNamespace(attrs=[('NestHost', struct.pack('>H', 9))],
                                    class_name=lambda index: self.host['name'])]
        sources.raw = lambda cls: self.raw[cls['id']]
        sources.lookup = lambda loader, name: next(c for c in sources.classes if c['name'] == name)
        self.sources = sources
        access = self.reader.H.private_nest_access(sources, self.host, self.target)
        handle = dict(name='convert', owner=self.target['name'], descriptor='(Lp/In;)Lp/Root;')
        self.plan = dict(rule=self.reader.C.RULE, access_proof='original_private_static_nestmate', nest_access=access,
                         implementation=dict(handle, reference_kind=6, interface=False),
                         implementation_member=dict(handle, class_id=1, method=77, access=10, loader='app',
                                                    source_id='archive', code_sha256='c' * 64),
                         host=dict(class_id=0, name=self.host['name'], origin=origin),
                         constant=7, binding_label='boom_batch_call_0_7_186', source_instruction=dict(method=43),
                         sam_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;', sam_name='apply',
                         interface=dict(name='java/util/function/Function'), captures=[],
                         factory_descriptor='()Ljava/util/function/Function;',
                         instantiated_arguments=['Lp/In;'], implementation_arguments=['Lp/In;'],
                         instantiated_result='Lp/Root;', implementation_result='Lp/Root;',
                         instantiated_descriptor=handle['descriptor'])

    def test_reciprocal_original_attributes_allow_static_function(self):
        self.assertTrue(self.reader.domain(self.plan))
        self.assertTrue(self.reader.NEST_SOURCE_INVERSE['whole_original_function_inverse'])
        self.assertEqual(DEMAND.requested_method(self.words, self.plan), (1, 77))
        self.assertEqual(DEMAND.requested_method([17, 1, 0, 43, 0, 0]), (0, 43))

    def test_dollar_name_alone_confers_no_private_access(self):
        self.target['name'] = 'p/Root$Inner'
        self.raw[0].attrs.clear()
        with self.assertRaisesRegex(ValueError, 'reciprocal'):
            self.reader.H.private_nest_access(self.sources, self.host, self.target)

    def test_distinct_nests_and_duplicate_host_attributes_fail(self):
        self.raw[1].attrs *= 2
        with self.assertRaisesRegex(ValueError, 'NestHost'):
            self.reader.H.private_nest_access(self.sources, self.host, self.target)
        self.raw[1].attrs.clear()
        with self.assertRaisesRegex(ValueError, 'identical original nest host'):
            self.reader.H.private_nest_access(self.sources, self.host, self.target)

    def test_same_package_different_module_fails(self):
        self.sources._original_package_mirror_rows[1]['module'] = 3
        with self.assertRaisesRegex(ValueError, 'module_identity_differs'):
            self.reader.H.private_nest_access(self.sources, self.host, self.target)

    def test_static_nest_proof_rejects_other_sam_or_invented_access(self):
        plan = self.plan
        for update in (dict(nest_access=dict(plan['nest_access'], raw_NestHost_invented=True)),
                       dict(implementation_member=dict(plan['implementation_member'], access=9)),
                       dict(implementation=dict(plan['implementation'], interface=True)),
                       dict(captures=['Lp/In;']), dict(instantiated_result='Ljava/lang/Object;'),
                       dict(sam_name='get'), dict(access_proof='same_original_lookup_host')):
            with self.subTest(update=update):
                self.assertFalse(self.reader.domain(dict(plan, **update)))

    def test_missing_symbol_request_requires_the_actual_factory_instruction(self):
        for row in ([17, 3, 0, 44, 7, 186], [17, 3, 0, 43, 8, 186], [17, 1, 0, 43, 0, 0]):
            with self.assertRaisesRegex(ValueError, 'Unrelated static'):
                DEMAND.requested_method(row, self.plan)
        with self.assertRaisesRegex(ValueError, 'ordinary method'):
            DEMAND.requested_method(self.words)

    def test_static_target_cannot_be_redirected(self):
        for update in (dict(owner='p/Other'), dict(access=2), dict(code_sha256=None), dict(descriptor='()V')):
            member = dict(self.plan['implementation_member'], **update)
            with self.assertRaisesRegex(ValueError, 'Unrelated static'):
                DEMAND.requested_method(self.words, dict(self.plan, implementation_member=member))

    def test_factory_checkpoint_requires_complete_dependency_closure(self):
        expansion = dict(reason='no_new_methods', boundary=[], classes=None, factories=None, proposal=None,
                         closure=dict(all_imports_resolved=True))
        result = dict(status='method_dependencies_paired', checkpoint='checkpoint', expansion=expansion)
        self.assertTrue(self.factory.ready(result))
        self.assertFalse(self.factory.ready(dict(result, checkpoint=None)))
        for update in (dict(classes={'deferred': 'storage'}), dict(reason='batch_limit'), dict(boundary=[4]),
                       dict(closure=dict(all_imports_resolved=False))):
            self.assertFalse(self.factory.ready(dict(result, expansion=dict(expansion, **update))))

    def test_installed_target_uses_only_the_observed_factory(self):
        label = self.plan['binding_label']
        diagnostic = dict(DWORDs=self.words, canonical_symbol=label, actual_owner=dict(object='current'))
        latest = dict(diagnostic=diagnostic, group=dict(records=[dict(contract=self.plan)]), method_batch=None)
        states = []
        change, table = self.cumulative.target_increment(latest, {}, dict(demand_audit='proof'),
                                                         dict(object='current'), states, {'t': {}})
        self.assertEqual((change['removed_exports'], states, table), ([label], [], {'t': {}}))
        with self.assertRaisesRegex(ValueError, 'physical owner'):
            self.cumulative.target_increment(latest, {}, dict(demand_audit='proof'), dict(object='older'), [], {})


class InstalledFactory(unittest.TestCase):
    producer = P.B._load('boom-aot-installed-factory')

    def private_constructor(self):
        ctor = self.producer.CAP.CTOR.F
        origin = dict(loader='app', source_id='archive', sha256='b' * 64)
        host = dict(class_id=7, name='p/Box', origin=origin)
        handle = dict(name='<init>', owner='p/Box', descriptor='(Lp/Tag;)V')
        member = dict(handle, class_id=7, method=12, access=2, loader='app', source_id='archive',
                      class_sha256=origin['sha256'], code_sha256='c' * 64)
        access = dict(lookup_host=dict(id=7, name='p/Box', origin=origin), declaring_Class=origin,
                      target_method=12, STRONG=True, hidden_nestmate=True,
                      original_handle_preserved=True, raw_NestHost_invented=False)
        call = dict(reference_kind=8, opcode=183, allocation_opcode=187, receiver_source='new_original_target_object',
                    declared_arguments=['Lp/Tag;'], effective_arguments=['Lp/Box;', 'Lp/Tag;'],
                    result_source='allocated_object_not_void_constructor_result',
                    declaring_owner_initialization_requested=True, target_initialization_at_factory=False,
                    exact_original_normal_member_entry_required=True, virtual_override_selection_required=False)
        return dict(rule=ctor.PRIVATE_RULE, host=host, implementation=dict(handle, reference_kind=8, interface=False),
                    implementation_member=member, access_proof=ctor.PRIVATE_ACCESS, private_access=access,
                    invocation=call, captures=[], interface=dict(name='java/util/function/Function'),
                    ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256=origin['sha256']),
                    implementation_arguments=['Lp/Tag;'], implementation_result='Lp/Box;',
                    instantiated_arguments=['Lp/Tag;'], instantiated_result='Lp/Box;',
                    instantiated_descriptor='(Lp/Tag;)Lp/Box;', factory_descriptor='()Ljava/util/function/Function;',
                    sam_name='apply', sam_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',
                    sam_arguments=[ctor.OBJECT], sam_result=ctor.OBJECT)

    def boolean_pair(self):
        cap = self.producer.CAP
        g, f = cap.GETTER, cap.CTOR.F
        wrapper = dict(class_id=4, owner='java/lang/Boolean', loader='bootstrap', source_id='jdk:java.base',
                       class_sha256='d' * 64, code_sha256='e' * 64)
        box = dict(wrapper, method=40, name='valueOf', descriptor='(Z)' + g.BOOLEAN, access=9)
        unbox = dict(wrapper, method=41, name='booleanValue', descriptor='()Z', access=1)
        ordinary = dict(class_sha256='d' * 64, CallerSensitive=False, signature_polymorphic=False)
        site = dict(method=36, name='register', descriptor='()V', code_sha256='1' * 64, pc=15)
        init = dict(method=39, name='<clinit>', descriptor='()V', code_sha256='2' * 64, pc=19)
        ctor = self.private_constructor()
        del ctor['private_access']
        ctor.update(rule=f.PUBLIC_BOOLEAN_FUNCTION_RULE, access_proof=f.PUBLIC_ACCESS, generated_name='p/Make',
                    constant=11, binding_label='boom_batch_call_7_11_186', source_instruction=dict(site, pc=27),
                    source_instructions=[dict(site, pc=27), dict(init, pc=14)], implementation_arguments=['Z'],
                    instantiated_arguments=[g.BOOLEAN], instantiated_descriptor='(' + g.BOOLEAN + ')Lp/Box;',
                    constructor_unbox=dict(member=unbox, ordinary_target=ordinary, final_wrapper=True,
                                           primitive_widening=False))
        ctor['implementation'].update(descriptor='(Z)V')
        ctor['implementation_member'].update(access=1, descriptor='(Z)V')
        ctor['invocation'].update(declared_arguments=['Z'], effective_arguments=['Lp/Box;', 'Z'])
        method = dict(ctor['implementation_member'], method=13, name='get', descriptor='()Z')
        read = dict(ctor, rule=g.RULE, constant=9, binding_label='boom_batch_call_7_9_186', generated_name='p/Read',
                    source_instruction=site, source_instructions=[site, init], implementation_member=method,
                    implementation=dict(reference_kind=5, owner='p/Box', name='get', descriptor='()Z', interface=False),
                    non_sam_methods=[], implementation_arguments=['Lp/Box;'], implementation_result='Z',
                    instantiated_arguments=['Lp/Box;'], instantiated_result=g.BOOLEAN,
                    instantiated_descriptor='(Lp/Box;)' + g.BOOLEAN,
                    receiver=dict(id=7, name='p/Box', origin=ctor['host']['origin'], access=17),
                    receiver_inventory=dict(digest=dict(sha256='a' * 64)),
                    invocation=dict(reference_kind=5, opcode=182, receiver_source='SAM0', declared_arguments=[],
                                    effective_arguments=['Lp/Box;'], declaring_owner_initialization_requested=False,
                                    direct_declared_Java_body_required=False),
                    boxing=dict(member=box, constraints=[dict(descriptor=g.BOOLEAN, host_type_id=4,
                                                            declaring_loader_type_id=4)]))
        del read['constructor_unbox']
        return read, ctor

    def test_boxed_boolean_classes_and_original_targets(self):
        read, make = self.boolean_pair()
        cap = self.producer.CAP
        self.assertTrue(cap.conversion_pair(read, make))
        for plan, method in ((read, 13), (make, 12)):
            self.assertTrue(self.producer.direct(plan))
            self.assertEqual(DEMAND.requested_method([3, 3, 7, 39, plan['constant'], 186], plan), (7, method))
            with self.assertRaises(ValueError):
                DEMAND.requested_method([3, 3, 7, 38, plan['constant'], 186], plan)
        getter = cap.GETTER.generated_class(read)
        ctor = cap.CTOR.F.generated_class(make)
        self.assertTrue(cap.GETTER.semantics(getter, read)['verified'])
        self.assertTrue(cap.CTOR.R.semantics(ctor, make)['verified'])
        self.assertRaises(ValueError, cap.GETTER.semantics, getter.replace(b'valueOf', b'valueOx'), read)
        self.assertRaises(ValueError, cap.CTOR.R.semantics, ctor.replace(b'booleanValue', b'booleanValux'), make)

    def test_boolean_pair_resolves_the_wrapper_and_a_distinct_primitive(self):
        meta = P.B._load('original-callback-metadata')
        for plan in self.boolean_pair():
            plan['interface']['class_id'] = 3
            plan['reference_loader_constraints'] = [
                dict(descriptor='Lp/Box;', host_type_id=7, declaring_loader_type_id=7)]
            record = dict(contract=plan, type_id=10, class_id=10, layout=meta.M.capture_layout(plan),
                          object_constructor=dict(class_id=1))
            ids = {'Ljava/lang/Object;': 1, 'Lp/Box;': 7, 'Ljava/lang/Boolean;': 4, 'Z': 8}
            classes = [dict(name=t[1:-1], type_id=i) for t, i in ids.items() if t.startswith('L')]
            proof = dict(per_record={'10': dict(type_ids=ids, host_type_id=7, interface_type_id=3)},
                         original_classes=classes, original_array_types=[])
            bindings = {c['name']: c['type_id'] for c in classes}
            bindings.update({plan['interface']['name']: 3, plan['generated_name']: 10})
            self.assertEqual(meta.check_bindings(record, bindings, proof), bindings)
            for desc, wrong in [('Z', 4), ('Ljava/lang/Boolean;', 7), ('Lp/Box;', 4)]:
                with self.subTest(rule=plan['rule'], descriptor=desc), patch.dict(ids, {desc: wrong}):
                    self.assertRaises(ValueError, meta.check_bindings, record, bindings, proof)

    def test_boolean_conversions_reject_a_changed_call_or_primitive_width(self):
        read, make = self.boolean_pair()
        for plan in (read, make):
            member = plan['implementation_member']
            record = dict(contract=plan, class_file='generated', methods=[{}, {}, dict(code_sha256='sam')])
            proof = dict(verified=True, rule=plan['rule'], generated_Class='generated', actual_SAM_Code_SHA256='sam',
                         owner_initialization_at_SAM=True)
            if plan is read:
                ops = [(0, 25), (2, 192), (5, 182), (8, 184), (11, 176)]
                conversion = dict(PC=8, opcode=184, original_member=plan['boxing']['member'], label='boom_m40')
                first = dict(PC=5, opcode=182, original_member=member, label='boom_m13')
                proof.update(original_calls=[first, conversion], full_width_long=False, checked_original_receiver=True)
                wrong = dict(full_width_long=True)
            else:
                ops = [(0, 187), (3, 89), (4, 25), (6, 192), (9, 182), (12, 183), (15, 176)]
                conversion = dict(PC=9, opcode=182, original_member=plan['constructor_unbox']['member'],
                                  normal_Java_envelope=True, argument=1, unboxing=True, primitive_widening=False)
                ctor = dict(PC=12, opcode=183, original_member=member, normal_Java_envelope=True,
                            constructor_RAX_discarded=True)
                proof.update(original_calls=[conversion, ctor], constructor_REF8_preserved=True,
                             allocation_precedes_parameter_casts=True, allocated_object_return_preserved=True,
                             virtual_override_selection_required=False)
                wrong = dict(allocated_object_return_preserved=False)
            program = proof['actual_program'] = [dict(PC=pc, opcode=op) for pc, op in ops]
            if plan is make:
                program[-2]['stack_after'] = 1
                program[-1].update(stack_before=1, stack_after=0)
            check = self.producer.implementation
            self.assertTrue(check(record, proof, member))
            for row, change in ((conversion, dict(PC=0)), (conversion, dict(original_member=member)),
                                (proof, wrong), (proof, dict(original_calls=proof['original_calls'][::-1]))):
                with self.subTest(rule=plan['rule'], change=change), patch.dict(row, change):
                    self.assertFalse(check(record, proof, member))

    def test_conversion_pair_requires_the_same_wrapper_and_implementation_class(self):
        read, make = self.boolean_pair()
        pair = self.producer.CAP.conversion_pair
        for obj, update in ((read['boxing']['member'], dict(loader='app')),
                            (read['boxing']['member'], dict(descriptor='(I)Ljava/lang/Integer;')),
                            (make['constructor_unbox']['member'], dict(method=12)),
                            (make['constructor_unbox'], dict(primitive_widening=True)),
                            (make['implementation_member'], dict(source_id='another')),
                            (make, dict(instantiated_arguments=['Ljava/lang/Integer;'])),
                            (make['interface'], dict(name='java/util/function/BiFunction')),
                            (make['constructor_unbox']['member'], dict(class_id=5))):
            with self.subTest(update=update), patch.dict(obj, update):
                self.assertFalse(pair(read, make))

    def test_shared_boolean_calls_allow_opposite_order_only_with_exact_sources(self):
        read, make = self.boolean_pair()
        a, b = read['binding_label'], make['binding_label']
        observed, ahead = [8, 3, 7, 39, 9, 186], [10, 3, 7, 39, 11, 186]
        case = dict(group=dict(records=[dict(contract=p) for p in (read, make)]),
                    observed_factories={a: observed}, prefetched_factories={b: dict(after=a, words=ahead)})
        link = self.producer.P
        self.assertEqual(link.factory_diagnostics(case), {a: observed, b: ahead})
        self.assertEqual(link.observed_factories(case), {a: observed})
        for row, change in ((make['source_instructions'][1], dict(code_sha256='9' * 64)),
                            (make['source_instructions'][1], dict(pc=19)),
                            (make, dict(source_instructions=make['source_instructions'][:1])),
                            (make, dict(host=dict(read['host'], class_id=8))),
                            (make, dict(source_instruction=dict(make['source_instruction'], pc=5),
                                        source_instructions=[dict(make['source_instruction'], pc=5),
                                                             make['source_instructions'][1]]))):
            with self.subTest(change=change), patch.dict(row, change), self.assertRaises(ValueError):
                link.factory_diagnostics(case)

    def test_shared_getter_duplicate_and_primary_change_are_rejected(self):
        read, _ = self.boolean_pair()
        getter = self.producer.CAP.GETTER
        self.assertEqual(getter.instruction_origin(read)['host_instructions'], read['source_instructions'])
        self.assertRaises(ValueError, getter.instructions, dict(read, source_instructions=[read['source_instruction']] * 2))
        self.assertRaises(ValueError, getter.instructions, dict(read, source_instruction=read['source_instructions'][1]))

    def test_only_verified_noncapturing_private_lookup_constructors(self):
        plan = self.private_constructor()
        self.assertTrue(self.producer.direct(plan))
        for key, update in (('private_access', dict(hidden_nestmate=False)), ('host', dict(class_id=9)),
                            ('implementation', dict(reference_kind=7)), ('implementation_member', dict(access=1)),
                            ('invocation', dict(target_initialization_at_factory=True)), ('invocation', dict(opcode=184))):
            with self.subTest(key=key), patch.dict(plan[key], update):
                self.assertFalse(self.producer.direct(plan))
        self.assertFalse(self.producer.direct(dict(plan, captures=['Lp/Tag;'])))

    def test_constructor_sam_must_invoke_original_and_return_allocated_reference(self):
        plan = self.private_constructor()
        member = plan['implementation_member']
        sam = dict(code_sha256='sam')
        record = dict(contract=plan, class_file='generated', methods=[{}, {}, sam])
        call = dict(PC=9, opcode=183, original_member=member, normal_Java_envelope=True, constructor_RAX_discarded=True)
        program = [dict(opcode=187), dict(opcode=89), dict(opcode=25), dict(opcode=192),
                   dict(PC=9, opcode=183, stack_after=1), dict(opcode=176, stack_before=1, stack_after=0)]
        proof = dict(verified=True, rule=plan['rule'], generated_Class='generated', actual_SAM_Code_SHA256='sam',
                     actual_program=program, original_calls=[call], constructor_REF8_preserved=True,
                     owner_initialization_at_SAM=True, allocation_precedes_parameter_casts=True,
                     allocated_object_return_preserved=True, virtual_override_selection_required=False)
        self.assertTrue(self.producer.implementation(record, proof, member))
        for row, key, value in ((call, 'PC', 8), (call, 'original_member', dict(member, method=13)),
                                (call, 'constructor_RAX_discarded', False), (proof, 'original_calls', [call, call]),
                                (proof, 'owner_initialization_at_SAM', False), (proof, 'generated_Class', 'other'),
                                (proof, 'allocated_object_return_preserved', False), (sam, 'code_sha256', 'other'),
                                (program[0], 'opcode', 1), (program[-1], 'opcode', 177), (program[-2], 'stack_after', 0)):
            with self.subTest(key=key), patch.dict(row, {key: value}):
                self.assertFalse(self.producer.implementation(record, proof, member))

    def test_selection_retains_predecessor_and_rejects_duplicate_dispatch(self):
        installed = dict(selected_dispatch_tables={'1': 'old'})
        extra = dict(selected_dispatch_tables={'2': 'new'})
        dispatch = dict(closure=dict(all_imports_resolved=True), deferred_calls={}, plan=dict(additions=extra))
        updated = self.producer.selected_calls(installed, dispatch)
        self.assertEqual(updated['selected_dispatch_tables'], {'1': 'old', '2': 'new'})
        self.assertEqual(installed['selected_dispatch_tables'], {'1': 'old'})
        with self.assertRaisesRegex(ValueError, 'Repeated installed'):
            self.producer.selected_calls(updated, dispatch)
        with self.assertRaisesRegex(ValueError, 'Incomplete installed'):
            self.producer.selected_calls(installed, dict(dispatch, receiver_pruning=True))

    def test_shared_row_must_belong_to_an_actual_caller(self):
        producer = self.producer
        label = 'boom_batch_call_12_7_186'
        plan = dict(host=dict(class_id=12), constant=7, binding_label=label)
        words = [32, 3, 12, 43, 7, 186]
        diagnostic = dict(row=32, canonical_symbol=label, DWORDs=words)
        positions = [dict(method=42, pc=5), dict(method=43, pc=12)]
        with patch.object(producer.CAP.PROFILE, 'instructions', return_value=positions):
            self.assertEqual(producer.origins(plan, words, diagnostic), positions)
            foreign = [32, 3, 12, 44, 7, 186]
            with self.assertRaisesRegex(ValueError, 'outside the original'):
                producer.origins(plan, foreign, dict(diagnostic, DWORDs=foreign))
            with self.assertRaisesRegex(ValueError, 'outside the original'):
                producer.origins(plan, words, dict(diagnostic, row=31))

    def test_observed_binding_follows_nested_constants_in_the_same_factory_group(self):
        outer, inner = 'outer', 'inner'
        ctor = dict(original_member=dict(method=9))
        target = dict(original_member=dict(method=43), entry_sha256='entry', body_sha256='body')
        expected = dict(plan=dict(binding_label=outer, implementation=dict(reference_kind=6), captures=[]),
                        callers=[dict(method=12)], target=target)
        observed = dict(contract=expected['plan'], methods=[{}, {}, dict(code_sha256='sam')],
                        object_constructor=ctor['original_member'])
        proof = dict(target_original_normal_entry='boom_m43', invocation_opcode=184, actual_SAM_Code_sha256='sam')
        group = dict(records=[dict(contract=dict(binding_label=inner)), observed],
                     selected_callers=[dict(binding=inner), dict(binding=outer, instructions=expected['callers'])],
                     targets=[dict(binding=inner), dict(binding=outer, original_targets=[ctor, target])],
                     renderer=dict(backend_proofs=[dict(proof, invocation_opcode=185), proof]), guards=dict(sites=6))
        self.assertEqual(self.producer.confirm(group, expected, nested={inner}), outer)
        for labels in (set(), {'wrong'}, {outer}):
            with self.assertRaisesRegex(ValueError, 'factory bindings'):
                self.producer.confirm(group, expected, nested=labels)
        for update in (dict(targets=list(reversed(group['targets']))), dict(guards=dict(sites=3)),
                       dict(renderer=dict(backend_proofs=[proof]))):
            with self.assertRaisesRegex(ValueError, 'Different generated'):
                self.producer.confirm(dict(group, **update), expected, nested={inner})

    def test_generated_target_and_object_constructor_are_distinct_proofs(self):
        label = 'boom_batch_call_12_7_186'
        expected = dict(plan=dict(binding_label=label, implementation=dict(reference_kind=6), captures=[]),
                        callers=[dict(method=42)],
                        target=dict(original_member=dict(method=53), entry_sha256='entry', body_sha256='body'))
        ctor = dict(original_member=dict(method=9))
        methods = [dict(code_sha256=k) for k in ('ctor', 'create', 'sam')]
        record = dict(contract=expected['plan'], methods=methods, object_constructor=ctor['original_member'])
        proof = dict(target_original_normal_entry='boom_m53', invocation_opcode=184, actual_SAM_Code_sha256='sam')
        target = expected['target'].copy()
        group = dict(records=[record], renderer=dict(backend_proofs=[proof]), guards=dict(sites=3),
                     selected_callers=[dict(binding=label, instructions=expected['callers'])],
                     targets=[dict(binding=label, original_targets=[ctor, target])])
        self.assertEqual(self.producer.confirm(group, expected), label)
        for row, key, value in ((ctor, 'original_member', dict(method=8)), (target, 'body_sha256', 'other'),
                                (proof, 'target_original_normal_entry', 'boom_m53_body'),
                                (proof, 'invocation_opcode', 182), (proof, 'actual_SAM_Code_sha256', 'other')):
            with patch.dict(row, {key: value}), self.assertRaisesRegex(ValueError, 'Different generated'):
                self.producer.confirm(group, expected)

    def test_symbols_alone_cannot_trigger_relaunch(self):
        with patch.object(A.R, 'load', return_value=dict(status='factory_symbols_paired', factory_symbols='pair')), \
                patch.object(P.B, '_load') as load:
            self.assertIsNone(A.follow_up('image', Path('entry'), 'feedback'))
            load.assert_not_called()


class DemandFactories(unittest.TestCase):
    @staticmethod
    def generated():
        return dict(type_id=7, contract=dict(binding_label='boom_batch_call_2_4_186', sam_name='accept'),
                    methods=[dict(id=uid, class_id=7, name=name)
                             for uid, name in enumerate(('<init>', '$capture', 'accept'), 30)],
                    layout=dict(fields=[dict(id=8)]))

    def test_generated_exports_include_capture_storage_and_all_bodies(self):
        record = self.generated()
        names = FACTORIES.exports([record])
        self.assertEqual(len(names), 12)
        self.assertTrue({'boom_m30', 'boom_m31_body', 'boom_m32_body', 'boom_field_map8',
                         'boom_batch_field_record8', 'boom_batch_call_2_4_186'} <= names)
        with self.assertRaises(ValueError):
            FACTORIES.exports([record, record])
        record['methods'][-1]['name'] = 'wrong'
        with self.assertRaises(ValueError):
            FACTORIES.exports([record])

    def test_trace_append_is_exact(self):
        record = self.generated()
        labels = [f'boom_trace_method{uid}' for uid in range(30, 33)]
        unit = dict(complete_COFF_equal=True, add_imports=['boom_t7'], add_exports=labels, removed_imports=[])
        self.assertEqual(FACTORIES.trace_symbols(unit, [record])['exports'], labels)
        for change in (dict(add_exports=labels[:-1]), dict(add_imports=['boom_t8']),
                       dict(removed_imports=['boom_t1']), dict(complete_COFF_equal=False)):
            with self.assertRaises(ValueError):
                FACTORIES.trace_symbols(dict(unit, **change), [record])

    def test_original_site_identity_covers_both_calls_and_implementation(self):
        label = 'boom_batch_call_2_4_186'
        site = dict(class_id=2, constant=4, target=12, implementation={'reference_kind': 6},
                    positions=[dict(caller=10, PC=p) for p in (5, 10)])
        plan = dict(binding_label=label, host=dict(class_id=2), constant=4,
                    implementation=site['implementation'], implementation_member=dict(method=12))
        with patch.object(FACTORIES.CAP.PROFILE, 'instructions',
                          return_value=[dict(method=10, pc=p) for p in (5, 10)]):
            FACTORIES.original_calls(label, site, plan)
            for change in (dict(positions=site['positions'] * 2), dict(positions=[dict(caller=10, PC=1)]),
                           dict(target=11), dict(constant=3), dict(implementation={'reference_kind': 5})):
                with self.assertRaises(ValueError):
                    FACTORIES.original_calls(label, dict(site, **change), plan)

    def test_deferred_site_never_hides_invalid_source(self):
        unsupported = dict(deferred='no-original-code')
        self.assertEqual(FACTORIES.classify(None, None, ['a'], {'a': unsupported}),
                         ([], {'a': 'no-original-code'}))
        with patch.object(FACTORIES.CAP, 'site', side_effect=ValueError('bad source')), \
                self.assertRaisesRegex(ValueError, 'bad source'):
            FACTORIES.classify(SimpleNamespace(classes=[{}]), None, ['a'],
                               {'a': dict(class_id=0, constant=1, target=7)})


class UnboundGetters(unittest.TestCase):
    G = FACTORIES.CAP.GETTER

    def test_package_private_receivers_need_same_loader_and_source(self):
        source = dict(loader='app', source_id='server')
        host = dict(name='pkg/Caller', origin=source)
        owner = dict(name='pkg/Box', origin=source, access=0)
        self.assertTrue(self.G.accessible(host, owner))
        for other in (dict(name='other/Box'), dict(origin=dict(source, loader='child')),
                      dict(origin=dict(source, source_id='library'))):
            self.assertFalse(self.G.accessible(host, dict(owner, **other)))
        self.assertTrue(self.G.accessible(host, dict(owner, name='other/Public', access=1)))

    def test_class_query_signature_is_exact(self):
        g = self.G
        raw = SimpleNamespace(cp=[None, (18, (0, 2)), (12, (3, 4))],
                              text=lambda i: '()L' + g.PREDICATE + ';')
        handle = dict(reference_kind=5, interface=False, owner='java/lang/Class', name='isInterface', descriptor='()Z')
        self.assertTrue(g.candidate(raw, 1, handle))
        for changed in (dict(reference_kind=6), dict(interface=True), dict(name='isArray'),
                        dict(owner='other/Class'), dict(descriptor='()I')):
            self.assertFalse(g.candidate(raw, 1, dict(handle, **changed)))
        raw.text = lambda i: g.I.FACTORY
        self.assertFalse(g.candidate(raw, 1, handle))
        self.assertTrue(g.candidate(raw, 1, dict(handle, descriptor='()J', owner='pkg/Box', name='get')))

    def test_class_query_cannot_change_operation_or_unit(self):
        import json
        import zipfile
        member = dict(method=41, class_id=13, class_sha256='0' * 64, name='isInterface',
                      descriptor='()Z', access=0x101)
        native = dict(member, operation=1, assembly_unit=0)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'pool.zip'

            def query(rows):
                with zipfile.ZipFile(path, 'w') as archive:
                    archive.writestr('methods.jsonl', ''.join(json.dumps(r) + '\n' for r in rows))
                pool = dict(index=P.B.artifact(path), units=[{}])
                return self.G.query_entry(SimpleNamespace(summary=dict(class_literals=pool)), member)

            self.assertEqual(query([native]), native)
            for rows in ([], [native] * 2, [dict(native, operation=2)], [dict(native, assembly_unit=1)],
                         [dict(native, assembly_unit=False)], [dict(native, name='isArray')]):
                with self.assertRaises(ValueError):
                    query(rows)

    def test_default_predicate_requires_exact_forwarding_code(self):
        g = self.G
        cls = dict(name=g.PREDICATE, access=0x601, origin=dict(loader='app'), method_ids=[8])
        parent = dict(name='java/util/function/Predicate', origin=dict(source_id='jdk:java.base'))
        member = dict(owner=g.PREDICATE, name='apply', descriptor='(Ljava/lang/Object;)Z', interface=True)
        raw = SimpleNamespace(interfaces=[parent['name']], methods=[8], member=lambda cp: member)
        sources = SimpleNamespace(raw=lambda c: raw, lookup=lambda loader, name: parent)
        forward = dict(method=8, access=1, code_sha256='a' * 64)

        def declaration(_, owner, name, desc):
            return forward if name == 'test' and owner == cls else dict(access=0x401)

        code = bytes.fromhex('2a2bb900010200ac')
        with patch.object(g.C, 'source_member', side_effect=declaration):
            raw.code = lambda m: dict(bytes=code)
            self.assertEqual(g.predicate_default(sources, cls), forward)
            raw.code = lambda m: dict(bytes=code[:-1] + b'\xb0')
            with self.assertRaises(ValueError):
                g.predicate_default(sources, cls)
            raw.code = lambda m: dict(bytes=code)
            member['name'] = 'test'
            with self.assertRaises(ValueError):
                g.predicate_default(sources, cls)

    def test_query_enqueues_only_uncompiled_default(self):
        src = SimpleNamespace(classes={1: {}, 2: dict(method_ids=[5])}, raw=lambda c: None)
        selected = dict(selected_methods={})
        impl = dict(owner='java/lang/Class')
        site = dict(class_id=1, constant=9, implementation=impl, target=4, deferred='no-original-code')
        plan = dict(binding_label='label', implementation=impl,
                    predicate_default=dict(class_id=2, method=5, code_sha256='default'))
        getter = SimpleNamespace(candidate=lambda *a: True, site=lambda *a: plan,
                                 installed_query=lambda *a: dict(method=4))
        method = dict(UID=5, Code_SHA256='default', already_selected_Code=False)
        code = SimpleNamespace(_method=lambda *a: (method, None, b'code'))
        entry = SimpleNamespace(D=SimpleNamespace(CODE=code), _requests=lambda rows: [dict(method_id=5)])
        request = dict(method_id=5)
        with patch.object(IMPLICIT.B, '_load', return_value=getter):
            sites = dict(label=site.copy(), other=dict(site, implementation=dict(owner='pkg/Other')))
            self.assertEqual(IMPLICIT.query_defaults(entry, src, selected, {}, sites), [request])
            self.assertNotIn('deferred', sites['label'])
            self.assertEqual(sites['other']['deferred'], 'no-original-code')
            self.assertEqual(IMPLICIT.query_defaults(entry, src, selected, {5: request}, dict(label=site.copy())), [])
            for compiled, bad in (({5: {}}, site), ({}, dict(site, target=9))):
                with self.assertRaises(ValueError):
                    IMPLICIT.query_defaults(entry, src, selected, compiled, dict(label=bad.copy()))

    def test_getter_assembly_cast_and_conversion_order(self):
        g = self.G
        getter = dict(class_id=1, method=9, owner='pkg/Box', name='get', descriptor='()J')
        value = dict(class_id=2, method=10, owner='java/lang/Long', name='valueOf', descriptor='(J)' + g.LONG)
        plan = dict(implementation_member=getter, host=dict(origin=dict(loader='app')),
                    instantiated_arguments=['Lpkg/Box;'], boxing=dict(member=value))
        record = dict(contract=plan, methods=[dict(id=12)])
        sources = SimpleNamespace(classes={1: dict(name='pkg/Box'), 2: dict(name='java/lang/Long')},
                                  ty=lambda *args: dict(id=1))
        raw = SimpleNamespace(class_name=lambda cp: getter['owner'],
                              member=lambda cp: dict({2: getter, 3: value}[cp], interface=False))
        with patch.object(g.C, 'source_member', side_effect=lambda s, c, n, d: getter if n == 'get' else value):
            code = bytes.fromhex('1901c00001b60002b80003b0')
            text, report = g.lower(record, sources, raw, code)
            self.assertTrue(report['full_width_long'])
            self.assertEqual([op['PC'] for op in report['original_calls']], [5, 8])
            parts = ['call boom_runtime_cast', 'jz lambda_m12_null', 'lea rdx,boom_layout1',
                     'call boom_object_check', 'call boom_m9', f'mov QWORD PTR [rsp+{g.T.STACK_BASE}],rax',
                     'call boom_class_ensure32', f'mov rax,QWORD PTR [rsp+{g.T.STACK_BASE}]', 'call boom_m10']
            pos = 0
            for part in parts:
                pos = text.index(part, pos) + len(part)
            with self.assertRaises(ValueError):
                g.lower(record, sources, raw, b'\x19\x00' + code[2:])
            # A Boolean value uses the low bit, and must survive the class initialization call.
            getter['descriptor'] = '()Z'
            value.update(owner='java/lang/Boolean', descriptor='(Z)' + g.BOOLEAN)
            sources.classes[2]['name'] = value['owner']
            text, report = g.lower(record, sources, raw, code)
            self.assertFalse(report['full_width_long'])
            self.assertIn('call boom_m9\n and eax,1\n mov QWORD PTR', text)
            self.assertLess(text.index('call boom_class_ensure32'), text.index('call boom_m10'))
            del plan['boxing']
            getter.update(name='get', descriptor='()Z')
            text, report = g.lower(record, sources, raw, code[:8] + b'\xac')
            self.assertIn('call boom_m9\n and eax,1', text)
            self.assertFalse(report['full_width_long'])
            self.assertNotIn('call boom_class_ensure32', text)

    def test_in_memory_frame_source_requires_size_and_digest(self):
        from hashlib import sha256
        original = b'trace rows'
        digest = dict(size=len(original), sha256=sha256(original).hexdigest())
        unit = dict(assembly=dict(digest=digest))
        edit = FACTORIES.FRAMES.Edit(unit, original=original)
        self.assertEqual(edit.text, original.decode())
        for changed in (original[:-1], b'trace rowx', bytearray(original)):
            with self.assertRaises(ValueError):
                FACTORIES.FRAMES.Edit(unit, original=changed)


class DemandObjects(unittest.TestCase):
    L = P.B._load('boom-aot-demand-link')

    def test_constructor_model_matches_only_residual_entries(self):
        model = dict(rows=[dict(symbol='boom_m1'), dict(symbol='boom_m9')])
        prior = dict(role=self.L.CTOR, removed=['boom_m1'])
        physical = {'boom_m9', 'boom_unselected_original_constructor_stop'}
        reduced = self.L.constructor_model(model, prior, physical)
        self.assertEqual(reduced['rows'], [dict(symbol='boom_m9')])
        self.assertEqual(len(model['rows']), 2)
        for bad in ([], ['boom_m9'], ['boom_m1', 'boom_m1'], ['boom_m1', 'boom_m2']):
            with self.assertRaises(ValueError):
                self.L.constructor_model(model, dict(prior, removed=bad), physical)

    def test_method_and_initializer_retire_only_exact_diagnostic_rows(self):
        def body(symbol, index):
            return (f'PUBLIC {symbol}\n{symbol} PROC\n lea rdx,boom_diagnostic_row{index}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{symbol} ENDP\n')

        method = 'boom_m31'
        init = 'boom_batch_initialize_4'
        rows = ('boom_diagnostic_row13 DWORD 13,1,7,31,0,0\n QWORD 0\n'
                'boom_diagnostic_row47 DWORD 47,5,4,0,0,0\n QWORD 0\n')
        base = body(method, 13) + body('boom_m88', 2) + body(init, 47) + rows
        data = {31: dict(name='read', Class=7)}
        thunks = {init: 4}
        args = ([method, init], data, thunks)
        after, proof = self.L.retirement(self.L.ORDINARY, base, *args)
        self.assertEqual(after.decode(), body('boom_m88', 2) + rows)
        self.assertEqual(self.L.B.BANKS.ORDINARY.restore(after.decode(), proof), base)
        for bad in (base.replace('13,1,7', '13,1,8'), base.replace('47,5,4', '47,1,4'),
                    base.replace('47,5,4', '48,5,4'), base + rows, base[:-len(rows)]):
            with self.assertRaises(ValueError):
                self.L.retirement(self.L.ORDINARY, bad, *args)
        for names in ([method], [init, method, method], [init, 'boom_m88']):
            with self.assertRaises(ValueError):
                self.L.retirement(self.L.ORDINARY, base, names, data, thunks)

    def test_symbol_projection_retains_existing_references(self):
        stop = dict(role=self.L.ORDINARY, previous='old', object='new', removed_exports=['boom_m1'],
                    add_exports=[], add_imports=[], removed_imports=[], complete_COFF_equal=True)
        method = dict(role='demand-methods', exports=['boom_m1', 'boom_m1_body'], object='methods')
        with patch.object(self.L, 'checked', side_effect=lambda p: p), \
                patch.object(self.L.B.COFF, 'link_symbols', return_value=({'keep', 'boom_m1'}, {'trace'})):
            units, owners = self.L.symbol_projection([stop], [method], ['boom_m1'])
            self.assertEqual(units[0]['exports'], {'keep'})
            self.assertEqual(units[0]['imports'], {'trace'})
            self.assertEqual(owners, dict(boom_m1='methods', boom_m1_body='methods'))
            for replacements, additions in (([stop], []), ([stop], [dict(method, role='calls')]),
                    ([stop], [method, method]), ([dict(stop, removed_imports=['trace'])], [method]),
                    ([dict(stop, removed_exports=['missing'])], [method])):
                with self.assertRaises(ValueError):
                    self.L.symbol_projection(replacements, additions, ['boom_m1'])

    def test_insufficient_space_for_unseen_pack_does_not_start_assembler(self):
        with patch.object(self.L, 'checked'), patch.object(self.L.C, 'candidates', return_value=[]), \
                patch.object(self.L.shutil, 'disk_usage', return_value=SimpleNamespace(free=self.L.RESERVE)), \
                patch.object(self.L.F, 'pair_adapter') as assemble:
            result = self.L.pair_pack(None, dict(digest='ml'), b'code', [], [])
            self.assertEqual(result['deferred'], 'disk_space')
            self.assertGreater(result['required_bytes'], self.L.RESERVE)
            assemble.assert_not_called()

    def test_changed_cached_pack_is_never_selected(self):
        with patch.object(self.L, 'checked'), patch.object(self.L.C, 'candidates',
                return_value=[('x', dict(exports=[], imports=[])), ('y', dict(exports=['m'], imports=[]))]), \
                patch.object(self.L, 'check_pack'), patch.object(self.L.F, 'pair_adapter') as assemble:
            result = self.L.pair_pack(None, dict(digest='ml'), b'code', ['m'], [])
            self.assertEqual(result['reused_from'], 'y')
            assemble.assert_not_called()

    def test_static_bindings_require_exact_field_bytes_on_installed_page(self):
        admit = self.L.B._load('original-static-field-admission')
        row = dict(id=1027, class_id=5, field_index=2, access=9, address_map=None, reference=True,
                   kind=9, name_offset=17, name_units=3, storage_bytes=8)
        symbols = {'boom_java_unsafe_field_page1': 72}
        expected = struct.pack('<8I2Q2IQ', *admit._field_record(row))
        image = SimpleNamespace(at=lambda rva, n: expected if (rva, n) == (72 + 3 * 64, 64) else bytes(n))
        with patch.object(admit, '_project', side_effect=lambda classes, batches, old, match, digest: match(row)):
            def project():
                return admit.project_image([], [], {}, image, symbols, source_sha256='x')

            self.assertEqual(project()['offset'], 192)
            row['name_units'] = 4
            with self.assertRaisesRegex(ValueError, 'Field64'):
                project()
            row['name_units'] = 3
            symbols.clear()
            with self.assertRaisesRegex(ValueError, 'Field64'):
                project()

    def test_only_verified_diagnostic_banks_can_lose_symbols(self):
        key = dict(role=self.L.ORDINARY, source='x', source_bytes=1, assembler=dict(sha256='ml'))
        pair = dict(assembler_sha256='ml', projected_sha256='x', source_bytes=1, object_bytes=2,
                    object_sha256=['obj', 'canonical'], normalized_sha256='a', paired_sha256='a')
        obj = dict(digest=dict(sha256='obj', size=2))
        unit = dict(previous='old', role=key['role'], streamed_pair=pair, complete_COFF_equal=True,
                    projected_sha256='x', object=obj, logs=[], removed_exports=['gone'],
                    add_exports=[], add_imports=[], removed_imports=[])
        with patch.object(CACHE, 'local'), patch.object(CACHE, 'checked', side_effect=lambda r: r), \
                patch.object(CACHE.B.PAIR, '_normalized', return_value='a'), \
                patch.object(CACHE.B.COFF, 'link_symbols',
                             side_effect=lambda ref: ({'keep', 'gone'} if ref == 'old' else {'keep'}, set())):
            CACHE.verify_unit(key, 'old', unit, retire=['gone'])
            for role, names in ((key['role'], []), (key['role'], ['keep']), ('other', ['gone'])):
                with self.assertRaisesRegex(ValueError, 'symbol changes'):
                    CACHE.verify_unit(dict(key, role=role), 'old', dict(unit, role=role), retire=names)


class DemandIndex(unittest.TestCase):
    def test_repeated_inputs_preserve_order_and_conflicts(self):
        first, second = dict(path='x', digest='a'), dict(path='y', digest='b')
        self.assertEqual(ADAPTERS.distinct_inputs([first, second, first.copy()]), [first, second])
        with self.assertRaisesRegex(ValueError, 'Conflicting'):
            ADAPTERS.distinct_inputs([first, dict(first, digest='different')])

    def test_one_map_scan_checks_physical_inputs_after_launch(self):
        build = dict(current_link_map='map', runtime='dll', objects=[dict(path='bank'), dict(path='other')])
        banks = {'bank': 'ordinary'}
        with patch.object(DEMAND.B, 'active_providers', return_value=({'boom_x'}, {'boom_stop'})) as scan, \
                patch.object(DEMAND, 'checked') as verify:
            index = DEMAND.ProviderIndex(build, banks)
            self.assertEqual(index({'boom_x', 'missing'}), ({'boom_x'}, set()))
            self.assertEqual(index({'boom_stop'}), (set(), {'boom_stop'}))
            index.verify()
            scan.assert_called_once_with(build, banks, None)
            self.assertEqual([call.args[0] for call in verify.call_args_list], ['map', 'dll', dict(path='bank')])

    def test_multiple_readers_share_bytes_but_not_decoded_rows(self):
        dispatch = ADAPTERS.A.T.D
        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / 'index.zip'
            with dispatch.zipfile.ZipFile(path, 'w') as archive:
                archive.writestr('sites.jsonl', '{"label":"call","diagnostic":null,"table":7,"assembly_unit":0}')
                archive.writestr('tables.jsonl', '{"id":7,"diagnostic":null,"assembly_unit":0}')
            contract = dispatch.IndexedSummary(dict(index=dict(path=str(path))))
            with patch.object(dispatch.zipfile, 'ZipFile', side_effect=AssertionError):
                first = dispatch.Dispatch(contract, None)
                first.site('call')['table'] = 0
                first.table(7)['id'] = 0
                second = dispatch.Dispatch(contract, None)
                self.assertEqual(second.site('call')['table'], 7)
                self.assertEqual(second.table(7)['id'], 7)
                contract['index']['path'] = 'other'
                with self.assertRaisesRegex(ValueError, 'Different dispatch'):
                    dispatch.Dispatch(contract, None).load()


class ResourceBinding(unittest.TestCase):
    def setUp(self):
        home = Path('previous') / 'jdk'
        key = str(home / 'lib/modules')
        words = H.R.utf16(key)
        self.model = dict(java_home=str(home), exact_modules_key=key, exact_modules_UTF16=words)
        self.source = ('boom_main_jimage_modules_key LABEL WORD\n' + H.words(words) +
                       ' WORD 0\n mov QWORD PTR [mj_bootstrap_job+16],' + str(len(words)) + '\n ret\n')

    def test_new_path_and_exact_inverse(self):
        path = Path('移动的目录\U0001f600') / '运行时'
        text, model = H.rebind_owner(self.source, self.model, path)
        units = len(str(path / 'lib/modules').encode('utf-16-le')) // 2
        self.assertEqual(len(model['exact_modules_UTF16']), units)
        self.assertIn(f'[mj_bootstrap_job+16],{units}\n', text)
        self.assertEqual(H.rebind_owner(text, model, self.model['java_home']), (self.source, self.model))

    def test_ambiguous_or_missing_native_key(self):
        for source in (self.source * 2, self.source.replace('modules_key', 'other_key'),
                       self.source.replace('job+16', 'job+8')):
            with self.assertRaises(ValueError):
                H.rebind_owner(source, self.model, 'new')

    def test_stale_utf16_model(self):
        with self.assertRaises(ValueError):
            H.rebind_owner(self.source, dict(self.model, exact_modules_UTF16=[]), 'new')

    def test_invalid_runtime_paths(self):
        for home in ('wrong\0home', 'x' * 32768):
            with self.assertRaises(ValueError):
                H.rebind_owner(self.source, self.model, home)

    def test_classpath_order_and_repeats(self):
        server, lib = 'server.jar', 'lib.jar'
        files = {H.B.SERVER: dict(path=server), 'library': dict(path=lib)}
        profile = dict(class_path=';'.join((server, lib, lib)), java_home='jdk', library_path='jdk')
        with patch.object(H.B.PROVIDER, 'cache_path', return_value=Path(__file__).parent), \
                patch.object(H.R, 'destination', side_effect=lambda path: path), \
                patch.object(H, 'local', side_effect=lambda ref: dict(path='new/' + ref['path'])):
            current, refs = H.paths(profile, files)
            self.assertEqual(current['class_path'], 'new/server.jar;new/lib.jar;new/lib.jar')
            self.assertEqual(refs[1], refs[2])
            for invalid in ('lib.jar;server.jar', 'server.jar;untracked.jar', 'server.jar;'):
                with self.assertRaises(ValueError):
                    H.paths(dict(profile, class_path=invalid), files)


def image():
    obj = P.Image.__new__(P.Image)
    obj.base = 0x140000000
    obj.data = bytearray(1536)
    obj.sections = [dict(rva=rva, virtual_size=512, size=512, offset=rva - 512, flags=flags)
                    for rva, flags in [(512, 0x60000000), (1024, 0x40000000), (1536, 0xc0000000)]]
    return obj


class Imports(unittest.TestCase):
    def setUp(self):
        obj = self.obj = image()
        obj.directories = [(0, 0), (1024, 40)]
        struct.pack_into('<5I', obj.data, 512, 1088, 0, 0, 1140, 1120)
        for rva in (1088, 1120):
            struct.pack_into('<Q', obj.data, obj.offset(rva), 1160)
        obj.data[628:641] = b'kernel32.dll\0'
        obj.data[650:656] = b'Sleep\0'
        struct.pack_into('<2si', obj.data, 0, b'\xff\x25', 1120 - 518)
        self.source = dict(dll='KERNEL32.dll', symbol='Sleep', ordinal=None, iat=False)

    def test_iat_and_thunk_share_one_slot(self):
        symbols = {'Sleep': 512}
        imports = {'Sleep': self.source, '__imp_Sleep': dict(self.source, iat=True)}
        self.assertEqual(P.check_imports(self.obj, symbols, imports, set()), 1)
        self.assertEqual(symbols['__imp_Sleep'], 1120)

    def test_wrong_thunk(self):
        self.obj.data[2] ^= 1
        with self.assertRaises(ValueError):
            P.check_imports(self.obj, {'Sleep': 512}, {'Sleep': self.source}, set())

    def test_mismatched_named_slot(self):
        self.obj.data[self.obj.offset(1120)] ^= 1
        with self.assertRaises(ValueError):
            self.obj.imports()

    def test_ordinal_and_reserved_bits(self):
        for rva in (1088, 1120):
            struct.pack_into('<Q', self.obj.data, self.obj.offset(rva), 0x8000000000000025)
        self.assertEqual(self.obj.imports(), {('kernel32.dll', 37): 1120})
        for rva in (1088, 1120):
            self.obj.data[self.obj.offset(rva) + 3] ^= 1
        with self.assertRaises(ValueError):
            self.obj.imports()

    def test_unaccounted_import(self):
        with self.assertRaises(ValueError):
            P.check_imports(self.obj, {}, {}, set())

    def test_short_section(self):
        self.obj.sections[1]['size'] = 101
        with self.assertRaises(ValueError):
            self.obj.imports()


class MachineBytes(unittest.TestCase):
    def setUp(self):
        obj = self.obj = image()
        # An exported x64 call site with REL32, ADDR32NB and ADDR64 references.
        data = b'\xe8' + bytes(4) + b'\xc3' + struct.pack('<IQ', 4, 8)
        relocs = b''.join(struct.pack('<IIH', off, 1, kind) for off, kind in [(1, 4), (6, 3), (10, 1)])
        symbols = b''.join(struct.pack('<8sIhHBB', name, 0, section, 0, 2, 0)
                           for name, section in [(b'entry', 1), (b'target', 0)])
        header = struct.pack('<HHIIIHH', 0x8664, 1, 0, 60 + len(data) + len(relocs), 2, 0, 0)
        section = struct.pack('<8s6I2HI', b'.text', 0, 0, len(data), 60, 60 + len(data), 0, 3, 0, 0x60000020)
        self.raw = header + section + data + relocs + symbols + struct.pack('<I', 4)
        self.names = dict(entry=512, target=664)
        struct.pack_into('<BiBIQ', obj.data, 0, 0xe8, 664 - 517, 0xc3, 668, obj.base + 672)

    def test_all_relocations(self):
        self.assertEqual(P.materialize(self.obj, self.raw, self.names),
                         dict(sections=1, frames=0, relocations=3, external=3))

    def test_modified_instruction_or_address(self):
        for offset in (1, 5, 7, 12):
            self.obj.data[offset] ^= 1
            with self.assertRaisesRegex(ValueError, 'Different linked bytes'):
                P.materialize(self.obj, self.raw, self.names)
            self.obj.data[offset] ^= 1

    def test_missing_symbol(self):
        with self.assertRaisesRegex(ValueError, 'Missing named'):
            P.materialize(self.obj, self.raw, dict(entry=512))

    def test_section_permissions(self):
        self.obj.sections[0]['flags'] |= 0x80000000
        with self.assertRaisesRegex(ValueError, 'section access'):
            P.materialize(self.obj, self.raw, self.names)

    def test_unknown_relocation(self):
        data = bytearray(self.raw)
        struct.pack_into('<H', data, 78 + 8, 10)
        with self.assertRaisesRegex(ValueError, 'Unsupported reference'):
            P.materialize(self.obj, data, self.names)

    def test_noncanonical_overlapping_relocations(self):
        data = bytearray(self.raw)
        struct.pack_into('<I', data, 78 + 10, 4)
        with self.assertRaisesRegex(ValueError, 'Overlapping'):
            P.materialize(self.obj, data, self.names)

    def test_repeated_pdata_owner(self):
        raw = bytes(12) + b''.join(struct.pack('<IIH', 4 * n, n, 3) for n in range(3))
        self.obj.unwind = {512: (538, 1024)}
        sections = {1: dict(name='.text', size=1, start=0, flags=0x60000000, rel=0, count=0),
                    2: dict(name='.xdata', size=1, start=0, flags=0x40000000, rel=0, count=0),
                    3: dict(name='.pdata', size=12, start=0, rel=12, count=3)}
        self.obj.data[0] = 0
        owners = set()
        with patch.object(P, 'parse_object', return_value=(sections, [(1, 0), (1, 26), (2, 0)], {1: 512})):
            self.assertEqual(P.materialize(self.obj, raw, {}, owners)['frames'], 1)
            with self.assertRaisesRegex(ValueError, 'Duplicate runtime function'):
                P.materialize(self.obj, raw, {}, owners)


class ClassTable(unittest.TestCase):
    def setUp(self):
        self.obj = image()
        self.symbols = {P.CLASSES.SLOTS: 1024, P.CLASSES.REPORT: 1536, P.CLASSES.COLLECT: 520,
                        'boom_class1': 1664, 'boom_class8': 1728}
        for i, cid in enumerate((1, 8)):
            pos = self.symbols['boom_class' + str(cid)]
            struct.pack_into('<Q', self.obj.data, 512 + i * 8, self.obj.base + pos)
            struct.pack_into('<4IQ2I', self.obj.data, pos - 512, 0x434c4153, 2, 0, 0, self.obj.base + 512, cid, 0)

    def test_actual_addresses(self):
        self.assertEqual(P.class_directory(self.obj, self.symbols, 2), {'1': 1664, '8': 1728})

    def test_repeated_class(self):
        self.obj.data[520:528] = self.obj.data[512:520]
        with self.assertRaisesRegex(ValueError, 'Duplicate'):
            P.class_directory(self.obj, self.symbols, 2)

    def test_mismatched_descriptor(self):
        self.symbols['boom_class1'] += 8
        with self.assertRaisesRegex(ValueError, 'Wrong relocated'):
            P.class_directory(self.obj, self.symbols, 2)

    def test_mutable_directory(self):
        self.obj.sections[1]['flags'] |= 0x80000000
        with self.assertRaisesRegex(ValueError, 'Mutable'):
            P.class_directory(self.obj, self.symbols, 2)


class CallerFrames(unittest.TestCase):
    walk = P.B._load('boom-aot-caller-frames')

    def setUp(self):
        self.first = (90, 5, 6, 21)
        self.later = (93, 7, 9, 20)
        self.frames = [self.first, self.later]
        self.table = self.walk.sparse([self.first], [self.later], 94)
        self.data = bytearray(512)
        self.data[16:48] = self.table
        self.section = dict(flags=0x40000000)
        self.image = SimpleNamespace(base=4096, at=lambda rva, n: self.data[rva:rva+n],
                                     virtual_section=lambda *_: self.section)
        self.symbols = {self.walk.H.TABLE: 16, 'boom_trace_methods': 128, 'boom_t5': 308, 'boom_t7': 320}
        for uid, cid, size, flags in self.frames:
            site = 128 + (uid - 89) * 32
            self.symbols['boom_trace_method' + str(uid)] = site
            struct.pack_into('<IIQIIQ', self.data, site, uid, flags, 4096 + self.symbols['boom_t' + str(cid)],
                             size, cid, 0)

    def check(self):
        self.walk.check_table(self.image, self.symbols, self.table, 1, self.frames)

    def test_caller_tables_belong_to_exactly_one_generation(self):
        empty = dict(units=[dict(role='some-other-table')])
        caller = dict(role=self.walk.H.ROLE)
        populated = dict(units=[caller], caller_frames=dict(added=3))
        self.assertIsNone(self.walk.provider(empty, empty))
        self.assertIs(self.walk.provider(populated, empty), populated)
        self.assertIs(self.walk.provider(empty, populated), populated)
        self.assertRaises(ValueError, self.walk.provider, populated, populated)
        for invalid in (dict(units=[caller]), dict(populated, units=[]), dict(populated, units=[caller, caller])):
            with self.subTest(invalid=invalid):
                self.assertRaises(ValueError, self.walk.provider, invalid, empty)
                self.assertRaises(ValueError, self.walk.provider, empty, invalid)

    def test_caller_table_header_missing_or_duplicated_is_rejected(self):
        h, w = self.walk.H, self.walk.W
        source = h.assembly(w.runtime_assembly(h.BASE.read_text('utf8')), 1, [self.first], w)
        label = h.TABLE + ' LABEL BYTE\n'
        for replacement in ('', label + label):
            with self.assertRaisesRegex(ValueError, 'Invalid caller lookup header'):
                self.walk.original(source.replace(label, replacement))

    def test_sparse_table_preserves_unavailable_rows(self):
        self.assertEqual(len(self.table), 32)
        self.assertEqual(self.table[8:24], bytes(16))
        self.check()
        for i in (16, 24, 40, 46, 160, 256, 260, 264, 272, 276, 280):
            self.data[i] ^= 1
            with self.subTest(i=i), self.assertRaises(ValueError):
                self.check()
            self.data[i] ^= 1

    def test_require_exact_physical_ordinal_and_readonly_table(self):
        self.section['flags'] |= 0x80000000
        self.assertRaises(ValueError, self.check)
        self.section['flags'] = 0x40000000
        self.symbols['boom_trace_method93'] = 224
        self.assertRaises(ValueError, self.check)

    def test_no_duplicate_unhidden_or_out_of_capacity_method(self):
        for rows in [[self.later, self.later], [self.first], [(94, 7, 9, 20)],
                     [(93, 7, 9, 4)], [(93, 7, 0, 20)], [(93, 7, 9, 148)]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.walk.sparse([self.first], rows, 94)

    def test_extend_checked_kernel_without_admitting_unknown_generator(self):
        h, w = self.walk.H, self.walk.W
        original = h.assembly(w.runtime_assembly(h.BASE.read_text('utf8')), 1, [self.first], w)
        rows = [dict(contract=dict(rule='unknown')),
                dict(type_id=7, contract=dict(rule=sorted(h.RULES)[0]), class_file='class')]
        ns = dict(type_capacity=8, method_capacity=94, all_normal_additions=rows)
        with patch.object(h, 'class_frames', return_value=[self.later]) as verified:
            source, proof, table, frames = self.walk.project(original, ns, lambda path: b'checked')
            verified.assert_called_once_with(rows[1], b'checked', self.walk.B.REPLAY.RAW.Source)
            self.assertEqual(frames, self.frames)
            self.assertEqual(table, self.table)
            self.assertEqual(proof['slots'], 4)
            self.assertIn(b' QWORD 2 DUP(0)\n', source)
            self.assertEqual(source.split(b'.data\n', 1)[1], original.encode('ascii').split(b'.data\n', 1)[1])
            self.assertRaises(ValueError, self.walk.original, original.replace('EQU 6\n', 'EQU 0\n'))
            ns['all_normal_additions'].append(rows[1])
            self.assertRaises(ValueError, self.walk.project, original, ns, lambda path: b'checked')


class IntermediateImages(unittest.TestCase):
    images = P.B._load('boom-aot-intermediate')

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        for paths in (A.R, self.images.R):
            binding = patch.object(paths, 'ROOT', root)
            binding.start()
            self.addCleanup(binding.stop)
        self.root = root / '.boom'
        self.root.mkdir()
        self.base = self.write(self.root, 'base.json', self.pair(self.root))
        self.tool = self.write(self.root, 'tool', b'link')
        self.paths = []

    @staticmethod
    def write(folder, name, value):
        path = folder / name
        if isinstance(value, bytes):
            path.write_bytes(value)
        else:
            A.R.write_json(path, value)
        return A.R.artifact(path)

    def pair(self, folder):
        return dict(EXE=self.write(folder, 'boom-vm-entry.exe', b'image'),
                    current_link_map=self.write(folder, 'boom-vm-entry.map', b'map'))

    def link(self, folder, previous=None, *, lost=False):
        path = folder / 'ordinary-image'
        path.mkdir(parents=True)
        count = A.R.load(previous[0]['candidate'])['guard_sites'] + 1 if previous else 1
        group = [count] if lost else list(range(1, count + 1))
        case = dict(checkpoint=self.write(path, 'checkpoint.json', dict(methods=count, groups=group)))
        if previous:
            owned, execution = previous
            build = A.R.load(owned['candidate'])
            old = A.R.load(build['ordinary_audit'])['feedback']
            observation = dict(verified=True, actual_build=owned['candidate'], execution=execution,
                               actual_PE=A.R.load(execution)['actual_PE'], main_source_row=27, first_diagnostic_row=27)
            case['continuation'] = dict(observation=self.write(path, 'obs.json', observation), previous=old,
                                        prior=A.R.load(old)['checkpoint'], words=[27],
                                        delta=self.write(path, 'delta.json', dict(methods=1, groups=[count])))
        audit = dict(verified=True, guards='guard', parent=self.base, feedback=self.write(path, 'case.json', case))
        build = dict(verified=True, linked=True, inputs_before_after_equal=True, full_game_ready=False,
                     development_only=True, tool='BoomAOT', server_argument='nogui', previous_build=self.base,
                     guard_plan='guard', guard_sites=count, ordinary_audit=self.write(path, 'audit.json', audit),
                     linker=self.tool, translation='translation', runtime=self.tool, libraries=[], objects=[self.tool],
                     link_response=self.write(path, 'link.rsp', b'/BREPRO\n'), main_owner='owner', **self.pair(path))
        candidate = self.write(path, 'verification.json', build)
        return self.images.capture(folder, candidate)

    def executed(self, image, *, code=86, uses=()):
        ref, folder = image['candidate'], image['folder']
        exe = A.R.load(ref)['EXE']
        pe = dict(verified=True, actual_build=ref, EXE=exe, complete_named_relocation_closure=True, inputs=uses)
        value = dict(verified=True, actual_build=ref, actual_PE=self.write(folder, 'pe.json', pe),
                     EXE=exe, Native_executed=True, natural_termination=True, process_exit=code, timed_out=False,
                     account_or_token_files_read=False, full_game_ready=False, input_artifacts_verified_before_and_after=True,
                     checked_after=[], entry_progress_error=None, entry_progress=dict(Main_stages=[1, 1, 0]))
        return image, self.write(folder, 'execution.json', value)

    def test_retire_only_superseded_image_and_map(self):
        old = self.executed(self.link(self.root / 'a'))
        new = self.executed(self.link(self.root / 'b', old))
        note = A.R.load(self.images.retire(old, new))
        self.assertEqual(note['released_bytes'], 8)
        self.assertFalse(any(p.exists() for p in old[0]['files']))
        self.assertTrue(all(p.exists() for p in new[0]['files']))
        for r in [old[0]['candidate'], old[1], self.base, self.tool, note['replay'], *A.R.load(self.base).values()]:
            A.R.checked(r)

    def test_keep_unconfirmed_image_and_non_cumulative_packs(self):
        old = self.executed(self.link(self.root / 'a'))
        for label, code, lost, uses in [('bad-exit', 70, False, []), ('missing', 86, True, []),
                                        ('pinned', 86, False, [A.R.artifact(old[0]['files'][0])])]:
            new = self.executed(self.link(self.root / label, old, lost=lost), code=code, uses=uses)
            with self.subTest(label=label), self.assertRaises(ValueError):
                self.images.retire(old, new)
        self.assertTrue(all(p.exists() for p in old[0]['files']))

    def test_shared_or_changed_output_is_preserved(self):
        old = self.executed(self.link(self.root / 'a'))
        new = self.executed(self.link(self.root / 'b', old))
        exe, index = old[0]['files']
        (self.root / 'shared').hardlink_to(exe)
        self.assertRaises(ValueError, self.images.retire, old, new)
        self.assertTrue(index.exists())
        self.assertIsNone(self.images.capture(self.root, old[0]['candidate']))

        other = self.executed(self.link(self.root / 'c'))
        next_image = self.executed(self.link(self.root / 'd', other))
        other[0]['files'][1].write_bytes(b'changed')
        self.assertRaises(ValueError, self.images.retire, other, next_image)
        self.assertTrue(other[0]['files'][0].exists())

    def test_start_never_claims_input_and_limits_relaunch_path_depth(self):
        entry = self.link(self.root / 'caller')
        pending = [entry]
        seen = []

        def execute(candidate, output, **kwargs):
            output.mkdir()
            recorded = self.executed(pending[-1])
            seen.append(recorded)
            self.paths.append(output)
            return {}, dict(process_exit=86), {}, dict(execution=recorded[1], stop=None)

        def follow(candidate, output, feedback):
            if len(seen) < 3:
                created = self.link(output, seen[-1])
                pending.append(created)
                return dict(candidate=created['candidate'])

        with patch.object(A, '_execute', side_effect=execute), patch.object(A, 'next_batch', return_value=None), \
                patch.object(A, 'follow_up', side_effect=follow), patch.object(A.PE.B, '_load', return_value=self.images):
            result = A.start(entry['candidate'], self.root / 'work', development_prefix=True)
        self.assertEqual(self.paths[2].parent, self.paths[0])
        self.assertEqual(A.R.load(result['retired_intermediate'])['previous'], pending[1]['candidate'])
        for i, owned in enumerate(pending):
            self.assertEqual([p.exists() for p in owned['files']], [i != 1] * 2)


class Execution(unittest.TestCase):
    def test_no_implicit_game_start(self):
        for options in ({}, dict(development_prefix=True, timeout=False), dict(development_prefix=True, timeout=3601)):
            with self.assertRaisesRegex(ValueError, 'bounded timeout'):
                A.start(None, None, **options)

    def test_no_feedback_without_original_main(self):
        status = dict(distinct=False, context={})
        progress = dict(Main_stages=[1, 0, 0], main_context={})
        run = dict(entry_progress_error=None, entry_progress=progress)
        self.assertIsNone(A.next_batch(None, run, {}, status))
        progress['Main_stages'] = [1, 1, 0]
        self.assertIsNone(A.next_batch(None, run, {}, dict(status, distinct=True)))
        self.assertIsNone(A.next_batch(None, run, {}, dict(status, context={'UID': 2})))
        self.assertIsNone(A.next_batch(None, run, {}, None))

    def test_partial_image_is_rejected(self):
        candidate = dict(verified=True, tool='BoomAOT', linked=False)
        with patch.object(P, 'read', return_value=candidate):
            with self.assertRaisesRegex(ValueError, 'linked development'):
                P.verify(None, None)

    def test_no_launcher_on_failed_preflight(self):
        with patch.object(A.R, 'destination', return_value=Path(__file__).with_suffix('.never')), \
                patch.object(A.R, 'load', return_value={'main_owner': 'owner'}), \
                patch.object(A.R, 'inspect', side_effect=ValueError('wrong resources')), \
                patch.object(A.LAUNCH, 'launch') as launch:
            with self.assertRaisesRegex(ValueError, 'wrong resources'):
                A.start({}, None, development_prefix=True)
            launch.assert_not_called()


class Linking(unittest.TestCase):
    def setUp(self):
        self.method = dict(exports=['m'], imports=['call'], complete_COFF_equal=True)
        self.adapter = dict(exports=['call'], imports=['m', 'target'], complete_COFF_equal=True)

    def test_providers_and_replacements(self):
        proof = F.dependencies([self.method], [self.adapter], {'target'}, {'m'})
        self.assertTrue(proof['all_imports_resolved'])
        self.assertEqual(proof['retire'], ['m'])

    def test_diagnostic_target_does_not_count(self):
        proof = F.dependencies([self.method], [self.adapter], set(), {'target'})
        self.assertFalse(proof['all_imports_resolved'])
        self.assertEqual(proof['diagnostic_imports'], ['target'])
        self.assertEqual(proof['absent_imports'], [])

    def test_missing_adapter(self):
        proof = F.dependencies([self.method], [], {'target'}, set())
        self.assertEqual(proof['absent_imports'], ['call'])
        self.assertFalse(proof['all_imports_resolved'])

    def test_duplicate_or_incomplete_pair(self):
        for unit in (self.method, dict(self.adapter, complete_COFF_equal=False),
                     dict(self.adapter, exports=['call', 'call']), dict(self.adapter, exports=['target'])):
            with self.assertRaises(ValueError):
                F.dependencies([self.method], [unit], {'target'}, set())

    def test_unsupported_dispatch_is_deferred(self):
        work = dict(paired={'units': []}, replay={'failed_methods': []})
        for request in [dict(required_sites=[]), dict(required_sites=['c'], unindexed_dispatch=True),
                        dict(required_sites=['c'], deferred_interfaces=[1])]:
            self.assertIsNone(F.project_dispatch(None, {}, None, {}, request, work, {}))


class FactoryEvidence(unittest.TestCase):
    def setUp(self):
        self.member = dict(method=6, name='f', descriptor='(Ljava/lang/Object;)V', class_id=5,
                           code_sha256='0' * 64, class_sha256='1' * 64)
        self.row = dict(UID=6, name='f', descriptor=self.member['descriptor'], Class=5,
                        Class_SHA256='1' * 64, Code_SHA256='0' * 64)
        self.unit = dict(UID=6, complete_COFF_equal=True, exports=['boom_m6_body', 'boom_m6'])
        self.work = dict(replay=dict(original_methods=[self.row]), paired=dict(units=[self.unit]))

    def test_original_callback_identity(self):
        self.assertEqual(F.match_implementation(self.member, self.work), 'boom_m6')

    def test_different_source_not_accepted(self):
        for field in self.member:
            with self.assertRaises(ValueError):
                F.match_implementation({**self.member, field: None}, self.work)

    def test_ambiguous_or_incomplete_implementation(self):
        for units in ([], [self.unit] * 2, [dict(self.unit, exports=['boom_m6'])],
                      [dict(self.unit, complete_COFF_equal=False)]):
            with self.assertRaises(ValueError):
                F.match_implementation(self.member, dict(self.work, paired=dict(units=units)))

    def test_unresolved_dispatch_prevents_factory_generation(self):
        for dispatch in (None, dict(closure=dict(all_imports_resolved=False))):
            self.assertIsNone(F.consumer_factory(None, {}, {}, {}, None, {}, {}, self.work, dispatch, {}))

    def test_only_observed_static_consumer(self):
        dispatch = dict(closure=dict(all_imports_resolved=True))
        for observed, plan in ((False, {}), (True, dict(rule='other')),
                               (True, dict(rule=F.SOURCE.RULE, captures=['I'])),
                               (True, dict(rule=F.SOURCE.RULE, captures=[], interface=dict(name='Runnable')))):
            stop = dict(factories=[dict(observed=observed, contract=plan)])
            self.assertIsNone(F.consumer_factory(None, {}, {}, {}, None, {}, stop, self.work, dispatch, {}))


class TraceMetadata(unittest.TestCase):
    def setUp(self):
        self.before = ({'old'}, {'base'})
        self.record = dict(type_id=30, methods=[dict(id=10), dict(id=11)])
        self.after = ({'old', 'boom_trace_method10', 'boom_trace_method11'}, {'base', 'boom_t30'})

    def test_frame_symbol_delta(self):
        self.assertEqual(F.trace_symbols(self.before, self.after, self.record),
                         dict(exports=['boom_trace_method10', 'boom_trace_method11'], imports=['boom_t30'],
                              complete_COFF_equal=True))

    def test_unconfirmed_frame_additions(self):
        names, refs = self.after
        for changes in [(names - {'old'}, refs), (names - {'boom_trace_method11'}, refs),
                        (names, refs - {'boom_t30'}), (names, refs | {'unexpected'})]:
            with self.assertRaises(ValueError):
                F.trace_symbols(self.before, changes, self.record)


class BatchLaunch(unittest.TestCase):
    def test_require_verified_build_and_owner(self):
        args = ['batch', '--coverage', 'report', '--pe', 'pe', '--output', 'out', '--development-prefix']
        with tempfile.TemporaryDirectory() as temp, patch.object(P.B.PAIR, 'ROOT', Path(temp).resolve()):
            args[6] = str(Path(temp).resolve() / 'candidate')
            with patch.object(sys, 'argv', args), self.assertRaisesRegex(ValueError, 'verified VM home'):
                P.B.main()
            self.assertFalse(Path(args[6]).exists())

    def test_build_runs_before_entry_and_preserves_exit_code(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(P.B.PAIR, 'ROOT', Path(temp).resolve()):
            folder = Path(temp).resolve() / 'candidate'
            args = ['batch', '--coverage', 'report', '--pe', 'pe', '--output', str(folder),
                    '--compiler', 'replay', '--ml64', 'ml64.exe', '--jdk-base', 'jdk', '--ir', 'ir',
                    '--lock', 'lock', '--linker', 'link.exe', '--main-owner', 'owner', '--timeout', '95',
                    '--development-prefix']
            stages = []

            def build(context, source, options):
                self.assertFalse(P.B.read(source)['linked'])
                stages.append('build')
                return dict(linked=True, executed=False)

            def start(candidate, output, *, development_prefix, timeout):
                self.assertTrue(P.B.read(candidate)['linked'])
                self.assertEqual((output, development_prefix, timeout), (folder / 'launch', True, 95))
                stages.append('launch')
                return dict(process_exit=86, timed_out=False)

            context = (dict(counts={}), [], {}, {}, {}, {}, [[1]], {}, set(), set())
            receipt = dict(requested=[1], emitted=1, packed=[1], retire=[], failed=[], blocked=[])
            with patch.object(sys, 'argv', args), patch.object(P.B, 'inventory', return_value=context), \
                    patch.object(P.B, 'save_plan', return_value={}), patch('builtins.print'), \
                    patch.object(P.B, 'compile_batches', return_value=[P.B.write(folder.parent / 'r.json', receipt)]), \
                    patch.object(P.B, 'review_batches', return_value=dict(review=[], counts={'ok': 1})), \
                    patch.object(P.B, '_load', side_effect=[SimpleNamespace(build=build), SimpleNamespace(start=start)]):
                with self.assertRaises(SystemExit) as error:
                    P.B.main()
                self.assertEqual(error.exception.code, 86)
                self.assertEqual(stages, ['build', 'launch'])


class Increment(unittest.TestCase):
    def setUp(self):
        def stub(name, row):
            return (f'PUBLIC {name}\n{name} PROC\n lea rdx,boom_diagnostic_row{row}\n'
                    f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{name} ENDP\n')
        self.label = 'boom_batch_call_18_5_186'
        self.factory = stub(self.label, 12)
        self.keep = stub('boom_m9', 15)
        self.source = self.factory + self.keep + stub('boom_m11', 18)
        self.diagnostic = dict(canonical_symbol=self.label, canonical_stop=self.factory, row=12)
        self.names = [self.label, 'boom_m11']

    def test_exact_retirement_keeps_other_bytes(self):
        after, proof = I.retirement(self.source, self.diagnostic, self.names)
        self.assertEqual(after, self.keep.encode('ascii'))
        self.assertEqual(P.B.BANKS.ORDINARY.restore(after.decode('ascii'), proof), self.source)
        self.assertEqual([row['ordinary_factory'] for row in proof['retired']], [True, False])

    def test_requires_observed_row(self):
        for changed in (dict(self.diagnostic, row=13), dict(self.diagnostic, canonical_stop='')):
            with self.assertRaises(ValueError):
                I.retirement(self.source, changed, self.names)

    def test_disallow_unknown_or_repeated_symbols(self):
        for labels in (self.names * 2, ['boom_m11'], self.names + ['boom_m20'], self.names + ['boom_t18']):
            with self.assertRaises(ValueError):
                I.retirement(self.source, self.diagnostic, labels)

    def test_ambiguous_diagnostic(self):
        with self.assertRaises(ValueError):
            I.retirement(self.source + self.factory, self.diagnostic, self.names)

    def test_existing_stack_policy_required(self):
        with patch.object(I, 'read', return_value=dict(objects=[1], sites=2)):
            with self.assertRaisesRegex(ValueError, 'Stale stack guard'):
                I.guard_plan(dict(guard_plan={}, objects=[1], guard_sites=5), [], 0)

    def test_guard_owner_matches_assembly(self):
        unit = dict(role='m', guards=dict(projected_sha256='abc'), projected_sha256='def', object={}, imports=[])
        with patch.object(I, 'read', return_value=dict(objects=[1], sites=2)):
            with self.assertRaisesRegex(ValueError, 'Wrong guard owner'):
                I.guard_plan(dict(guard_plan={}, objects=[1], guard_sites=2), [unit], 1)


if __name__ == '__main__':
    unittest.main()
