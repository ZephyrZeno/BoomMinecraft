"""Replay original entry decisions with small Classfiles and ABI 14 reports."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import original_entry_diagnostic_batch as fixtures


spec = importlib.util.spec_from_file_location(
    'next_batch', Path(__file__).resolve().parents[1] / 'scripts/original-entry-next-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def run(tag, kind, row, failures):
    report = bytearray(576)
    status = 86 if row else 70
    struct.pack_into('<9I', report, 0, 0x52454d56, 14, 3, kind, 0, 10, 0, 2 if row else 0, row)
    for at in (76, 272, 276, 280, 288, 512, 516, 544, 548, 556):
        struct.pack_into('<I', report, at, 1)
    for at, value in [(64, 7), (80, status), (292, 2), (312, row), (520, 2), (524, 4)]:
        struct.pack_into('<I', report, at, value)
    for at in (296, 560):
        struct.pack_into('<4I', report, at, kind, 0, 10, 0)
    heap = dict(kind=kind, PC=0, UID=10, diagnostic=row, cleanup=7, native_error=0,
                exit_before_reports=status, Main=[1, 1, 0])
    obs = dict(verified=True, natural_termination=True, timed_out=False, process_exit=status,
               execution='execution-' + tag, full_game_ready=False, main_called=True, main_returned=False,
               Main_stages=heap['Main'], first_diagnostic_row=row, main_source_row=row, context_row_drops=0,
               actual_build='build', actual_PE='image', heap=heap, original_Context=dict(kind=kind, PC=0, UID=10, depth=0),
               class_failures=dict(failed=len(failures), rows=deepcopy(failures)))
    return dict(receipt='entry-' + tag, observation=obs, report=report)


def interface_fixture(holder):
    def utf(text):
        return b'\1' + struct.pack('>H', len(text)) + text.encode('ascii')
    pool = [utf('p/I' if holder else 'p/Caller'), b'\7\0\1', utf('java/lang/Object'), b'\7\0\3',
            utf('<clinit>' if holder else 'run'), utf('()V'), utf('Code'), utf('p/I'), b'\7\0\10',
            utf('INSTANCE'), utf('Lp/I;'), b'\14\0\12\0\13', b'\11\0\11\0\14']
    code = bytes.fromhex('01 b3000d b1' if holder else 'b2000d 57 b1')
    attr = struct.pack('>HHI', 1, 0, len(code)) + code + bytes(4)
    data = bytes.fromhex('cafebabe 00000041') + struct.pack('>H', len(pool)+1) + b''.join(pool)
    data += struct.pack('>5H', 0x601 if holder else 33, 2, 4, 0, int(holder))
    if holder:
        data += struct.pack('>4H', 25, 10, 11, 0)
    data += struct.pack('>6HI', 1, 8 if holder else 9, 5, 6, 1, 7, len(attr)) + attr + bytes(2)
    return data


class GeneratedFailure(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures.EntryDiagnostic()
        self.fx.setUp()
        generator = M.DIAG._load('normal-lambda-instance-source')
        desc = '(Ljava/lang/Object;)Ljava/lang/Object;'
        plan = dict(rule=generator.RULE, host=dict(class_id=0), constant=8,
                    source_instruction=dict(method=10, pc=2), generated_name='Host$$Ref',
                    interface=dict(name='Fn'), factory_descriptor='()LFn;', captures=[],
                    sam_name='apply', sam_descriptor=desc, sam_arguments=['Ljava/lang/Object;'],
                    instantiated_arguments=['LItem;'], implementation_result='Ljava/lang/Object;',
                    instantiated_result='Ljava/lang/Object;', sam_result='Ljava/lang/Object;',
                    invocation=dict(opcode=185), implementation=dict(reference_kind=9, owner='Item',
                    name='value', descriptor='()Ljava/lang/Object;', interface=True))
        blob = generator.generated_class(plan)
        raw = M.DIAG.CODE.IR.Source(blob)
        digest = sha256(blob).hexdigest()
        self.methods = []
        for i, m in enumerate(raw.methods):
            code = raw.code(m)['bytes']
            self.methods.append(dict(id=90+i, class_id=7, name=m['name'], descriptor=m['descriptor'],
                                     access=m['access'], code_length=len(code),
                                     code_sha256=sha256(code).hexdigest(), original=False))
        self.record = dict(contract=deepcopy(plan), methods=self.methods, class_id=7, type_id=7,
                           origin=dict(loader=self.fx.classes[0]['origin']['loader'], sha256=digest,
                                       binary_name=raw.name, generated=dict(generator=generator.RULE)),
                           class_file=dict(digest=dict(size=len(blob), sha256=digest)))
        self.ns = dict(all_normal_additions=[self.record])
        self.failure = dict(class_id=1, kind=0xb001, UID=92, PC=5, depth=2)
        # Only the original bootstrap lookup is synthetic. Decode the generated class and Code.
        for mock in (patch.object(generator, 'instance_site', return_value=plan),
                     patch.object(M.DIAG, '_load', return_value=generator)):
            mock.start()
            self.addCleanup(mock.stop)

    def resolve(self):
        runs = {k: run(k, 0xb001, 54, [self.failure]) for k in 'abc'}
        for item in runs.values():
            for at in (16, 300, 564):
                struct.pack_into('<2I', item['report'], at, self.failure['PC'], self.failure['UID'])
            for key in ('heap', 'original_Context'):
                item['observation'][key].update(PC=self.failure['PC'], UID=self.failure['UID'])
        return M.resolve(runs, dict(role='remaining-original-diagnostics'), self.fx.text,
                         self.fx.classes, self.fx.selection, lambda cls: self.fx.blobs[cls['id']],
                         sources=self.fx, namespace=self.ns)

    def test_generated_position_keeps_diagnostic_target_and_originals_separate(self):
        stop = self.resolve()['stop']
        location = stop['class_failure_locations'][1]
        self.assertEqual(location['generated'], self.methods[2])
        self.assertEqual((location['operation']['pc'], location['member']['name']), (5, 'value'))
        self.assertEqual(stop['target']['UID'], 11)
        self.assertIsNone(stop['context_location'])
        self.assertIsNone(stop['caller'])
        self.assertFalse(stop['direct_caller_inferred'])

    def test_rejects_missing_or_ambiguous_evidence_and_non_invocation_pc(self):
        for row, change in ((self.ns, dict(all_normal_additions=[])),
                            (self.ns, dict(all_normal_additions=[self.record, self.record])),
                            (self.failure, dict(PC=2)), (self.failure, dict(UID=91)),
                            (self.fx.selection['selected_methods'], {'92': {}})):
            with self.subTest(key=list(change)), patch.dict(row, change), self.assertRaises(ValueError):
                self.resolve()

    def test_generated_contract_class_and_code_are_independently_checked(self):
        for row, change in ((self.record['contract'], dict(constant=9)),
                            (self.record['origin'], dict(sha256='c' * 64)),
                            (self.methods[2], dict(code_sha256='d' * 64)),
                            (self.methods[2], dict(original=True))):
            with self.subTest(key=list(change)), patch.dict(row, change), self.assertRaises(ValueError):
                self.resolve()


class NextBatch(unittest.TestCase):
    def setUp(self):
        self.fx = fixtures.EntryDiagnostic()
        self.fx.setUp()
        self.owner = dict(role='remaining-original-diagnostics')
        self.runs = {k: run(k, 0xb001, 54, []) for k in 'abc'}

    def prepare(self):
        with patch.object(M.DIAG.BATCH.Q.V.I, '_cache', return_value={}):
            return M.prepare(self.fx, self.fx.selection, self.runs, self.owner, self.fx.text,
                             lambda cls: self.fx.blobs[cls['id']])

    def test_in_main_stop_explicitly_records_entry_state(self):
        self.assertIs(self.prepare()['stop']['before_main'], False)

    def switch_to_main_initialization(self):
        self.fx.classes.append(dict(id=2, name=M.GAME.OWNER, method_ids=[],
                                    origin=dict(loader=M.GAME.LOADER)))
        for item in self.runs.values():
            obs = item['observation']
            struct.pack_into('<2I', item['report'], 544, 0, 0)
            obs['heap']['Main'] = [0, 0, 0]
            failure = dict(obs['original_Context'], class_id=2)
            obs.update(Main_stages=[0, 0, 0], System_stages=[1, 1, 1], main_called=False,
                       class_failures=dict(failed=1, rows=[failure]))

    def test_main_initialization_uses_diagnostic_target_instead_of_propagated_context(self):
        self.switch_to_main_initialization()
        result = self.prepare()
        stop = result['stop']
        self.assertTrue(stop['before_main'])
        self.assertEqual(stop['class_failure_locations'][2]['original']['UID'], 10)
        self.assertEqual([r['method_id'] for r in result['request']['compiler_requests']], [11])
        self.assertEqual(len(stop['corroboration']), 3)
        self.assertFalse(stop['direct_caller_inferred'] or stop['full_game_ready'])

    def test_main_initialization_needs_the_server_owner_and_matching_failure(self):
        self.switch_to_main_initialization()
        owner = self.fx.classes[2]
        for change in ({'loader': 'bootstrap'}, {'generated': True}):
            with self.subTest(change=change), patch.dict(owner['origin'], change), self.assertRaises(ValueError):
                self.prepare()
        for change in ({'class_id': 1}, {'UID': 11}, {'PC': 1}, {'depth': 1}, {'kind': 20}):
            for item in self.runs.values():
                obs = item['observation']
                obs['class_failures']['rows'] = [dict(dict(obs['original_Context'], class_id=2), **change)]
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.prepare()

    def test_cannot_mix_initialization_and_main_calls_with_identical_source_rows(self):
        self.switch_to_main_initialization()
        for tag in 'ac':
            failures = self.runs[tag]['observation']['class_failures']['rows']
            with self.subTest(tag=tag), patch.dict(self.runs, {tag: run(tag, 0xb001, 54, failures)}):
                self.assertRaises(ValueError, self.prepare)

    def test_initialization_requires_completed_system_and_consistent_vm_flags(self):
        self.switch_to_main_initialization()
        item = self.runs['b']
        for change in ({'System_stages': [1, 1, 0]}, {'main_called': True}, {'main_returned': True}):
            with self.subTest(change=change), patch.dict(item['observation'], change), self.assertRaises(ValueError):
                self.prepare()
        struct.pack_into('<2I', item['report'], 544, 1, 1)
        self.assertRaises(ValueError, self.prepare)

    def test_other_entry_routes_still_require_main_to_have_been_called(self):
        self.switch_to_main_initialization()
        with self.assertRaises(ValueError):
            list(M._entries(self.runs, 86, 1))

    def switch_to_interface(self):
        self.fx.blobs = [interface_fixture(False), interface_fixture(True)]
        for i, blob in enumerate(self.fx.blobs):
            raw = M.DIAG.CODE.IR.Source(blob)
            method, = raw.methods
            digest = sha256(blob).hexdigest()
            self.fx.classes[i].update(name=raw.name, access=raw.access, origin=dict(loader='bootstrap', sha256=digest))
            self.fx.selection['selected_methods'][str(10+i)] = dict(
                class_id=i, name=method['name'], descriptor='()V', source_sha256=digest,
                code_sha256=sha256(raw.code(method)['bytes']).hexdigest())
        failures = [dict(class_id=1, kind=20, UID=11, PC=1, depth=5)]
        self.runs = {k: run(k, 20, 0, failures) for k in 'ab'}

    def test_reuses_one_source_bank_across_distinct_executions(self):
        with patch.object(M.DIAG, '_diagnostics', wraps=M.DIAG._diagnostics) as parse:
            result = self.prepare()
        self.assertEqual(parse.call_count, 1)
        self.assertEqual(result['kind'], 'bytecode')
        self.assertEqual([r['method_id'] for r in result['request']['compiler_requests']], [11])
        self.assertIsNone(result['stop']['caller'])
        self.assertEqual(result['stop']['context_location']['original']['UID'], 10)
        self.assertEqual([r['execution'] for r in result['routing'].values()], ['execution-'+k for k in 'abc'])

    def test_native_declaration_never_becomes_a_bytecode_request(self):
        blob = self.fx.blobs[1]
        slot = blob.rindex(struct.pack('>5H', 9, 5, 6, 1, 7))
        blob = blob[:slot] + struct.pack('>5H', 0x109, 5, 6, 0, 0)
        self.fx.blobs[1] = blob
        self.fx.classes[1]['origin']['sha256'] = sha256(blob).hexdigest()
        self.fx.text = self.fx.text.replace('54,1,1,11', '54,2,1,11')
        result = self.prepare()
        self.assertEqual(result['kind'], 'native')
        self.assertEqual(result['native']['UID'], 11)
        self.assertIsNone(result['request'])

    def test_different_image_and_duplicate_receipt_or_execution(self):
        for key, value in [('actual_PE', 'another'), ('execution', 'execution-a'), ('timed_out', True)]:
            self.setUp()
            self.runs['c']['observation'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.prepare()
        self.setUp()
        self.runs['b']['receipt'] = self.runs['a']['receipt']
        with self.assertRaises(ValueError):
            self.prepare()

    def test_dropped_or_divergent_vm_reports(self):
        for offset, value in [(316, 1), (312, 55), (560, 20), (556, 2), (552, 1)]:
            self.setUp()
            struct.pack_into('<I', self.runs['b']['report'], offset, value)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.prepare()

    def test_runtime_context_does_not_infer_a_target_from_the_outer_instruction(self):
        self.runs = {k: run(k, 20, 0, []) for k in 'abc'}
        result = self.prepare()
        self.assertEqual(result['kind'], 'runtime-context')
        self.assertEqual(result['original_Context'], self.runs['a']['observation']['original_Context'])
        self.assertEqual(result['context_location']['original']['UID'], 10)
        self.assertEqual(result['context_location']['member']['name'], 'absent')
        self.assertEqual(result['corroboration'], {k: 'entry-' + k for k in 'abc'})
        self.assertIsNone(result['request'])
        self.assertIsNone(result['native'])
        self.assertFalse(result['execution_inferred'] or result['full_game_ready'])

    def switch_to_dispatch(self, interface=False):
        # static run(p.Missing receiver) { receiver.absent(); }
        def utf(text):
            return b'\1' + struct.pack('>H', len(text)) + text.encode('ascii')

        pool = [utf('p/Owner'), b'\7\0\1', utf('java/lang/Object'), b'\7\0\3',
                utf('run'), utf('(Lp/Missing;)V'), utf('Code'), utf('p/Missing'), b'\7\0\10',
                utf('absent'), utf('()V'), b'\14\0\12\0\13',
                (b'\13' if interface else b'\12') + b'\0\11\0\14']
        code = bytes.fromhex('2a b9000d0100 b1' if interface else '2a b6000d b1')
        attr = struct.pack('>HHI', 1, 1, len(code)) + code + bytes(4)
        blob = bytes.fromhex('cafebabe 00000041') + struct.pack('>H', len(pool)+1) + b''.join(pool)
        blob += struct.pack('>7H', 33, 2, 4, 0, 0, 1, 9)
        blob += struct.pack('>4HI', 5, 6, 1, 7, len(attr)) + attr + bytes(2)
        self.fx.blobs[0] = blob
        digest = sha256(blob).hexdigest()
        self.fx.classes[0]['origin']['sha256'] = digest
        self.fx.selection['selected_methods']['10'].update(
            descriptor='(Lp/Missing;)V', source_sha256=digest, code_sha256=sha256(code).hexdigest())
        failures = [dict(class_id=1, kind=20, UID=10, PC=1, depth=7)]
        self.runs = {k: run(k, 20, 0, failures) for k in 'abc'}
        for item in self.runs.values():
            for at in (16, 300, 564):
                struct.pack_into('<I', item['report'], at, 1)
            item['observation']['original_Context']['PC'] = item['observation']['heap']['PC'] = 1

    def test_virtual_call_propagated_by_initializer_preserves_the_failed_class(self):
        for interface in (False, True):
            with self.subTest(interface=interface):
                self.switch_to_dispatch(interface)
                result = self.prepare()
                self.assertEqual(result['kind'], 'runtime-context')
                location = result['context_location']
                self.assertEqual(location['operation']['opcode'], 185 if interface else 182)
                self.assertEqual(location['member']['name'], 'absent')
                self.assertEqual(result['class_failure_locations'], {1: location})
                self.assertEqual(result['original_Context'], self.runs['a']['observation']['original_Context'])
                self.assertIsNone(result['request'])
                self.assertIsNone(result['native'])
                self.assertNotIn('initializer', result)
                self.assertFalse(result['execution_inferred'] or result['full_game_ready'])

    def test_virtual_call_rejects_different_failure_site_or_unknown_class(self):
        for change in (dict(PC=0), dict(class_id=42)):
            self.switch_to_dispatch()
            for item in self.runs.values():
                item['observation']['class_failures']['rows'][0].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'Inconsistent class failure'):
                self.prepare()

    def test_virtual_call_requires_matching_failure_across_runs(self):
        self.switch_to_dispatch()
        self.runs['c']['observation']['class_failures']['rows'][0]['PC'] = 0
        with self.assertRaisesRegex(ValueError, 'Inconsistent image'):
            self.prepare()

    def test_unsupported_initializer_instruction_does_not_use_virtual_call_routing(self):
        failure = dict(class_id=1, kind=20, UID=10, PC=0, depth=3)
        self.runs = {k: run(k, 20, 0, [failure]) for k in 'abc'}
        with self.assertRaisesRegex(ValueError, 'Expected getstatic'):
            self.prepare()

    def test_unrelated_class_failure_does_not_identify_a_failed_interface(self):
        self.switch_to_interface()
        for item in self.runs.values():
            item['observation']['class_failures']['rows'][0]['kind'] = 16
        result = self.prepare()
        self.assertEqual(result['kind'], 'runtime-context')
        self.assertEqual(result['class_failure_locations'], {})
        self.assertNotIn('initializer', result)
        self.assertNotIn('holder', result)
        self.assertIsNone(result['request'])

    def test_runtime_context_rejects_divergent_failure_evidence_in_either_order(self):
        for tag in 'ab':
            self.switch_to_interface()
            self.runs[tag] = run(tag, 20, 0, [])
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                self.prepare()

    def test_runtime_context_requires_a_selected_caller_and_intact_class_bytes(self):
        self.runs = {k: run(k, 20, 0, []) for k in 'ab'}
        self.fx.blobs[0] += b'\0'
        with self.assertRaises(ValueError):
            self.prepare()
        self.fx.blobs[0] = self.fx.blobs[0][:-1]
        self.fx.selection['selected_methods'].clear()
        with self.assertRaises(ValueError):
            self.prepare()

    def test_runtime_context_rejects_partial_source_records(self):
        for offset in (28, 32, 312, 316):
            self.runs = {k: run(k, 20, 0, []) for k in 'ab'}
            struct.pack_into('<I', self.runs['b']['report'], offset, 1)
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.prepare()

    def test_static_field_owner_and_failure_context_are_separate(self):
        self.switch_to_interface()
        result = self.prepare()
        self.assertEqual(result['kind'], 'interface-initialization')
        self.assertEqual(result['context_location']['member']['name'], 'INSTANCE')
        self.assertEqual(result['class_failure_locations'][1]['operation']['pc'], 1)
        self.assertEqual((result['holder'], result['initializer']['UID']), (1, 11))
        self.assertIsNone(result['request'])
        self.assertFalse(result['execution_inferred'])

    def test_interface_requires_real_selected_code_and_correct_loader(self):
        self.switch_to_interface()
        with patch.object(self.fx, 'lookup', return_value=None), self.assertRaises(ValueError):
            self.prepare()
        self.fx.blobs[1] += b'\0'
        with self.assertRaises(ValueError):
            self.prepare()
        self.switch_to_interface()
        del self.fx.selection['selected_methods']['11']
        with self.assertRaises(ValueError):
            self.prepare()

    def test_mixed_or_unrelated_initializer_failure(self):
        self.switch_to_interface()
        self.runs['b']['observation']['class_failures']['rows'][0]['class_id'] = 0
        with self.assertRaises(ValueError):
            self.prepare()
        self.runs['a']['observation']['class_failures']['rows'][0]['class_id'] = 0
        with self.assertRaises(ValueError):
            self.prepare()


if __name__ == '__main__':
    unittest.main()
