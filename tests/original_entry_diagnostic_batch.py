"""Exercise VM report decoding through request creation without a game installation."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import original_constructor_stop_batch as constructors
from original_entry_dispatch_batch import ClassFile
from original_method_replay_source import fixture


spec = importlib.util.spec_from_file_location(
    'test_entry_diagnostic', Path(__file__).resolve().parents[1] / 'scripts/original-entry-diagnostic-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


def stub(row, cid, uid):
    return (f'boom_diagnostic_row{row} DWORD {row},1,{cid},{uid},0,0\n'
            f' QWORD OFFSET boom_diagnostic_label{row},OFFSET boom_diagnostic_source{row},'
            f'OFFSET boom_diagnostic_code{row}\n'
            f'PUBLIC boom_m{uid}\nboom_m{uid} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m{uid} ENDP\n')


class EntryDiagnostic(unittest.TestCase):
    def setUp(self):
        blob, code = fixture()
        target = blob.replace(b'\x00\x07p/Owner', b'\x00\x09p/Missing').replace(b'\x00\x03run', b'\x00\x06absent')
        self.blobs = [blob, target]
        self.classes = []
        for cid, data in enumerate(self.blobs):
            raw = M.CODE.IR.Source(data)
            self.classes.append(dict(name=raw.name, id=cid, access=raw.access, method_ids=[10 + cid],
                                     origin=dict(loader='bootstrap', sha256=sha256(data).hexdigest())))
        chosen = dict(class_id=0, name='run', descriptor='()V', code_sha256=sha256(code).hexdigest(),
                      source_sha256=sha256(blob).hexdigest())
        self.selection = dict(selected_methods={'10': chosen}, dispatch_rows_pruned=False)
        self.report = bytearray(576)
        struct.pack_into('<9I', self.report, 0, 0x52454D56, 14, 3, 0xb001, 0, 10, 0, 2, 54)
        struct.pack_into('<I', self.report, 312, 54)
        self.obs = dict(verified=True, natural_termination=True, timed_out=False,
                        original_Context=dict(kind=0xb001, PC=0, UID=10, depth=0), first_diagnostic_row=54,
                        main_source_row=54, context_row_drops=0, actual_PE='image', actual_build='build',
                        execution='one')
        self.text = stub(54, 1, 11)

    def raw(self, cls):
        return M.CODE.IR.Source(self.blobs[cls['id']])

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['origin']['loader'] == loader and c['name'] == name), None)

    def resolve(self):
        return M.resolve(self.report, self.obs, 'entry', {'role': 'remaining-original-diagnostics'},
                         self.text, self.classes, self.selection, lambda cls: self.blobs[cls['id']])

    def test_observed_target_to_recursive_batch(self):
        original = deepcopy(self.selection)
        result = self.resolve()
        stop = result['sources'][54]
        self.assertEqual(stop['target']['UID'], 11)
        self.assertEqual(stop['caller']['original']['UID'], 10)
        self.assertEqual(stop['caller']['member']['name'], 'absent')
        self.assertEqual(result['routing']['requests'][0]['scopes'], ['main', 'first_process'])
        with patch.object(M.BATCH.Q.V.I, '_cache', return_value={}):
            batch = M.prepare(self, self.selection, stop)
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [11])
        self.assertEqual(batch['calls'][0]['target'], 11)
        self.assertFalse(batch['compiled'] or batch['execution_inferred'])
        self.assertEqual(self.selection, original)

    def test_distinct_stops_do_not_share_an_inferred_caller(self):
        self.selection['selected_methods'].clear()
        self.text += stub(55, 0, 10)
        self.obs['main_source_row'] = 55
        struct.pack_into('<I', self.report, 312, 55)
        result = self.resolve()
        self.assertTrue(result['routing']['distinct'])
        self.assertEqual([item['target']['UID'] for item in result['routing']['requests']], [10, 11])
        self.assertTrue(all(item['caller'] is None for item in result['sources'].values()))

    def test_selected_body_cannot_be_rescheduled(self):
        target = self.resolve()['sources'][54]['target']
        self.selection['selected_methods']['11'] = dict(class_id=1, name='absent', descriptor='()V',
            code_sha256=target['Code_SHA256'], source_sha256=target['origin']['sha256'])
        self.assertRaises(ValueError, self.resolve)

    def test_wrong_class_or_symbol_in_source(self):
        original = self.text
        for text in (original.replace('54,1,1,11', '54,1,0,11'), original.replace('boom_m11', 'boom_m12'),
                     original + original, original.split('PUBLIC')[0]):
            self.text = text
            self.assertRaises(ValueError, self.resolve)

    def test_changed_caller_or_target_bytes(self):
        for i in (0, 1):
            self.blobs[i] += b'\x00'
            self.assertRaises(ValueError, self.resolve)
            self.blobs[i] = self.blobs[i][:-1]

    def test_mismatched_observation(self):
        original = deepcopy(self.obs)
        for key, value in [('main_source_row', 55), ('context_row_drops', 1), ('first_diagnostic_row', 53)]:
            self.obs = dict(original, **{key: value})
            self.assertRaises(ValueError, self.resolve)

    def test_duplicate_original_method_id(self):
        self.classes.append(self.classes[1])
        self.assertRaises(ValueError, self.resolve)


class ConstructorDiagnostic(unittest.TestCase):
    def setUp(self):
        self.fx = fx = constructors.ConstructorStop()
        fx.setUp()
        digest = sha256(b'fixture').hexdigest()
        fx.src.classes[3]['origin']['sha256'] = fx.row['original_Class_SHA256'] = digest
        fx.src.classes = [dict(id=i, method_ids=[]) for i in range(3)] + [fx.src.classes[3]]
        self.selection = dict(selected_methods={}, dispatch_rows_pruned=False)
        self.obs = dict(verified=True, actual_build='build', actual_PE='image', natural_termination=True,
                        timed_out=False, execution='one', process_exit=70, Main_stages=[1, 1, 0],
                        first_diagnostic_row=0, main_source_row=0, context_row_drops=0,
                        original_Context=dict(kind=20, PC=0, UID=7))

    def prepare(self, **options):
        fx = self.fx
        with patch.object(M.BATCH.Q.V.I, '_cache', return_value={}):
            return M.prepare_constructor(fx.src, self.selection, fx.linked, fx.model, fx.runs,
                                         self.obs, 'entry', **options)

    def test_uses_the_actual_constructor_symbol_and_direct_overload(self):
        stop, batch = self.prepare()
        self.assertEqual(stop['diagnostic']['canonical_symbol'], 'boom_m7')
        self.assertIsNone(stop['diagnostic']['row'])
        self.assertEqual(stop['diagnostic']['linked_RVA'], 300)
        self.assertEqual([r['method_id'] for r in batch['compiler_requests']], [7, 8])
        self.assertEqual([r['pid'] for r in batch['constructor_writes']], [25, 26])

    def test_disagreement_with_observed_method(self):
        self.obs['original_Context']['UID'] = 8
        self.assertRaises(ValueError, self.prepare)

    def test_rejects_early_exit_or_source_diagnostic(self):
        original = dict(self.obs)
        for key, value in [('Main_stages', [0, 0, 0]), ('first_diagnostic_row', 99), ('main_source_row', 88)]:
            self.obs = dict(original, **{key: value})
            self.assertRaises(ValueError, self.prepare)

    def test_rejects_partial_constructor_walk(self):
        self.assertRaises(ValueError, self.prepare, max_methods=1)


class InitializerSelection(unittest.TestCase):
    def setUp(self):
        self.host = ClassFile('Owner', 0, [(3, 'entry', '()V', 1, 'b1'),
                                           (4, '<clinit>', '()V', 8, 'b80001 b1'),
                                           (5, 'helper', '()V', 10, 'b1')])
        self.host.refs[1] = dict(owner='Owner', name='helper', descriptor='()V', interface=False)
        self.classes = [self.host.cls]
        self.selection = dict(selected_methods={}, selected_dispatch_tables={}, dispatch_rows_pruned=False)
        target = M.CODE._method(self, self.host.cls, 0, {})[0]
        self.stop = dict(verified=True, next_is_original_Java_Code_gap=True, target=target,
                         diagnostic=dict(canonical_symbol='boom_m3'), actual_build='build', actual_PE='pe',
                         actual_observation='entry')
        with patch.object(M.BATCH.Q.V.I, '_cache', return_value={}):
            self.initial = M.prepare(self, self.selection, self.stop)
        methods = {str(uid): self.host.selection(i) for i, uid in enumerate([3, 4, 5])}
        state = dict(class_id=0, name='Owner', source_sha256=self.host.cls['origin']['sha256'],
                     initializer=dict(method=4, assembly_emitted=True, code_sha256=methods['4']['code_sha256']))
        self.delta = dict(verified_unchanged_prefix_and_explicit_additions=True, new_Class_states=[state],
                          new_method_ids=[3, 4, 5], source_map_additions=dict(selected_methods=methods,
                          selected_dispatch_tables={}, selected_dispatch_sites={}))

    def lookup(self, loader, name):
        if (loader, name) == ('bootstrap', 'Owner'):
            return self.host.cls

    def raw(self, cls):
        self.assertEqual(cls, self.host.cls)
        return self.host

    def complete(self, lazy=(), limit=3):
        with patch.object(M.BATCH.Q.V.I, '_cache', return_value={}):
            return M.complete_selection(self, self.selection, self.stop, self.initial, self.delta, lazy,
                                        max_methods=limit)

    def test_initializer_and_helper_join_one_request(self):
        before = deepcopy((self.initial, self.delta))
        result = self.complete()
        self.assertEqual([r['method_id'] for r in result['compiler_requests']], [3, 4, 5])
        self.assertEqual(result['implicit_initializer_ids'], [4])
        self.assertEqual(result['initializer_method_ids'], [4, 5])
        self.assertEqual(result['calls'][0]['target'], 5)
        self.assertEqual(before, (self.initial, self.delta))
        self.assertFalse(result['compiled'] or result['executed'])

    def test_incomplete_request_or_unexplained_stop_fails(self):
        self.assertRaises(ValueError, self.complete, limit=2)
        self.assertRaises(ValueError, self.complete, lazy=['boom_m6'])
        self.initial['compiler_requests'][0]['descriptor'] = '()I'
        self.assertRaises(ValueError, self.complete)

    def test_original_helper_code_and_sites_must_match_selection(self):
        additions = self.delta['source_map_additions']
        with patch.dict(additions['selected_methods']['5'], code_sha256='0' * 64):
            self.assertRaises(ValueError, self.complete)
        additions['selected_dispatch_sites']['unrelated'] = {}
        self.assertRaises(ValueError, self.complete)
