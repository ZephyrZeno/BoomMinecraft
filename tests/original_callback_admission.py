"""Check the admission boundary between translated callbacks and unresolved receivers."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from original_callback_imports import load, require


ADMIT = load('original-callback-admission')
FRAMES = load('normal-lambda-runtime-append-source')


class Selection(unittest.TestCase):
    def setUp(self):
        self.previous = dict(selected_methods={'1': {}}, selected_function_sha256={'boom_m1': 'old'},
                             selected_dispatch_tables={'1': {}}, selected_dispatch_sites={},
                             selected_dispatch_data_sha256={}, exports=['boom_m1'], requested_method_roots=[],
                             unprovided_diagnostic_symbols=['another', 'factory-a', 'factory-b'])
        self.proposal = dict(
            facts={'3': {}, '4': {}}, pending=['boom_m9'],
            bundle=dict(exports=['boom_m3', 'boom_m3_body', 'boom_m4', 'boom_m4_body'],
                        imports=['installed', 'adapter'], handler_sha256={},
                        procedure_hashes={n: 'new' for n in ('boom_m3', 'boom_m3_body', 'boom_m4', 'boom_m4_body')}),
            adapters=dict(exports=['adapter'], imports=['table']),
            data=dict(exports=['table'], imports=['boom_m4', 'installed', 'boom_m9']),
            additions=dict(selected_dispatch_sites={'adapter': {}}, selected_dispatch_tables={'6': {}},
                           selected_dispatch_data_sha256={'table': 'data'}, selected_function_sha256={'adapter': 'hash'}))
        self.labels = ['factory-a', 'factory-b']
        self.roots = [dict(loader='app', owner='p/Owner', name='run', descriptor='()V', UID=i) for i in (3, 4)]
        self.records = [dict(contract=dict(binding_label=label), methods=[dict(id=i)])
                        for i, label in enumerate(self.labels, 20)]
        self.code = dict(exports=self.labels, imports=['root', 'boom_m3', 'boom_m4',
                                                       'boom_trace_method20', 'boom_trace_method21'])
        self.storage = dict(exports=['root'], imports=[])
        self.known = {'installed'}
        self.diagnostics = set(self.labels)

    def select(self):
        return ADMIT._selection(require, self.previous, self.proposal, self.roots, self.labels)

    def providers(self):
        return ADMIT._providers(require, self.proposal, self.records, (self.code, self.storage),
                                self.known, self.diagnostics)

    def test_callback_admission_exact_delta(self):
        original = deepcopy(self.previous)
        result = self.select()
        self.assertEqual(self.previous, original)
        self.assertEqual(result['exports'], ['boom_m1', 'boom_m3', 'boom_m4'])
        self.assertEqual([r['method'] for r in result['requested_method_roots']], [3, 4])
        self.assertEqual(result['unprovided_diagnostic_symbols'], ['another', 'boom_m9'])
        self.assertEqual(set(result['selected_methods']), {'1', '3', '4'})
        self.assertEqual(set(result['selected_dispatch_tables']), {'1', '6'})
        self.assertEqual(result['selected_function_sha256']['boom_m1'], 'old')

    def test_callback_admission_all_providers(self):
        exports, traces = self.providers()
        self.assertEqual(traces, ['boom_trace_method20', 'boom_trace_method21'])
        self.assertTrue(set(self.labels) <= exports)
        self.assertNotIn('boom_m9', exports)
        self.assertNotIn('installed', exports)

    def test_callback_admission_repeated_method(self):
        self.roots[1]['UID'] = 3
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_repeated_factory(self):
        self.labels[1] = self.labels[0]
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_no_stop_at_factory(self):
        self.previous['unprovided_diagnostic_symbols'].remove('factory-a')
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_pending_is_selected(self):
        self.proposal['pending'].append('boom_m3')
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_no_replacing_receivers(self):
        self.previous['selected_dispatch_tables']['6'] = {}
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_missing_body(self):
        self.proposal['bundle']['procedure_hashes'].pop('boom_m3_body')
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_untracked_handler(self):
        self.proposal['bundle']['handler_sha256']['3'] = 'handler'
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_unverified_map(self):
        self.proposal['additions']['selected_classes'] = {}
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_missing_adapter_hash(self):
        self.proposal['additions']['selected_function_sha256'].clear()
        self.assertRaises(ValueError, self.select)

    def test_callback_admission_pending_direct_call(self):
        self.proposal['bundle']['imports'].append('boom_m9')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_pending_adapter_call(self):
        self.proposal['adapters']['imports'].append('boom_m9')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_pending_factory_call(self):
        self.code['imports'].append('boom_m9')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_no_missing_row(self):
        self.proposal['data']['imports'].remove('boom_m9')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_unrelated_external(self):
        self.proposal['data']['imports'].append('boom_m10')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_no_covered_pending(self):
        self.known.add('boom_m9')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_diagnostic_is_not_code(self):
        self.diagnostics.add('installed')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_no_active_override(self):
        self.known.add('boom_m3')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_no_duplicate_unit(self):
        self.storage['exports'].append('adapter')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_incomplete_traces(self):
        self.code['imports'].remove('boom_trace_method21')
        self.assertRaises(ValueError, self.providers)

    def test_callback_admission_trace_not_diagnostic(self):
        self.diagnostics.add('boom_trace_method20')
        self.assertRaises(ValueError, self.providers)


class TraceRows(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / 'old.asm'
        self.source.write_bytes(b'boom_trace_method12 DWORD 12,1\n.data\nALIGN 8\nPUBLIC boom_trace_pool\n'
                                b' DWORD 1,0\n QWORD OFFSET boom_trace_methods,0,0\n')
        self.unit = dict(role='contiguous-frames', assembly=FRAMES.artifact(self.source), object={})
        self.records = [dict(type_id=i, methods=[dict(id=i + 10, class_id=i, code_length=3, frame_flags=1)])
                        for i in (3, 4)]

    def project(self):
        return FRAMES.append_frames(self.unit, self.records)

    def test_callback_admission_sparse_trace_directory(self):
        plan = self.project()
        self.assertTrue(plan['exact_complete_source_inverse'])
        self.assertIn(' DWORD 3,0\n QWORD OFFSET boom_trace_methods,0,0', plan['text'])
        self.assertIn('boom_trace_method13 DWORD 13,1\n QWORD OFFSET boom_t3', plan['text'])
        self.assertIn('boom_trace_method14 DWORD 14,1\n QWORD OFFSET boom_t4', plan['text'])
        self.assertIn('boom_trace_method12 DWORD 12,1', plan['text'])
        self.assertEqual(plan['detail']['original_rows'], 1)

    def test_callback_admission_duplicate_trace(self):
        self.records[0]['methods'][0]['id'] = 12
        self.assertRaises(ValueError, self.project)

    def test_callback_admission_trace_gap(self):
        self.records[1]['methods'][0]['id'] += 1
        self.assertRaises(ValueError, self.project)

    def test_callback_admission_trace_wrong_owner(self):
        self.records[0]['methods'][0]['class_id'] = 4
        self.assertRaises(ValueError, self.project)

    def test_callback_admission_trace_empty(self):
        self.records.clear()
        self.assertRaises(ValueError, self.project)

    def test_callback_admission_unexpected_directory(self):
        self.unit['role'] = 'selected-dispatch'
        self.assertRaises(ValueError, self.project)
