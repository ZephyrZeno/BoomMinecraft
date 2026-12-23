"""Keep existing original methods intact when a callback factory becomes available."""
from copy import deepcopy
from hashlib import sha256
import unittest
from unittest.mock import patch

from management_library import load

M = load('original-constructor-factory-install')


class FactoryInstall(unittest.TestCase):
    def setUp(self):
        self.label = 'boom_batch_call_4_7_186'
        self.plan = dict(host=dict(class_id=4), binding_label=self.label, constant=7,
                         implementation_member=dict(method=31), factory_descriptor='()Lp/F;',
                         sam_name='apply', sam_descriptor='(Ljava/lang/Object;)Ljava/lang/Object;')
        self.record = dict(contract=self.plan, type_id=22, class_id=22, methods=[
            dict(id=40, name='<init>', descriptor='()V'),
            dict(id=41, name='$capture', descriptor='()Lp/F;'),
            dict(id=42, name='apply', descriptor=self.plan['sam_descriptor'])])
        self.traces = [f'boom_trace_method{m}' for m in (40, 41, 42)]
        self.code = dict(complete_COFF_equal=True,
                         exports=[self.label, 'boom_class22', 'boom_layout22', 'boom_t22'] +
                         [f'boom_m{i}{s}' for i in (40, 41, 42) for s in ('', '_body')],
                         imports=['boom_m31', 'boom_lambda_failure_root22', *self.traces])
        self.storage = dict(complete_COFF_equal=True, exports=['boom_lambda_failure_root22'])
        self.source = ('boom_diagnostic_row55 DWORD 55,3,4,19,7,186\n'
                       ' QWORD OFFSET boom_diagnostic_label55,OFFSET boom_diagnostic_source55,0\n'
                       f'PUBLIC {self.label}\n{self.label} PROC\n lea rdx,boom_diagnostic_row55\n'
                       f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{self.label} ENDP\n'
                       'PUBLIC boom_m35\nboom_m35 PROC\n lea rdx,boom_diagnostic_row56\n'
                       ' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\nboom_m35 ENDP\n')
        owner = dict(role='remaining-original-diagnostics', assembly_sha256=sha256(self.source.encode()).hexdigest())
        diag = M.ROUTE.LAMBDA._diagnostics(self.source, owner, {self.label: (4, 19, 7)})[self.label]
        self.stop = dict(verified=True, contract=self.plan, diagnostic=diag, routing=dict(main=55),
                         actual_build='build', actual_PE='image', actual_observation='entry',
                         site=dict(class_id=4, UID=19, PC=0))
        self.request = dict(verified=True, factory_only=True, original_method_roots=[], compiler_requests=[],
                            actual_build='build', actual_PE='image', entry='entry', dispatch_rows_pruned=False,
                            factories_installed=False, linked=False, executed=False, factory_labels=[self.label],
                            retained_implementation_ids=[31], binding=dict(original_member=dict(method=31)))
        self.selection = dict(unprovided_diagnostic_symbols=[self.label, 'boom_m35'], dispatch_rows_pruned=False,
                              selected_methods={'31': dict(name='<init>')})
        self.rows = [dict(method=19, pc=0)]

    def test_reversible_single_factory_retirement(self):
        original = deepcopy(self.selection)
        updated, text, proof = M._replace(self.selection, self.source, self.stop, self.rows)
        self.assertEqual(self.selection, original)
        self.assertEqual(updated, dict(original, unprovided_diagnostic_symbols=['boom_m35']))
        self.assertNotIn(self.label, text)
        self.assertIn('PUBLIC boom_m35\n', text)
        self.assertTrue(proof['retired'][0]['ordinary_factory'])
        self.assertEqual(M.RETIRE.restore(text, proof), self.source)

    def test_reject_changed_source_or_location(self):
        for change in (dict(routing=dict(main=56)), dict(site=dict(class_id=4, UID=19, PC=5)),
                       dict(site=dict(class_id=1, UID=19, PC=0))):
            self.assertRaises(ValueError, M._replace, self.selection, self.source, dict(self.stop, **change), self.rows)
        self.assertRaises(ValueError, M._replace, self.selection, self.source + '\n', self.stop, self.rows)
        for pending in ([], ['boom_m35'], [self.label, self.label]):
            selection = dict(self.selection, unprovided_diagnostic_symbols=pending)
            self.assertRaises(ValueError, M._replace, selection, self.source, self.stop, self.rows)

    def test_shared_constant_may_be_observed_at_another_occurrence(self):
        stop = dict(self.stop, site=dict(class_id=4, UID=20, PC=7))
        rows = self.rows + [dict(method=20, pc=7)]
        self.assertRaises(ValueError, M._replace, self.selection, self.source, stop, rows[1:])
        self.assertEqual(M._replace(self.selection, self.source, stop, rows)[0]['unprovided_diagnostic_symbols'],
                         ['boom_m35'])

    def test_require_factory_body_and_normal_constructor_entry(self):
        M._check_exports(self.record, self.code, self.storage, self.traces)
        for key in ('imports', 'exports'):
            for symbol in self.code[key]:
                code = deepcopy(self.code)
                code[key].remove(symbol)
                self.assertRaises(ValueError, M._check_exports, self.record, code, self.storage, self.traces)
        code = dict(self.code, imports=self.code['imports'] + ['boom_m31_body'])
        self.assertRaises(ValueError, M._check_exports, self.record, code, self.storage, self.traces)

    def test_reject_stale_trace_or_unverified_storage(self):
        for traces in (self.traces[:2], self.traces + [self.traces[0]], [*self.traces[:2], 'boom_trace_method50']):
            self.assertRaises(ValueError, M._check_exports, self.record, self.code, self.storage, traces)
        for change in (dict(complete_COFF_equal=False), dict(exports=[]), dict(exports=self.code['exports'])):
            self.assertRaises(ValueError, M._check_exports, self.record, self.code,
                              dict(self.storage, **change), self.traces)

    def test_check_link_and_request_identity(self):
        with patch.object(M.CAPTURED, 'reference_constructor', return_value=True):
            M._check_request(self.stop, self.request, self.record)
            for change in (dict(actual_PE='other'), dict(actual_build='other'), dict(entry='other'),
                           dict(original_method_roots=[31]), dict(compiler_requests=[{}]),
                           dict(factory_labels=['other']), dict(retained_implementation_ids=[35]),
                           dict(binding=dict(original_member=dict(method=35))), dict(linked=True)):
                self.assertRaises(ValueError, M._check_request, self.stop, dict(self.request, **change), self.record)
            for change in (dict(name='get'), dict(id=41), dict(descriptor='()V')):
                record = deepcopy(self.record)
                record['methods'][2].update(change)
                self.assertRaises(ValueError, M._check_request, self.stop, self.request, record)


if __name__ == '__main__':
    unittest.main()
