"""Shared-object installation, original initializer sites, and linked constructor paths."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load

M = load('original-constructor-factory-install')
K = load('original-constructor-factory-linked')


def stub(label, row):
    return (f'PUBLIC {label}\n{label} PROC\n lea rdx,boom_diagnostic_row{row}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{label} ENDP\n')


class Batch(unittest.TestCase):
    def setUp(self):
        self.items, self.records, self.classes = [], [], []
        self.selection = dict(dispatch_rows_pruned=False, unprovided_diagnostic_symbols=['boom_m8'],
                              selected_methods={})
        self.text = stub('boom_m8', 50)
        self.namespace = dict(type_capacity=20, method_capacity=40)
        self.code = dict(complete_COFF_equal=True, exports=[], imports=[])
        self.storage = dict(complete_COFF_equal=True, exports=['bank'])
        self.traces, self.bindings = [], {}
        self.dispatch = dict(receivers=[20, 21], sites=[], targets=[], dispatch=[], tables=[])
        self.body = b'\xba\x00\x07\x00\x00\xb1'
        for i in range(2):
            cid, uid, caller, target = 20+i, 40+3*i, 10+i, 30+i
            name = f'Host{i}'
            label = f'boom_batch_call_{i}_7_186'
            origin = dict(sha256=sha256(name.encode()).hexdigest())
            host = dict(class_id=i, name=name, origin=origin)
            self.classes.append(dict(id=i, name=name, origin=origin, method_ids=[caller]))
            self.selection['selected_methods'][str(caller)] = dict(class_id=i, name='<clinit>', descriptor='()V',
                source_sha256=origin['sha256'], code_sha256=sha256(self.body).hexdigest())
            self.selection['unprovided_diagnostic_symbols'].append(label)
            self.text += stub(label, i+1)
            site = dict(name='<clinit>', pc=0, method=caller, descriptor='()V')
            member = dict(name='<init>', method=target, class_id=i, access=4)
            contract = dict(host=host, constant=7, binding_label=label, source_instruction=site,
                            source_instructions=[site], captures=[], instantiated_arguments=['LP;'],
                            implementation=dict(reference_kind=8), implementation_member=member,
                            factory_descriptor='()LF;', sam_name='apply', sam_descriptor='(LO;)LO;')
            item = dict(contract=contract, observed=i == 1, binding=dict(original_member=member),
                        diagnostic=dict(row=i+1, canonical_stop=stub(label, i+1)))
            self.items.insert(0, item)
            methods = [dict(id=uid, name='<init>', descriptor='()V'),
                       dict(id=uid+1, name='$capture', descriptor='()LF;'),
                       dict(id=uid+2, name='apply', descriptor='(LO;)LO;')]
            record = dict(type_id=cid, class_id=cid, methods=methods, contract=contract,
                          object_constructor=dict(method=5), class_file=dict(digest=origin))
            self.records.append(record)
            self.bindings[str(cid)] = dict(P=8)
            self.dispatch['targets'].extend(K._targets(record))
            self.dispatch['sites'].append(dict(caller=caller, PC=0, end_PC=5, label=label, factory=uid+1))
            root = f'boom_lambda_failure_root{cid}'
            self.storage['exports'].append(root)
            self.code['imports'].extend([root, f'boom_m{target}'])
            self.code['exports'].extend([label, f'boom_class{cid}', f'boom_layout{cid}', f'boom_t{cid}'])
            for method in methods:
                symbol = 'boom_m' + str(method['id'])
                trace = 'boom_trace_method' + str(method['id'])
                self.code['exports'].extend([symbol, symbol+'_body'])
                self.code['imports'].append(trace)
                self.traces.append(trace)
        self.dispatch['tables'].append(dict(id=2, old_rows=4, new_rows=6, appended=[
            dict(receiver=20, target=42), dict(receiver=21, target=45)]))
        self.batch = dict(verified=True, factories=self.items, execution_inferred=False,
                          factories_installed=False, linked=False, executed=False)
        seed = self.items[0]
        self.stop = dict(verified=True, actual_build='bin', actual_PE='pe', actual_observation='ob',
                         contract=seed['contract'], diagnostic=seed['diagnostic'], routing=dict(main=2),
                         class_failure_locations={'1': {}})
        self.request = dict(verified=True, actual_build='bin', actual_PE='pe', entry='ob', factory_only=True,
                            compiler_requests=[], original_method_roots=[], dispatch_rows_pruned=False,
                            linked=False, executed=False, factories_installed=False, binding=seed['binding'],
                            retained_implementation_ids=[31], factory_labels=[seed['contract']['binding_label']])

    def install(self, replay=None):
        with patch.object(M.ROUTE, 'initializer_batch', return_value=replay or self.batch), \
                patch.object(M.CAPTURED, 'reference_constructor', return_value=True), \
                patch.object(M.CAPTURED, 'replay_factory', return_value=True):
            return M.project_initializers(None, self.selection, self.text, self.stop, self.request,
                                          self.namespace, self.batch, self.records, lambda r: b'',
                                          [self.code, self.storage], self.traces, max_methods=6)

    def prepare(self):
        def source(data):
            return SimpleNamespace(name=data.decode(), methods=[dict(name='<clinit>', descriptor='()V')],
                                   code=lambda method: dict(bytes=self.body))
        with patch.object(K.ABI.SOURCE.C.I, 'Source', source):
            return K.prepare_initializers(self.batch, self.records, self.dispatch, self.classes,
                                          lambda host: host['name'].encode(), self.selection, self.bindings)

    def test_single_atomic_retirement_preserves_other_symbols(self):
        before = deepcopy(self.selection)
        updated, text, inverse = self.install()
        self.assertEqual(self.selection, before)
        self.assertEqual(text, stub('boom_m8', 50))
        self.assertEqual(updated['unprovided_diagnostic_symbols'], ['boom_m8'])
        self.assertEqual(M.RETIRE.restore(text, inverse), self.text)
        self.assertEqual([r['row'] for r in inverse['retired']], [1, 2])

    def test_changed_seed_and_incomplete_group(self):
        with patch.dict(self.request, retained_implementation_ids=[30]):
            self.assertRaises(ValueError, self.install)
        with patch.dict(self.stop, class_failure_locations={1: {}, '1': {}}):
            self.assertRaises(ValueError, self.install)
        self.assertRaises(ValueError, self.install, dict(self.batch, factories=self.items[:1]))
        self.records[1] = self.records[0]
        self.assertRaises(ValueError, self.install)

    def test_missing_trace_failure_cell_or_import_rejects_entire_group(self):
        for seq in (self.code['imports'], self.code['exports'], self.traces, self.storage['exports']):
            value = seq.pop()
            self.assertRaises(ValueError, self.install)
            seq.append(value)
        self.code['imports'].append('boom_m31_body')
        self.assertRaises(ValueError, self.install)

    def test_method_slot_and_diagnostic_must_match(self):
        with patch.dict(self.namespace, method_capacity=41):
            self.assertRaises(ValueError, self.install)
        self.text = self.text.replace('boom_diagnostic_row1', 'boom_diagnostic_row3')
        self.assertRaises(ValueError, self.install)

    def test_factory_binding_is_independent_of_discovery_order(self):
        plan = self.prepare()
        self.assertEqual(plan['observed_label'], 'boom_batch_call_1_7_186')
        self.assertEqual([r['UID'] for r in plan['traces']], [10, 11])
        self.assertTrue({'boom_m31_body', 'boom_m10_body', 'boom_m43', 'boom_t8'} <= set(plan['symbols']))
        self.assertFalse(plan['execution_inferred'])

    def test_swapped_entries_and_missing_receiver(self):
        self.dispatch['targets'][2][1] = 'boom_m31'
        self.assertRaises(ValueError, self.prepare)
        self.dispatch['targets'][2][1] = 'boom_m30'
        with patch.dict(self.dispatch['sites'][1], factory=41):
            self.assertRaises(ValueError, self.prepare)
        self.dispatch['tables'][0]['appended'].pop()
        self.assertRaises(ValueError, self.prepare)

    def test_reject_fictitious_observation_and_stale_code(self):
        with patch.dict(self.items[1], observed=True):
            self.assertRaises(ValueError, self.prepare)
        self.body = self.body[:-1] + b'\0'
        self.assertRaises(ValueError, self.prepare)
