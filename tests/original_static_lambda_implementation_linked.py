"""Join static Function linkage to all the original implementation calls."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest


spec = importlib.util.spec_from_file_location(
    'linked_function', Path(__file__).resolve().parents[1] / 'scripts/original-static-lambda-implementation-linked.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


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


if __name__ == '__main__':
    unittest.main()
