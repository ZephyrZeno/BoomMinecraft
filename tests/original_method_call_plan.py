"""Check mixed static, interface and virtual call plans before matching linked code."""
from copy import deepcopy
import hashlib
import unittest
from unittest.mock import patch

from management_library import load


C = load('original-method-call-plan')


class Calls(unittest.TestCase):
    def setUp(self):
        code = bytes.fromhex('b8000a b9000b0100 b6000c b9000b0100 b1')
        self.m = dict(UID=25, Class=4, Class_SHA256='a' * 64, Code_hex=code.hex(),
                      Code_SHA256=hashlib.sha256(code).hexdigest(), emitted_PCs=[0, 3, 8, 11, 16], bindings=[])
        self.selected = {'10': dict(class_id=7, name='make', descriptor='()V')}
        self.calls = [dict(caller=25, PC=0, opcode=184, constant=10, kind='selected', target=10,
                           defining_class=7, member=dict(name='make', descriptor='()V', interface=False))]
        self.sites = {}
        for pc, opcode, cp in ((3, 185, 11), (8, 182, 12)):
            itf = opcode == 185
            label = f'boom_batch_call_4_{cp}_{opcode}'
            call = dict(caller=25, PC=pc, opcode=opcode, constant=cp,
                        kind='interface-dispatch' if itf else 'virtual-dispatch',
                        member=dict(descriptor='()V', interface=itf))
            if not itf:
                call['target'] = 15
            self.calls.append(call)
            info = dict(label=label, caller_class=4, constant=cp, opcode=opcode, descriptor='()V',
                        resolved_method=15, dispatch=dict(interface=itf, receiver_constraint=7))
            self.sites[label] = dict(info, class_sha256=self.m['Class_SHA256'], caller_methods=[25], diagnostic=None)
            self.m['bindings'].append(dict(deepcopy(info), caller_method=25, kind='virtual_dispatch'))
        self.calls.append(dict(self.calls[1], PC=11))

    def plan(self):
        return C.plan(self.m, self.calls, self.sites, self.selected)

    def test_repeated_site_keeps_both_pcs(self):
        plan = self.plan()
        self.assertEqual([op['end_PC'] for op in plan], [3, 8, 11, 16])
        self.assertEqual([op['label'] for op in plan], ['boom_m10', 'boom_batch_call_4_11_185',
                                                        'boom_batch_call_4_12_182', 'boom_batch_call_4_11_185'])

    def test_bytecode_and_trace_identity(self):
        for key, value in [('Code_SHA256', 'f' * 64), ('emitted_PCs', [0, 3, 8, 16]), ('Class', 3)]:
            with patch.dict(self.m, {key: value}), self.assertRaises(ValueError):
                self.plan()

    def test_missing_or_reordered_occurrence(self):
        self.calls[1], self.calls[3] = self.calls[3], self.calls[1]
        self.assertRaises(ValueError, self.plan)
        self.calls.pop()
        self.assertRaises(ValueError, self.plan)

    def test_wrong_constant_or_direct_method(self):
        for key, value in [('constant', 11), ('target', 12), ('defining_class', 8)]:
            with patch.dict(self.calls[0], {key: value}), self.assertRaises(ValueError):
                self.plan()

    def test_virtual_target_is_not_the_direct_callee(self):
        self.calls[2]['target'] = 16
        self.assertRaises(ValueError, self.plan)

    def test_receiver_and_unused_bindings(self):
        d = self.m['bindings'][0]['dispatch']
        with patch.dict(d, receiver_constraint=8), self.assertRaises(ValueError):
            self.plan()
        self.sites['unused'] = self.sites['boom_batch_call_4_11_185']
        self.assertRaises(ValueError, self.plan)
