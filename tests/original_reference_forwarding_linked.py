"""Check the source and live reference maps used by a virtual reference bridge."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest

import original_reference_stack_linked as stack


spec = spec_from_file_location('forward', Path(__file__).resolve().parents[1]
                               / 'scripts/original-reference-forwarding-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def binding(method, edge, owner):
    return dict(label=edge['label'], kind='virtual_dispatch', caller_class=method['Class'],
                caller_method=method['UID'], descriptor=edge['member']['descriptor'],
                constant=edge['constant'], opcode=182, resolved_method=edge['target'],
                dispatch=dict(interface=False, symbolic_owner=owner, receiver_constraint=owner,
                              resolved_owner=owner, resolved_index=2))


def edge(method, owner, cls, name, pc, cp, target):
    desc = '(LKey;)LValue;'
    call = stack.call(pc, 182, name, desc, cp)
    call['member']['owner'] = owner
    call.update(kind='virtual-dispatch', label=f'boom_batch_call_20_{cp}_182', target=target,
                defining_class=cls, caller=method['UID'])
    method['bindings'] = [binding(method, call, cls)]
    site = dict(method['bindings'][0], caller_methods=[method['UID']], class_sha256=method['Class_SHA256'],
                diagnostic=None)
    return call, site


def method(uid, access, code, pcs, desc, refs):
    result = stack.source(code, pcs, desc, locals_=2, stack=2)
    maps = [dict(pc=pc, local_slots=[0, 1], operand_values=list(range(n)))
            for pc, n in zip(pcs, refs, strict=True)]
    result.update(name='read', access=access, Class_SHA256='a' * 64, UID=uid, reference_maps=maps, bindings=[])
    return result


class Forwarding(unittest.TestCase):
    def setUp(self):
        self.bridge = method(15, 0x1041, '2a 2b b60002 b0', [0, 1, 2, 5], '(LKey;)Ljava/lang/Object;',
                             [0, 1, 2, 1])
        self.impl = method(12, 1, '2a b40007 b40008 2b b60003 b0', [0, 1, 4, 7, 8, 11], '(LKey;)LValue;',
                           [0, 1, 1, 1, 2, 1])
        self.first, first_site = edge(self.bridge, 'Adapter', 20, 'read', 2, 2, 12)
        self.last, last_site = edge(self.impl, 'Store', 30, 'find', 8, 3, 98)
        self.sites = {self.first['label']: first_site, self.last['label']: last_site}
        self.fields = [dict(stack.field(1, 180), field=dict(owner='Adapter', descriptor='LView;')),
                       dict(stack.field(4, 180), constant=8, map_id=10, label='boom_field_map10',
                            field=dict(owner='View', descriptor='LStore;'))]

    def plan(self):
        return M.plan(self.bridge, self.impl, [self.last, self.first], self.fields, self.sites)

    def test_receivers_and_return(self):
        rows = self.plan()
        self.assertEqual([r['slot'] for r in rows[15]], [2, 3, 2, 2])
        self.assertEqual([r['slot'] for r in rows[12]], [2, 2, 2, 3, 2, 2])

    def test_bridge_flag(self):
        self.bridge['access'] = 1
        self.assertRaises(ValueError, self.plan)

    def test_not_public(self):
        self.impl['access'] = 0
        self.assertRaises(ValueError, self.plan)

    def test_different_class_source(self):
        self.impl['Class_SHA256'] = 'b' * 64
        self.assertRaises(ValueError, self.plan)

    def test_distinct_parameters(self):
        self.bridge['descriptor'] = '(LIndex;)Ljava/lang/Object;'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_symbolic_method(self):
        self.first['member']['name'] = 'find'
        self.assertRaises(ValueError, self.plan)

    def test_wrong_target(self):
        self.first['target'] = 44
        self.assertRaises(ValueError, self.plan)

    def test_missing_capture(self):
        self.fields = []
        self.assertRaises(ValueError, self.plan)

    def test_chain_must_begin_on_wrapper(self):
        self.first['member']['owner'] = 'Store'
        self.assertRaises(ValueError, self.plan)

    def test_unrelated_middle_owner(self):
        self.fields[1]['field']['owner'] = 'AnotherView'
        self.assertRaises(ValueError, self.plan)

    def test_different_outgoing_receiver(self):
        self.last['member']['owner'] = 'OtherStore'
        self.assertRaises(ValueError, self.plan)

    def test_different_argument_slot(self):
        self.impl['reference_maps'][-2]['operand_values'] = [0]
        self.assertRaises(ValueError, self.plan)

    def test_wrong_live_local(self):
        self.bridge['reference_maps'][1]['local_slots'] = [0]
        self.assertRaises(ValueError, self.plan)

    def test_wrong_pc(self):
        self.impl['reference_maps'][2]['pc'] += 1
        self.assertRaises(ValueError, self.plan)

    def test_missing_frame(self):
        self.impl['reference_maps'].pop()
        self.assertRaises(ValueError, self.plan)

    def test_wrong_site_owner(self):
        self.sites[self.last['label']]['caller_methods'] = [15]
        self.assertRaises(ValueError, self.plan)

    def test_diagnostic_site(self):
        self.sites[self.last['label']]['diagnostic'] = 32
        self.assertRaises(ValueError, self.plan)

    def test_wrong_receiver_constraint(self):
        self.sites[self.last['label']]['dispatch']['receiver_constraint'] = 99
        self.assertRaises(ValueError, self.plan)

    def test_missing_binding(self):
        self.impl['bindings'].clear()
        self.assertRaises(ValueError, self.plan)

    def test_wrong_constant(self):
        self.fields[1]['constant'] += 1
        self.assertRaises(ValueError, self.plan)


if __name__ == '__main__':
    unittest.main()
