"""Check mixed factory, constructor and helper selection before linking."""
from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location('construction', Path(__file__).resolve().parents[1] /
                               'scripts' / 'original-construction-batch-linked.py')
M = module_from_spec(spec)
spec.loader.exec_module(M)


def body(uid, cls, name, descriptor, code):
    raw = bytes.fromhex(code)
    return dict(UID=uid, Class=cls, name=name, descriptor=descriptor, Code_hex=raw.hex(),
                Code_SHA256=sha256(raw).hexdigest(), Class_SHA256=str(cls) * 64,
                emitted_PCs=[op['pc'] for op in M.BATCH.IR.stream(raw)], access=1, original_handlers=[])


def invoke(caller, pc, opcode, cp, target, name, descriptor, kind, label=None):
    return dict(caller=caller, PC=pc, end_PC=pc+(5 if opcode == 185 else 3), opcode=opcode, constant=cp,
                target=target, defining_class=3, kind=kind,
                member=dict(name=name, descriptor=descriptor, interface=opcode == 185),
                label=label or f'boom_m{target}')


class ConstructionBatch(unittest.TestCase):
    def setUp(self):
        self.methods = [
            body(10, 2, 'make', '()LChild;', 'bb0001 59 b70002 b0'),
            body(11, 3, '<init>', '()V', '2a b70001 2a b60003 57 2a b60003 57 b1'),
            body(12, 3, 'size', '()I', '03 ac'),
        ]
        label = 'boom_batch_call_3_3_182'
        self.calls = {
            '10': [invoke(10, 4, 183, 2, 11, '<init>', '()V', 'original-code')],
            '11': [invoke(11, 1, 183, 1, 5, '<init>', '()V', 'selected'),
                   invoke(11, 5, 182, 3, 12, 'size', '()I', 'virtual-dispatch', label),
                   invoke(11, 10, 182, 3, 12, 'size', '()I', 'virtual-dispatch', label)],
            '12': [],
        }
        self.selected = {str(r['UID']): dict(class_id=r['Class'], name=r['name'], descriptor=r['descriptor'],
                                              source_sha256=r['Class_SHA256'], code_sha256=r['Code_SHA256'])
                         for r in self.methods}
        self.site = dict(caller_methods=[11], caller_class=3, constant=3, resolved_method=12, opcode=182, table=4,
                         class_sha256=self.methods[1]['Class_SHA256'], descriptor='()I', dispatch=dict(interface=False))
        self.sites = {label: self.site}
        self.row = dict(receiver=3, error=0, target=12)
        self.tables = {'4': dict(id=4, resolved_method=12, interface=False, rows=[self.row])}

    def project(self):
        return M.project(10, self.methods, self.calls, self.selected, self.sites, self.tables)

    def reject(self):
        with self.assertRaises(ValueError):
            self.project()

    def test_constructor_and_shared_virtual_site(self):
        calls = deepcopy(self.calls)
        graph = self.project()
        self.assertEqual(graph['ordinary'], [10, 12])
        self.assertEqual(graph['constructors'], [11])
        self.assertEqual(graph['edges'], {'10': [11], '11': [12], '12': []})
        self.assertEqual(calls, self.calls)
        self.assertFalse(graph['execution_inferred'])

    def mixed(self):
        # The interface declares size() at UID 19. Its receiver implements it at UID 12.
        label = 'boom_batch_call_3_3_185'
        self.methods[1] = body(11, 3, '<init>', '()V', '2a b70001 2a b900030100 57 b1')
        self.methods[2] = body(12, 3, 'size', '()I', 'b80006 ac')
        helper = body(13, 3, 'capacity', '()I', '04 ac')
        helper['access'] = 9
        self.methods.append(helper)
        for method in self.methods[1:]:
            self.selected[str(method['UID'])] = dict(class_id=3, name=method['name'],
                descriptor=method['descriptor'], source_sha256=method['Class_SHA256'], code_sha256=method['Code_SHA256'])
        call = invoke(11, 5, 185, 3, 19, 'size', '()I', 'interface-dispatch', label)
        del call['target']
        self.calls['11'][1:] = [call]
        self.calls['12'] = [invoke(12, 0, 184, 6, 13, 'capacity', '()I', 'original-code')]
        self.calls['13'] = []
        self.site.update(opcode=185, resolved_method=19, dispatch=dict(interface=True))
        self.sites = {label: self.site}
        self.tables['4'].update(interface=True, resolved_method=19)
        return call

    def test_interface_and_static_helper(self):
        self.mixed()
        graph = self.project()
        self.assertEqual(graph['edges'], {'10': [11], '11': [12], '12': [13], '13': []})
        self.assertFalse(graph['execution_inferred'])

    def test_wrong_explicit_interface_declaration(self):
        self.mixed()['target'] = 12
        self.reject()

    def test_missing_virtual_declaration(self):
        del self.calls['11'][1]['target']
        self.reject()

    def test_wrong_interface_opcode_kind(self):
        self.mixed()['kind'] = 'virtual-dispatch'
        self.reject()

    def test_wrong_interface_member(self):
        self.mixed()['member']['interface'] = False
        self.reject()

    def test_wrong_interface_table(self):
        self.mixed()
        self.tables['4']['interface'] = False
        self.reject()

    def test_wrong_interface_instruction_length(self):
        self.mixed()['end_PC'] = 8
        self.reject()

    def test_instance_called_as_static(self):
        self.mixed()
        self.methods[-1]['access'] = 1
        self.reject()

    def test_static_helper_wrong_owner(self):
        self.mixed()
        self.calls['12'][0]['defining_class'] = 2
        self.reject()

    def test_static_dispatch_target(self):
        self.methods[2]['access'] |= 8
        self.reject()

    def test_static_constructor(self):
        self.methods[1]['access'] |= 8
        self.reject()

    def test_missing_repeated_call(self):
        self.calls['11'].pop()
        self.reject()

    def test_reversed_invocations(self):
        self.calls['11'].reverse()
        self.reject()

    def test_direct_target(self):
        self.calls['10'][0]['label'] = 'boom_m5'
        self.reject()

    def test_constructor_descriptor(self):
        self.calls['10'][0]['member']['descriptor'] = '(I)V'
        self.reject()

    def test_selected_constructor_marked_as_retained(self):
        self.calls['10'][0]['kind'] = 'selected'
        self.reject()

    def test_retained_constructor_marked_as_new(self):
        self.calls['11'][0]['kind'] = 'original-code'
        self.reject()

    def test_unreachable_leaf(self):
        self.row['target'] = 20
        self.reject()

    def test_error_cannot_make_leaf_reachable(self):
        self.row['error'] = 14
        self.reject()

    def test_changed_dispatch_constant(self):
        self.site['constant'] = 4
        self.reject()

    def test_changed_class(self):
        self.selected['11']['source_sha256'] = '0' * 64
        self.reject()

    def test_changed_leaf_code(self):
        self.methods[-1]['Code_hex'] = '04ac'
        self.reject()

    def test_unexpected_handler(self):
        self.methods[1]['original_handlers'] = [dict(start=0, end=1, target=0, catch_type=0)]
        self.reject()

    def test_missing_pc(self):
        self.methods[1]['emitted_PCs'].pop()
        self.reject()

    def test_disconnected_cycle(self):
        self.row['target'] = 11
        self.reject()

    def test_unreferenced_table(self):
        self.tables['5'] = dict(self.tables['4'], id=5)
        self.reject()


if __name__ == '__main__':
    unittest.main()
