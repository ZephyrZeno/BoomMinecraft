"""Source and emitted-operand checks for reference and integer MH flows."""
from pathlib import Path
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1]/'scripts/lookup-flow-reference-operands.py'
spec = importlib.util.spec_from_file_location('reference_operand_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
OBJ = 'Ljava/lang/Object;'


def descriptor(count):
    return '('+OBJ*count+')'+OBJ


class Raw:
    name = 'java/lang/invoke/LambdaForm$MH'
    methods = [dict(name='invoke', access=8, descriptor=descriptor(3))]

    def __init__(self):
        self.body = dict(bytes=bytes([42, 25, 2, 182, 0, 22, 78, 42, 45, 43, 182, 0, 23, 176]),
                         max_stack=3, max_locals=4, handlers=[])

    def code(self, method):
        return self.body

    def member(self, index):
        return dict(owner='java/lang/invoke/MethodHandle', name='invokeBasic',
                    descriptor=descriptor({22: 1, 23: 2}[index]))


class Mixed(Raw):
    def __init__(self):
        super().__init__()
        self.body['bytes'] = bytes([42, 25, 2, 182, 0, 22, 62, 42, 29, 43, 182, 0, 23, 176])
        self.signatures = {22: '('+OBJ+')I', 23: '(I'+OBJ+')'+OBJ}

    def member(self, index):
        return dict(super().member(index), descriptor=self.signatures[index])


def fixture(mixed=False):
    plan = M.plan(Mixed() if mixed else Raw())
    pcs = [0, 1, 3, 6, 7, 8, 9, 10, 13]
    heights = [0, 1, 2, 1, 0, 1, 2, 3, 1]
    operands = {6: [], 9: [0], 10: [0, 2]} if mixed else {}
    method = dict(method_uid=9, ordinal=0, descriptor=descriptor(3), code_sha256=plan['sha256'],
                  original_PC_sequence=pcs, reference_maps=[
                      dict(pc=p, local_slots=[0, 1, 2] if p <= 6 or mixed else [0, 1, 2, 3],
                           operand_values=operands.get(p, list(range(h)))) for p, h in zip(pcs, heights)])
    slot = dict(definition=dict(runtime_type_id=11), methods=[method], call_sites=[])
    body = ['boom_m9_body PROC FRAME']
    for i in range(3):
        body += [f'    mov rax, QWORD PTR [rdx+{8*i}]', f'    mov QWORD PTR [rsp+{192+8*i}], rax']
    moves = {0: (192, 224), 1: (208, 232), 6: (224, 216), 7: (192, 224), 8: (216, 232), 9: (200, 240)}
    for pc in pcs:
        body.append(f'boom_m9_body_L{pc}:')
        if pc in moves:
            src, dst = moves[pc]
            body += [f'mov DWORD PTR [rsp+280], {pc}', '; source comment',
                     f'mov rax, QWORD PTR [rsp+{src}]', f'mov QWORD PTR [rsp+{dst}], rax']
        if pc in (3, 10):
            raw = Mixed() if mixed else Raw()
            cp, count = (22, 1) if pc == 3 else (23, 2)
            label = f'boom_derived_basic_11_{cp}'
            slot['call_sites'].append(dict(label=label, caller_type_id=11, constant=cp, user_argument_count=count,
                                           invocation_descriptor=raw.member(cp)['descriptor'],
                                           occurrences=[dict(PC=pc, opcode=182, method_ordinal=0)]))
            body.append(f'boom_m9_body_P{pc}_external_receiver:')
            for i in range(count+1):
                body += [f'mov rax,QWORD PTR [rsp+{224+8*i}]', f'mov QWORD PTR [rsp+{64+8*i}],rax']
            body += ['mov rcx,QWORD PTR [rsp+48]', 'lea rdx,[rsp+64]', 'call '+label]
    body.append('boom_m9_body ENDP')
    return plan, slot, '\n'.join(body)


class ReferenceOperandTests(unittest.TestCase):
    def test_int_between_reference_calls(self):
        plan, slot, asm = fixture(mixed=True)
        self.assertEqual(M.verify_slot(plan, slot, asm)['calls'], 2)
        self.assertEqual(plan['calls'][1]['arguments'], [3, 1])
        self.assertEqual(plan['depths'][10], 3)
        self.assertEqual(plan['reference_maps'][-2]['operand_values'], [0, 2])

    def test_reject_int_marked_as_reference(self):
        for pc, key, index in [(6, 'operand_values', 0), (7, 'local_slots', 3), (9, 'operand_values', 1)]:
            plan, slot, asm = fixture(mixed=True)
            row = next(r for r in slot['methods'][0]['reference_maps'] if r['pc'] == pc)
            row[key].append(index)
            with self.subTest(pc=pc), self.assertRaises(ValueError):
                M.verify_slot(plan, slot, asm)

    def test_wrong_int_store_load_or_receiver(self):
        for pc, opcode in [(6, 78), (8, 45), (7, 29), (9, 27)]:
            raw = Mixed()
            code = bytearray(raw.body['bytes'])
            code[pc] = opcode
            raw.body['bytes'] = bytes(code)
            with self.subTest(pc=pc), self.assertRaises(ValueError):
                M.plan(raw)

    def test_wrong_intermediate_signatures(self):
        for index, desc in [(22, '('+OBJ+')J'), (22, '('+OBJ+')V'), (23, descriptor(2)), (23, '(I'+OBJ+')I')]:
            raw = Mixed()
            raw.signatures[index] = desc
            with self.subTest(desc=desc), self.assertRaises(ValueError):
                M.plan(raw)

    def test_call_signature_with_same_argument_count(self):
        plan, slot, asm = fixture(mixed=True)
        slot['call_sites'][1]['invocation_descriptor'] = descriptor(2)
        with self.assertRaisesRegex(ValueError, 'signature'):
            M.verify_slot(plan, slot, asm)

    def test_explicit_int_indices_and_local_reuse(self):
        raw = Mixed()
        raw.body['bytes'] = bytes([42, 25, 2, 182, 0, 22, 54, 2, 42, 21, 2, 43, 182, 0, 23, 176])
        plan = M.plan(raw)
        self.assertEqual(plan['calls'][1]['arguments'], [2, 1])
        self.assertEqual(plan['reference_maps'][-2], dict(pc=12, local_slots=[0, 1], operand_values=[0, 2]))

    def test_original_argument_order(self):
        plan, slot, asm = fixture()
        self.assertEqual([(r['receiver'], r['arguments']) for r in plan['calls']], [(0, [2]), (0, [3, 1])])
        self.assertEqual(M.verify_slot(plan, slot, asm), dict(type_id=11, method_uid=9, transfers=6, calls=2))

    def test_same_pcs_different_original_load(self):
        first, slot, asm = fixture()
        raw = Raw()
        raw.body['bytes'] = raw.body['bytes'].replace(bytes([25, 2]), bytes([25, 1]))
        second = M.plan(raw)
        self.assertEqual(first['depths'], second['depths'])
        self.assertNotEqual(first['calls'], second['calls'])
        slot['methods'][0]['code_sha256'] = second['sha256']
        with self.assertRaisesRegex(ValueError, 'transfer at PC 1'):
            M.verify_slot(second, slot, asm)

    def test_frame_layout_includes_max_stack_and_locals(self):
        raw = Raw()
        raw.body.update(max_stack=18, max_locals=7)
        plan = M.plan(raw)
        self.assertEqual((plan['locals_base'], plan['stack_base']), (208, 264))
        self.assertEqual(plan['moves'][1], (224, 272))

    def test_reject_invalid_bytecode(self):
        for changes in [dict(max_stack=2), dict(max_locals=3), dict(handlers=[{}]),
                        dict(bytes=bytes([42, 45, 182, 0, 22, 176])),
                        dict(bytes=bytes([42, 182, 0, 22, 176])), dict(bytes=bytes([42, 87, 176]))]:
            raw = Raw()
            raw.body.update(changes)
            with self.assertRaises(ValueError):
                M.plan(raw)

    def test_reject_non_reference_signatures(self):
        for desc in ('(I)'+OBJ, '('+OBJ+')V', '([I)'+OBJ):
            with self.assertRaises(ValueError):
                M.reference_count(desc)

    def test_local_argument_and_target_mutations(self):
        plan, slot, asm = fixture()
        for before, after in [('rdx+8', 'rdx+16'), ('rsp+208], rax', 'rsp+216], rax'),
                              ('rsp+216], rax', 'rsp+208], rax'), ('rsp+80],rax', 'rsp+72],rax'),
                              ('rax,QWORD PTR [rsp+240]', 'rax,QWORD PTR [rsp+232]'),
                              ('call boom_derived_basic_11_23', 'call boom_derived_basic_11_22'),
                              ('boom_m9_body_L10:', 'boom_m9_body_L9:'),
                              ('boom_m9_body_P3_external_receiver:', '; no receiver')]:
            self.assertIn(before, asm)
            with self.subTest(before=before), self.assertRaises(ValueError):
                M.verify_slot(plan, slot, asm.replace(before, after, 1))

    def test_wrong_origin_or_reference_map(self):
        for changes in (dict(code_sha256=''), dict(original_PC_sequence=[]), dict(reference_maps=[]),
                        dict(ordinal=1), dict(descriptor=descriptor(4))):
            plan, slot, asm = fixture()
            slot['methods'][0].update(changes)
            with self.assertRaises(ValueError):
                M.verify_slot(plan, slot, asm)

    def test_reject_wrong_caller_or_overlapping_calls(self):
        for changes in (dict(caller_type_id=12), dict(label='other'), dict(user_argument_count=3),
                        dict(occurrences=[dict(PC=10, opcode=182, method_ordinal=0)])):
            plan, slot, asm = fixture()
            slot['call_sites'][0].update(changes)
            with self.assertRaises(ValueError):
                M.verify_slot(plan, slot, asm)


if __name__ == '__main__':
    unittest.main()
