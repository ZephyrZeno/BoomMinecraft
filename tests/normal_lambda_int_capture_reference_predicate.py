"""An int capture remains four bytes even when the SAM performs a reference cast."""
from pathlib import Path
import importlib.util
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts/normal-lambda-int-capture-reference-predicate.py'
spec = importlib.util.spec_from_file_location('int_reference_tests', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)
OBJ = 'Ljava/lang/Object;'
BYTE = 'Ljava/lang/Byte;'


def example():
    site = dict(method=1, name='make', descriptor='()V', pc=2, code_sha256='a' * 64)
    impl = dict(reference_kind=6, interface=False, owner='sample/Host', name='accept',
                descriptor='(ILjava/lang/Byte;)Z')
    return dict(rule=M.RULE, generated_name='sample/Generated', interface=dict(name='java/util/function/Predicate'),
                captures=['I'], sam_arguments=[OBJ], instantiated_arguments=[BYTE], implementation_arguments=['I', BYTE],
                sam_result='Z', instantiated_result='Z', implementation_result='Z', implementation=impl,
                source_instruction=site, source_instructions=[site], factory_descriptor='(I)Ljava/util/function/Predicate;',
                sam_name='test', sam_descriptor='(Ljava/lang/Object;)Z')


class Predicates(unittest.TestCase):
    def test_cast_occurs_before_static_call(self):
        raw = M.C.I.Source(M.generated_class(example()))
        self.assertEqual([f['descriptor'] for f in raw.fields], ['I'])
        self.assertEqual([m['name'] for m in raw.methods], ['<init>', '$capture', 'test'])
        ops = list(M.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([op['opcode'] for op in ops], [42, 180, 25, 192, 184, 172])
        self.assertEqual(raw.member(ops[-2]['operand']['Constant'])['descriptor'], '(ILjava/lang/Byte;)Z')

    def test_int_has_no_reference_root(self):
        layout = M.capture_layout(example())
        self.assertEqual((layout['reference_prefix'], layout['payload_bytes']), (0, 4))
        self.assertFalse(layout['fields'][0]['reference'])

    def test_abi2_groups_reference_before_int(self):
        plan = dict(example(), captures=['I', OBJ], implementation_arguments=['I', OBJ, BYTE])
        data = M.capture_layout(plan)
        self.assertEqual(data['reference_prefix'], 1)
        self.assertEqual([(f['offset'], f['storage_bytes']) for f in data['fields']], [(8, 4), (0, 8)])

    def test_no_primitive_sam_boxing_or_widening(self):
        for update in (dict(sam_arguments=['I']), dict(instantiated_arguments=['I']),
                       dict(implementation_arguments=['I', 'I']), dict(implementation_result='I'),
                       dict(implementation=dict(reference_kind=5)), dict(captures=['J']),
                       dict(captures=[OBJ], implementation_arguments=[OBJ, BYTE]), dict(captures=[])):
            with self.subTest(update=update):
                self.assertFalse(M.domain(dict(example(), **update)))

    def test_previous_predicate_domain_stays_separate(self):
        self.assertFalse(M.REF.domain(dict(example(), rule=M.REF.RULE)))
        self.assertFalse(M.domain(dict(example(), rule=M.REF.RULE)))

    def test_marshal_cell_limit(self):
        for n in (15, 16):
            plan = dict(example(), captures=['I'] * n, implementation_arguments=['I'] * n + [BYTE])
            self.assertEqual(M.domain(plan), n == 15)

    def test_duplicate_pc_fails(self):
        plan = example()
        plan['source_instructions'].append(dict(plan['source_instruction']))
        with self.assertRaises(ValueError):
            M.generated_class(plan)


if __name__ == '__main__':
    unittest.main()
