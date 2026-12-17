"""Exact long callbacks across JVM locals, native arguments and interface dispatch."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import original_static_lambda as fixture


L = fixture.L
F = fixture.load('normal-lambda-static-primitive-sam-source')
A = fixture.load('normal-lambda-ref-z-static-assembly')
NAME = 'java/util/function/LongUnaryOperator'
FACTORY = f'()L{NAME};'


def batch():
    data = fixture.batch()
    record = data[0][0]
    p = record['contract']
    p.update(rule=F.E.RULE, sam_name='applyAsLong', factory_descriptor=FACTORY,
             sam_descriptor='(J)J', instantiated_descriptor='(J)J',
             sam_arguments=['J'], instantiated_arguments=['J'], implementation_arguments=['J'],
             sam_result='J', instantiated_result='J', implementation_result='J',
             primitive_type_adaptation='exact_descriptor_identity_only',
             ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False))
    p['interface'].update(name=NAME, source_sha256='iface')
    p['implementation'].update(name='next', descriptor='(J)J', interface=False)
    p['implementation_member'].update(name='next', descriptor='(J)J', access=0x100a,
                                       code_sha256='method', class_sha256='host')
    record['layout'] = F.capture_layout(p)
    record['methods'][1]['descriptor'] = FACTORY
    record['methods'][2].update(name='applyAsLong', descriptor='(J)J')
    facts = data[1]['per_record']['20']
    facts.update(type_ids={fixture.OBJ: 2}, SAM_original_declarations=[
        dict(UID=16, holder=3, name='applyAsLong', descriptor='(J)J', access=0x401,
             original_Class_SHA256='iface')])
    data[4]['selected_methods']['13'] = dict(class_id=4, name='next', descriptor='(J)J',
                                             code_sha256='method', source_sha256='host')
    return data


class LongUnary(unittest.TestCase):
    def test_jvm_slots_and_return(self):
        p = batch()[0][0]['contract']
        self.assertTrue(F.primitive_sam_domain(p))
        self.assertTrue(F.OLD.F.domain(p))
        raw = F.C.I.Source(F.generated_class(p))
        self.assertEqual([raw.code(m)['max_locals'] for m in raw.methods], [1, 0, 3])
        ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
        self.assertEqual([(o['pc'], o['opcode']) for o in ops], [(0, 22), (2, 184), (5, 173)])
        self.assertEqual(ops[0]['operand']['Local'], 1)
        self.assertEqual(raw.member(ops[1]['operand']['Constant'])['descriptor'], '(J)J')
        self.assertEqual(A.BASE.argument_load('J', 8), ' mov rax,QWORD PTR [r12+8]\n')

    def test_pc_mapping_checks_actual_lreturn(self):
        r = batch()[0][0]
        blob = F.generated_class(r['contract'])
        raw = F.C.I.Source(blob)
        for row, method in zip(r['methods'], raw.methods):
            row['code_sha256'] = sha256(raw.code(method)['bytes']).hexdigest()
        code = raw.code(raw.methods[2])['bytes']
        self.assertEqual(blob.count(code), 1)
        text = ''.join(A.BASE.pc_source(i, pc) + f' jmp lambda_m{i}_done\n'
                       for i, pc in ((40, 1), (41, 4), (42, 2)))
        scratch = Path(__file__).resolve().parents[1] / '.boom'
        scratch.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=scratch) as tmp:
            path = Path(tmp) / 'Operator.class'
            r['class_file'] = {'path': str(path)}
            path.write_bytes(blob)
            result, proof = A._all_method_PCs(r, text)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(A.BASE.pc_source(42, 5) + ' jmp lambda_m42_done', result)
            for opcode in (172, 176, 177):
                path.write_bytes(blob.replace(code, code[:-1] + bytes([opcode])))
                with self.subTest(opcode=opcode), self.assertRaises(ValueError):
                    A._all_method_PCs(r, text)

    def test_no_boxing_captures_or_width_changes(self):
        for key, value in [('sam_result', 'I'), ('instantiated_result', 'D'), ('implementation_result', 'Z'),
                           ('sam_arguments', ['Ljava/lang/Long;']), ('sam_descriptor', '(I)J'),
                           ('implementation_arguments', ['I']), ('instantiated_descriptor', '(J)I'),
                           ('instantiated_arguments', ['D']), ('sam_name', 'apply'), ('captures', ['J']),
                           ('factory_descriptor', '(J)L' + NAME + ';'), ('primitive_type_adaptation', 'widen')]:
            p = batch()[0][0]['contract']
            p[key] = value
            with self.subTest(key=key):
                self.assertFalse(F.primitive_sam_domain(p))
                self.assertFalse(F.OLD.F.domain(p))

    def test_ordinary_static_only(self):
        for group, key, value in [('implementation', 'reference_kind', 5),
                                  ('implementation_member', 'access', 0x108),
                                  ('implementation_member', 'access', 0x408),
                                  ('implementation_member', 'access', 2),
                                  ('implementation', 'descriptor', '(J)I'),
                                  ('interface', 'name', 'java/util/function/Function'),
                                  ('ordinary_target', 'CallerSensitive', True),
                                  ('ordinary_target', 'signature_polymorphic', True)]:
            p = batch()[0][0]['contract']
            p[group][key] = value
            with self.subTest(group=group, key=key, value=value):
                self.assertFalse(F.primitive_sam_domain(p))

    def test_metadata_and_bindings(self):
        records, normal, *_ = batch()
        old = dict(type_capacity=20, method_capacity=40, field_capacity=10)
        new = dict(type_capacity=21, method_capacity=43, field_capacity=10, new_capture_fields=0,
                   new_reference_fields=0, new_scalar_fields=0, **{'old_' + k: v for k, v in old.items()})
        self.assertEqual(fixture.S.check_tail(records, old, new), [20])
        names = {'example/Host$Fn': 20, 'example/Host': 4, 'java/lang/Object': 2, NAME: 3}
        self.assertEqual(fixture.S.check_bindings(records[0], names, normal), names)
        with self.assertRaises(ValueError):
            fixture.S.check_bindings(records[0], dict(names, J=7), normal)
        records[0]['contract']['rule'] = fixture.S.M.C.RULE
        with self.assertRaises(ValueError):
            fixture.S.check_tail(records, old, new)

    def test_dispatch(self):
        plan = L.project(*batch())
        self.assertEqual(plan['edges'], [(40, 7), (41, 40), (42, 13)])
        self.assertEqual(plan['tables'][0]['appended'], [dict(receiver=20, target=42)])

    def test_changed_static_target(self):
        for key in ('class_id', 'name', 'descriptor', 'source_sha256', 'code_sha256'):
            data = batch()
            data[4]['selected_methods']['13'][key] = 'changed'
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)

    def test_changed_sam(self):
        for key, value in [('access', 0x409), ('UID', 19), ('holder', 4), ('name', 'apply'),
                           ('original_Class_SHA256', 'wrong'), ('descriptor', '(J)I')]:
            data = batch()
            data[1]['per_record']['20']['SAM_original_declarations'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)


if __name__ == '__main__':
    unittest.main()
