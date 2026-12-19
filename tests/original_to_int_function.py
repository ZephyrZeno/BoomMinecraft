"""Noncapturing ToIntFunction with a narrower reference type at the SAM boundary."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import original_static_lambda as fixture


L = fixture.L
F = fixture.load('normal-lambda-static-cohort-source')
A = fixture.load('normal-lambda-ref-z-static-assembly')
ENUM = 'Ljava/lang/Enum;'
SAM = ('applyAsInt', '(Ljava/lang/Object;)I')


def batch(actual=ENUM, argument=fixture.OBJ):
    data = fixture.batch()
    record = data[0][0]
    p = record['contract']
    factory = '()Ljava/util/function/ToIntFunction;'
    desc = '(' + argument + ')I'
    p.update(sam_name=SAM[0], sam_descriptor=SAM[1], sam_result='I', factory_descriptor=factory,
             instantiated_arguments=[actual], instantiated_descriptor='(' + actual + ')I',
             instantiated_result='I', implementation_arguments=[argument], implementation_result='I')
    p['interface'].update(name=L.TO_INT, source_sha256='iface')
    p['implementation'].update(name='index', descriptor=desc, interface=False)
    p['implementation_member'].update(name='index', descriptor=desc, access=0x100a,
                                       code_sha256='method', class_sha256='host')
    record['methods'][1]['descriptor'] = factory
    record['methods'][2].update(name=SAM[0], descriptor=SAM[1])
    proof = data[1]['per_record']['20']
    proof['type_ids'] = {fixture.OBJ: 2, ENUM: 8}
    proof['SAM_original_declarations'] = [
        dict(UID=16, holder=3, name=SAM[0], access=0x401, descriptor=SAM[1], original_Class_SHA256='iface')]
    data[4]['selected_methods']['13'] = dict(class_id=4, name='index', descriptor=desc,
                                             code_sha256='method', source_sha256='host')
    return data


class ToIntFunction(unittest.TestCase):
    def test_narrow_input_even_when_implementation_accepts_object(self):
        for arg in (ENUM, fixture.OBJ):
            with self.subTest(argument=arg):
                p = batch(argument=arg)[0][0]['contract']
                self.assertTrue(F.reference_to_int(p))
                raw = F.C.I.Source(F.generated_class(p))
                ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
                self.assertEqual([(o['pc'], o['opcode']) for o in ops], [(0, 25), (2, 192), (5, 184), (8, 172)])
                self.assertEqual(raw.class_name(ops[1]['operand']['Constant']), 'java/lang/Enum')
                self.assertEqual(raw.member(ops[2]['operand']['Constant'])['descriptor'], '(' + arg + ')I')

    def test_exact_object_omits_cast(self):
        p = batch(actual=fixture.OBJ)[0][0]['contract']
        raw = F.C.I.Source(F.generated_class(p))
        self.assertEqual([o['opcode'] for o in F.C.I.stream(raw.code(raw.methods[2])['bytes'])], [25, 184, 172])

    def test_actual_return_pc_and_opcode(self):
        r = batch()[0][0]
        blob = F.generated_class(r['contract'])
        raw = F.C.I.Source(blob)
        for method, decl in zip(r['methods'], raw.methods, strict=True):
            method['code_sha256'] = sha256(raw.code(decl)['bytes']).hexdigest()
        text = ''.join(A.BASE.pc_source(i, pc) + f' jmp lambda_m{i}_done\n'
                       for i, pc in ((40, 1), (41, 4), (42, 5)))
        scratch = Path(__file__).resolve().parents[1] / '.boom'
        scratch.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=scratch) as tmp:
            path = Path(tmp) / 'Index.class'
            path.write_bytes(blob)
            r['class_file'] = {'path': str(path)}
            updated, proof = A._all_method_PCs(r, text)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(A.BASE.pc_source(42, 8) + ' jmp lambda_m42_done', updated)
            code = raw.code(raw.methods[2])['bytes']
            self.assertEqual(blob.count(code), 1)
            for op in (0xb0, 0xb1, 0xad):
                path.write_bytes(blob.replace(code, code[:-1] + bytes([op])))
                self.assertRaises(ValueError, A._all_method_PCs, r, text)

    def test_reject_boxing_capture_and_signature_changes(self):
        for key, value in [('sam_result', 'J'), ('implementation_result', 'Ljava/lang/Integer;'),
                           ('instantiated_result', 'Z'), ('captures', [ENUM]), ('sam_name', 'apply'),
                           ('instantiated_descriptor', '(I)I'), ('sam_descriptor', '(I)I'),
                           ('factory_descriptor', '()Ljava/lang/Object;'), ('sam_arguments', [ENUM])]:
            with self.subTest(key=key):
                plan = batch()[0][0]['contract']
                plan[key] = value
                self.assertFalse(F.reference_to_int(plan))
                self.assertFalse(fixture.S._supported(plan))

    def test_reject_unrelated_argument_and_primitive(self):
        self.assertFalse(F.domain(batch(argument='Ljava/lang/String;')[0][0]['contract']))
        self.assertFalse(F.domain(batch(actual='I')[0][0]['contract']))

    def test_only_concrete_static_implementation(self):
        for key, val in [('access', 0x108), ('access', 0x408), ('access', 1), ('name', 'other'),
                         ('owner', 'Other'), ('descriptor', '(Ljava/lang/Object;)J')]:
            with self.subTest(key=key, value=val):
                p = batch()[0][0]['contract']
                p['implementation_member'][key] = val
                self.assertFalse(F.domain(p))
        p = batch()[0][0]['contract']
        p['implementation']['reference_kind'] = 5
        self.assertFalse(F.domain(p))

    def test_interface_table_and_implementation(self):
        proof = L.project(*batch())
        self.assertEqual(proof['edges'], [(40, 7), (41, 40), (42, 13)])
        self.assertEqual(proof['tables'][0]['appended'], [dict(receiver=20, target=42)])

    def test_cast_binding_required(self):
        records, normal, *_ = batch()
        types = {'example/Host$Fn': 20, 'example/Host': 4, L.TO_INT: 3, 'java/lang/Object': 2, 'java/lang/Enum': 8}
        self.assertEqual(fixture.S.check_bindings(records[0], types, normal), types)
        del types['java/lang/Enum']
        self.assertRaises(ValueError, fixture.S.check_bindings, records[0], types, normal)

    def test_wrong_sam_or_implementation(self):
        data = batch()
        data[1]['per_record']['20']['SAM_original_declarations'][0]['descriptor'] = '(Ljava/lang/Object;)J'
        self.assertRaises(ValueError, L.project, *data)
        data = batch()
        data[4]['selected_methods']['13']['code_sha256'] = 'different'
        self.assertRaises(ValueError, L.project, *data)
