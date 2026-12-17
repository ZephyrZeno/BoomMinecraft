"""Static reference Consumer checks for a noncapturing LambdaMetafactory call."""
import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import original_static_lambda as fixture


L = fixture.L
F = fixture.load('normal-lambda-static-cohort-source')
A = fixture.load('normal-lambda-ref-z-static-assembly')


def batch(argument='[F'):
    data = fixture.batch()
    record = data[0][0]
    p = record['contract']
    descriptor = '(' + argument + ')V'
    factory = '()Ljava/util/function/Consumer;'
    p.update(sam_name='accept', sam_descriptor=L.ACCEPT[1], factory_descriptor=factory,
             sam_result='V', instantiated_result='V', implementation_result='V',
             instantiated_arguments=[argument], implementation_arguments=[argument],
             instantiated_descriptor=descriptor)
    p['interface'].update(name=L.CONSUMER, source_sha256='iface')
    p['implementation'].update(name='write', descriptor=descriptor, interface=False)
    p['implementation_member'].update(name='write', descriptor=descriptor,
                                       code_sha256='method', class_sha256='host')
    record['methods'][1]['descriptor'] = factory
    record['methods'][2].update(name='accept', descriptor=L.ACCEPT[1])
    proof = data[1]['per_record']['20']
    proof['type_ids'] = {fixture.OBJ: 2, argument: 8}
    proof['SAM_original_declarations'] = [dict(UID=16, holder=3, name='accept', access=0x401,
                                              descriptor=L.ACCEPT[1], original_Class_SHA256='iface')]
    data[1]['original_array_types'] = [dict(id=8, name=argument, kind=3)]
    data[4]['selected_methods']['13'] = dict(class_id=4, name='write', descriptor=descriptor,
                                             code_sha256='method', source_sha256='host')
    return data


class ConsumerSource(unittest.TestCase):
    def test_generated_code(self):
        for argument in ('[F', '[I', '[[D', 'Ljava/lang/String;'):
            with self.subTest(argument=argument):
                p = batch(argument)[0][0]['contract']
                self.assertTrue(F.domain(p))
                raw = F.C.I.Source(F.generated_class(p))
                ops = list(F.C.I.stream(raw.code(raw.methods[2])['bytes']))
                self.assertEqual([(o['pc'], o['opcode']) for o in ops], [(0, 25), (2, 192), (5, 184), (8, 177)])
                name = argument if argument.startswith('[') else argument[1:-1]
                self.assertEqual(raw.class_name(ops[1]['operand']['Constant']), name)
                self.assertEqual(raw.member(ops[2]['operand']['Constant'])['descriptor'], '(' + argument + ')V')

    def test_void_pc_mapping(self):
        r = batch()[0][0]
        blob = F.generated_class(r['contract'])
        raw = F.C.I.Source(blob)
        for method, declaration in zip(r['methods'], raw.methods):
            method['code_sha256'] = hashlib.sha256(raw.code(declaration)['bytes']).hexdigest()
        text = ''.join(A.BASE.pc_source(i, pc) + f' jmp lambda_m{i}_done\n'
                       for i, pc in ((40, 1), (41, 4), (42, 5)))
        scratch = Path(__file__).resolve().parents[1] / '.boom'
        scratch.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=scratch) as tmp:
            path = Path(tmp) / 'Consumer.class'
            r['class_file'] = {'path': str(path)}
            path.write_bytes(blob)
            result, proof = A._all_method_PCs(r, text)
            self.assertTrue(proof['whole_PC_inverse'])
            self.assertIn(A.BASE.pc_source(42, 8) + ' jmp lambda_m42_done', result)
            code = raw.code(raw.methods[2])['bytes']
            self.assertEqual(blob.count(code), 1)
            path.write_bytes(blob.replace(code, code[:-1] + b'\xb0'))
            with self.assertRaises(ValueError):
                A._all_method_PCs(r, text)

    def test_result_and_binding_mismatches(self):
        for k, v in (('sam_result', 'I'), ('instantiated_result', 'J'), ('implementation_result', 'D'),
                     ('sam_name', 'test'), ('instantiated_descriptor', '([D)V'), ('captures', ['I']),
                     ('implementation_arguments', ['[D']), ('factory_descriptor', '()Ljava/lang/Object;')):
            with self.subTest(k=k):
                self.assertFalse(F.domain(dict(batch()[0][0]['contract'], **{k: v})))

    def test_exact_reference_only(self):
        for argument in ('I', 'D', 'F', 'Z'):
            self.assertFalse(F.domain(batch(argument)[0][0]['contract']))

    def test_array_binding(self):
        records, normal, *_ = batch()
        r = records[0]
        table = {'example/Host$Fn': 20, 'example/Host': 4, L.CONSUMER: 3, 'java/lang/Object': 2, '[F': 8}
        self.assertEqual(fixture.S.check_bindings(r, table, normal), table)
        normal['original_array_types'][0]['name'] = '[D'
        with self.assertRaises(ValueError):
            fixture.S.check_bindings(r, table, normal)

    def test_bridge_path(self):
        plan = L.project(*batch())
        self.assertEqual(plan['edges'], [(40, 7), (41, 40), (42, 13)])
        self.assertEqual(plan['tables'][0]['appended'], [dict(receiver=20, target=42)])

    def test_missing_or_changed_target(self):
        for key in (None, 'class_id', 'name', 'descriptor', 'code_sha256', 'source_sha256'):
            data = batch()
            methods = data[4]['selected_methods']
            if key is None:
                del methods['13']
            else:
                methods['13'][key] = 'different'
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)

    def test_abstract_declaration(self):
        for key, value in (('UID', 15), ('access', 0x409), ('holder', 2), ('descriptor', '([F)V'),
                           ('name', 'apply'), ('original_Class_SHA256', 'wrong')):
            data = batch()
            data[1]['per_record']['20']['SAM_original_declarations'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)

    def test_virtual_or_result_discard_not_selected(self):
        for key, value in (('reference_kind', 5), ('descriptor', '([F)I')):
            data = batch()
            data[0][0]['contract']['implementation'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                L.project(*data)

    def test_all_dispatch_tables_required(self):
        data = batch()
        data[4]['selected_dispatch_tables']['5'] = dict(id=5, resolved_method=16, interface=True)
        with self.assertRaises(ValueError):
            L.project(*data)


if __name__ == '__main__':
    unittest.main()
