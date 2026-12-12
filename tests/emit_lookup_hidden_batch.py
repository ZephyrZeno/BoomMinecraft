"""Closed checks on spread emission and source-site preservation."""
import copy
import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('test_lookup_emitter', ROOT/'scripts/emit-lookup-hidden-batch.py')
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class MethodCoverage(unittest.TestCase):
    def setUp(self):
        raw, owners, emitted = [], [], []
        maps = [dict(pc=0, local_slots=[0], operand_values=[]), dict(pc=1, local_slots=[0], operand_values=[0])]
        for i, name in enumerate(('invoke', '<clinit>')):
            descriptor = '()V' if i else '(Ljava/lang/Object;)Ljava/lang/Object;'
            row = dict(name=name, descriptor=descriptor, access=8)
            code = str(i)*64
            owners.append(dict(row, id=3+i, code_sha256=code))
            raw.append(dict(row, code_sha256=code, body=dict(code_length=2, instructions=[dict(pc=0), dict(pc=1)])))
            emitted.append(dict(row, method_uid=3+i, ordinal=i, original_pcs=[0, 1],
                                original_code_sha256=code, reference_maps=copy.deepcopy(maps) if not i else [],
                                clinit_uses_body_entry=bool(i)))
        self.args = (dict(methods=emitted), dict(methods=owners), dict(methods=raw), dict(expected_reference_maps=maps))
        self.entry = emitted[0]

    def test_reference_result(self):
        methods = M._methods(*self.args)
        self.assertEqual([row['method_uid'] for row in methods], [3, 4])
        self.assertEqual(methods[0]['reference_maps'][-1]['operand_values'], [0])

    def test_pc_sequence_changed(self):
        self.entry['original_pcs'].reverse()
        with self.assertRaises(ValueError):
            M._methods(*self.args)

    def test_dropped_reference(self):
        self.entry['reference_maps'][1]['operand_values'].clear()
        with self.assertRaises(ValueError):
            M._methods(*self.args)

    def test_wrong_original(self):
        for name, value in (('method_uid', 4), ('ordinal', 1), ('original_code_sha256', '1'*64),
                            ('access', 0), ('descriptor', '()V'), ('name', 'invokeStatic')):
            with self.subTest(name=name):
                args = copy.deepcopy(self.args)
                args[0]['methods'][0][name] = value
                with self.assertRaises(ValueError):
                    M._methods(*args)

    def test_initializer_required(self):
        self.args[0]['methods'].pop()
        with self.assertRaises(ValueError):
            M._methods(*self.args)


if __name__ == '__main__':
    unittest.main()
