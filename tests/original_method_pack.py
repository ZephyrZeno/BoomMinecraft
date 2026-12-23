"""Check method packing with real MASM procedure boundaries and local calls."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
import unittest


def load(name):
    path = Path(__file__).resolve().parents[1] / 'scripts' / (name + '.py')
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


B = load('original-method-pack')
SOURCE = load('batch-source')


class MethodPack(unittest.TestCase):
    def setUp(self):
        self.methods, self.units, self.texts = [], [], {}
        self.add(8, ['boom_m7', 'boom_trace_enter'], static=True)
        self.add(7, ['boom_m8', 'boom_trace_enter'])

    def add(self, uid, imports, static=False):
        name = f'boom_m{uid}'
        declarations = ''.join(f'EXTERN {k}:PROC\n' for k in imports)
        calls = ''.join(f'    call {k}\n' for k in imports)
        frame = ' FRAME' if static else ''
        text = (f'option casemap:none\n{declarations}PUBLIC {name}\nPUBLIC {name}_body\n.code\n'
                f'{name} PROC{frame}\n    jmp {name}_body\n{name} ENDP\n; class=example\n'
                f'{name}_body PROC FRAME\n{calls}    ret\n{name}_body ENDP\nEND\n')
        self.methods.append(dict(UID=uid, access=8 if static else 0))
        self.units.append(dict(UID=uid, assembly=dict(uid=uid, digest={}), imports=imports,
                               exports=[name, name + '_body'], complete_COFF_equal=True))
        self.source(len(self.methods) - 1, text)

    def source(self, index, text):
        digest = sha256(text.encode('ascii')).hexdigest()
        self.methods[index]['assembly_SHA256'] = self.units[index]['assembly']['digest']['sha256'] = digest
        self.texts[self.methods[index]['UID']] = text

    def pack(self):
        return B.pack(self.methods, self.units, lambda r: self.texts[r['uid']], SOURCE.procedure_spans)

    def test_recursive_group_keeps_both_entries_and_body_calls(self):
        result = self.pack()
        self.assertEqual(result['resolved_imports'], ['boom_m7', 'boom_m8'])
        self.assertEqual(result['imports'], ['boom_trace_enter'])
        self.assertEqual(result['assembly'].count('EXTERN boom_trace_enter:PROC'), 1)
        self.assertNotIn('EXTERN boom_m', result['assembly'])
        for text in self.texts.values():
            self.assertIn(text.split('.code\n')[1].removesuffix('END\n'), result['assembly'])
        self.methods.reverse()
        self.assertEqual(result, self.pack())
        self.units.reverse()
        self.assertEqual(result, self.pack())

    def test_unselected_entry_remains_external(self):
        self.methods.pop()
        self.units.pop()
        result = self.pack()
        self.assertEqual(result['resolved_imports'], [])
        self.assertIn('EXTERN boom_m7:PROC\n', result['assembly'])

    def test_keeps_precise_body_reference(self):
        self.add(9, ['boom_m8_body'])
        result = self.pack()
        self.assertIn('boom_m8_body', result['resolved_imports'])
        self.assertIn('    call boom_m8_body\n', result['assembly'])

    def test_missing_static_frame(self):
        self.source(0, self.texts[8].replace('boom_m8 PROC FRAME', 'boom_m8 PROC'))
        self.assertRaisesRegex(ValueError, 'procedure boundaries', self.pack)

    def test_local_data_collision(self):
        self.source(0, self.texts[8].replace('boom_m7:PROC', 'boom_m7:BYTE'))
        self.assertRaisesRegex(ValueError, 'imported as data', self.pack)

    def test_external_type_conflict(self):
        self.source(1, self.texts[7].replace('boom_trace_enter:PROC', 'boom_trace_enter:BYTE'))
        self.assertRaisesRegex(ValueError, 'Conflicting external', self.pack)

    def test_missing_or_extra_procedure(self):
        self.units[0]['exports'].pop()
        self.assertRaisesRegex(ValueError, 'Unqualified', self.pack)
        self.units[0]['exports'].append('boom_m8_body')
        self.source(0, self.texts[8].replace('; class=example', 'boom_other PROC\nboom_other ENDP'))
        self.assertRaisesRegex(ValueError, 'procedure boundaries', self.pack)

    def test_unsupported_directive_or_interleaved_data(self):
        original = self.texts[7]
        self.source(1, original.replace('.code', '.data\n.code'))
        self.assertRaisesRegex(ValueError, 'external declaration', self.pack)
        self.source(1, original.replace('; class=example', 'ALIGN 16'))
        self.assertRaisesRegex(ValueError, 'between procedures', self.pack)

    def test_different_coff_or_repeated_identity(self):
        self.units[1]['complete_COFF_equal'] = False
        self.assertRaisesRegex(ValueError, 'Unqualified', self.pack)
        self.units[1] = deepcopy(self.units[0])
        self.assertRaisesRegex(ValueError, 'one object', self.pack)


if __name__ == '__main__':
    unittest.main()
