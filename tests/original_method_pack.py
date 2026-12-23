"""Check method packing with real MASM procedure boundaries and local calls."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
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

    def pack(self, sources=None):
        return B.pack(self.methods, self.units, lambda r: self.texts[r['uid']], SOURCE.procedure_spans, sources=sources)

    def handler(self):
        rows = [dict(start=0, end=1, target=1, catch_type='example/Failure'),
                dict(start=0, end=1, target=1, catch_type=None)]
        code = dict(bytes=b'\x00\xb1', handlers=rows)
        original = dict(access=0, name='run', descriptor='()V')
        owner = dict(id=5, name='Example', origin=dict(loader='app', sha256='a' * 64), method_ids=[7])
        reader = SimpleNamespace(name='Example', methods=[original], code=lambda _: code)
        throwable = dict(id=4, origin=dict(source_id='jdk:java.base'))
        classes = {('bootstrap', 'java/lang/Throwable'): throwable, ('app', 'example/Failure'): dict(id=3)}
        sources = SimpleNamespace(classes={5: owner}, types={3: dict(ancestors=[4])},
                                  lookup=lambda loader, name: classes.get((loader, name)), raw=lambda _: reader)
        self.methods[1].update(original, Class=5, Class_SHA256='a' * 64, declared_slot=0,
                               original_handlers=deepcopy(rows), Code_hex=code['bytes'].hex(),
                               Code_SHA256=sha256(code['bytes']).hexdigest())
        table = ('.const\nALIGN 8\nboom_handlers7 DWORD 045584348h, 1, 2, 0\n'
                 '    QWORD OFFSET boom_handler_rows7, OFFSET boom_runtime_type_map, OFFSET boom_t4\n'
                 'boom_handler_rows7 LABEL BYTE\n'
                 '    DWORD 0, 1, 1, 0\n    QWORD OFFSET boom_t3\n'
                 '    DWORD 0, 1, 1, 0\n    QWORD 0\n')
        imports = {'boom_t4': 'BYTE', 'boom_t3': 'BYTE', 'boom_runtime_type_map': 'BYTE',
                   'boom_exception_match32': 'PROC'}
        self.units[1]['imports'].extend(imports)
        text = self.texts[7].replace('PUBLIC boom_m7\n', ''.join(
            f'EXTERN {n}:{t}\n' for n, t in imports.items()) + 'PUBLIC boom_m7\n')
        text = text.replace('; class=example', table + '.code\n\n; class=example')
        text = text.replace('    ret', '    lea r8, boom_handlers7\n    call boom_exception_match32\n    ret')
        self.source(1, text)
        return sources, table

    def test_handler_table_is_linkable_and_keeps_search_order(self):
        sources, table = self.handler()
        result = self.pack(sources)
        self.assertEqual(result['handler_sha256'], {'7': sha256(table.encode()).hexdigest()})
        self.assertEqual(result['assembly'].count(table), 1)
        self.assertIn('PUBLIC boom_handlers7\n', result['assembly'])
        self.assertIn('boom_handlers7', result['exports'])
        self.assertNotIn('boom_handlers7', result['procedure_hashes'])
        self.assertNotIn('boom_handler_rows7', result['exports'])

    def test_handler_needs_original_class_and_code(self):
        sources, _ = self.handler()
        self.assertRaisesRegex(ValueError, 'Original Class sources', self.pack)
        self.methods[1]['Class_SHA256'] = 'b' * 64
        self.assertRaisesRegex(ValueError, 'Class or Code', self.pack, sources)
        self.methods[1]['Class_SHA256'] = 'a' * 64
        self.methods[1]['original_handlers'].reverse()
        self.assertRaisesRegex(ValueError, 'handler method changed', self.pack, sources)

    def test_handler_metadata_and_dispatch_are_bound_to_the_method(self):
        sources, _ = self.handler()
        original = self.texts[7]
        for before, after in [('QWORD OFFSET boom_t3', 'QWORD 0'), ('0, 1, 1, 0', '0, 1, 0, 0'),
                              ('lea r8, boom_handlers7', 'lea r8, boom_handlers8'),
                              ('; class=example', 'ALIGN 16'), ('.const', '.data\n.const')]:
            with self.subTest(after=after):
                self.source(1, original.replace(before, after))
                self.assertRaises(ValueError, self.pack, sources)

    def test_another_method_cannot_claim_a_handler_table(self):
        sources, _ = self.handler()
        self.add(9, ['boom_handlers7'])
        self.assertRaisesRegex(ValueError, 'handler table imported', self.pack, sources)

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
