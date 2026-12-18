"""Check native caller selection independently from the diagnostic symbol inventory."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest
from unittest.mock import patch


spec = spec_from_file_location('native_selected', Path(__file__).resolve().parents[1]
                               / 'scripts' / 'original-native-selected-calls.py')
D = module_from_spec(spec)
spec.loader.exec_module(D)


class SelectedNativeCalls(unittest.TestCase):
    def setUp(self):
        self.frontier = dict(symbol='boom_m8', method=dict(id=8, descriptor='()V'),
                             binding=dict(caller_method=90, constant=99))
        self.methods, self.bodies, self.added = [], {}, {}
        self.delta = dict(verified_unchanged_prefix_and_explicit_additions=True,
                          new_diagnostic_symbols=['boom_m8'],
                          source_map_additions=dict(selected_methods=self.added))
        self.add_caller(5, 182, [7, 7])

    def add_caller(self, uid, opcode, constants):
        code = b''.join(bytes([opcode, 0, c]) for c in constants) + b'\xb1'
        calls = [dict(kind='native_declaration', label='boom_m8', resolved_method=8, caller_method=uid,
                      caller_class=3, implemented=False, opcode=opcode, constant=c, descriptor='()V')
                 for c in constants]
        digest = sha256(code).hexdigest()
        self.methods.append(dict(UID=uid, Class=3, name='caller', descriptor='()V', Code_hex=code.hex(),
                                 Class_SHA256='a' * 64, Code_SHA256=digest, bindings=calls))
        self.added[str(uid)] = dict(class_id=3, name='caller', descriptor='()V',
                                    source_sha256='a' * 64, code_sha256=digest)
        name = f'boom_m{uid}_body'
        self.bodies[name] = (name + ' PROC FRAME\n' + '    call boom_m8\n' * len(constants)
                             + '    call boom_m80\n' + name + ' ENDP\n')

    def select(self):
        return D.select(self.delta, [self.frontier], self.methods, self.bodies)

    def test_selected_caller_replaces_unrelated_global_witness(self):
        (row, pcs), = self.select()['boom_m8']
        self.assertEqual((row['binding']['caller_method'], pcs), (5, [0, 3]))
        self.assertEqual(self.frontier['binding']['caller_method'], 90)

    def test_static_calls_with_multiple_constants(self):
        self.methods.clear()
        self.add_caller(5, 184, [9, 7, 9])
        self.assertEqual([(r['binding']['constant'], pcs) for r, pcs in self.select()['boom_m8']],
                         [(7, [3]), (9, [0, 6])])

    def test_qualify_keeps_all_callers_and_one_stop(self):
        self.add_caller(2, 182, [3])

        def qualify(sources, current, delta, frontiers):
            row, = frontiers
            call = row['binding']
            fact = dict(symbol=row['symbol'], binding=call, caller_Code_selected=True,
                        PCs=[0, 3] if call['caller_method'] == 5 else [0])
            return dict(verified=True, diagnostic_only=True, original_sites=[fact], inputs=[],
                        provided_methods_added=0, native_implementations_added=0, rows=frontiers)

        with patch.object(D.N, 'qualify', qualify):
            result = D.qualify(None, None, self.delta, [self.frontier], self.methods, self.bodies)
        self.assertEqual([s['binding']['caller_method'] for s in result['selected_calls']], [2, 5])
        self.assertEqual(result['selected_instructions'], 3)
        self.assertEqual(len(result['rows']), 1)

    def test_rejects_moved_calls_even_if_total_is_unchanged(self):
        self.add_caller(6, 182, [1])
        self.bodies['boom_m5_body'] = self.bodies['boom_m5_body'].replace('    call boom_m8\n', '', 1)
        self.bodies['boom_m6_body'] = self.bodies['boom_m6_body'].replace('boom_m80', 'boom_m8')
        self.assertRaisesRegex(ValueError, 'assembly body', self.select)

    def test_rejects_unselected_and_changed_code(self):
        with patch.dict(self.added, {}, clear=True):
            self.assertRaisesRegex(ValueError, 'Incomplete', self.select)
        self.methods[0]['Code_hex'] = 'b1'
        self.assertRaisesRegex(ValueError, 'Code', self.select)

    def test_rejects_unbound_declaration(self):
        self.methods[0]['bindings'] = []
        self.bodies['boom_m5_body'] = self.bodies['boom_m5_body'].replace('call boom_m8', 'call boom_m9')
        self.assertRaisesRegex(ValueError, 'Missing selected caller', self.select)

    def test_rejects_changed_binding_or_missing_instruction(self):
        binding = self.methods[0]['bindings'][0]
        for change in (dict(caller_class=6), dict(implemented=True), dict(opcode=183),
                       dict(constant=8), dict(descriptor='()J'), dict(resolved_method=9)):
            with self.subTest(change=change), patch.dict(binding, change):
                self.assertRaises(ValueError, self.select)


if __name__ == '__main__':
    unittest.main()
