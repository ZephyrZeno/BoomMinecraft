"""Original bridge discovery, table identity and packed MASM tests."""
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


B = load('original-virtual-bridge-batch')
SOURCE = load('batch-source')
CALL = 'boom_batch_call_3_257_182'
BODY = bytes.fromhex('2ab60101b0')


class Discovery(unittest.TestCase):
    def setUp(self):
        self.name = 'example/Box'
        self.attrs = dict(bytes=BODY, handlers=[], max_stack=1, max_locals=1)
        self.declaration = dict(name='get', access=0x1041, descriptor='()Ljava/lang/Object;')
        self.methods = [self.declaration]
        self.cls = dict(id=3, method_ids=[7], name=self.name, origin={'sha256': 'a' * 64})
        self.receiver = dict(receiver=8, target=9, error=0)
        self.table_row = dict(id=11, rows=[self.receiver], array_target=None,
                              array_error=14, diagnostic=None)
        self.call = dict(label=CALL, table=11, class_sha256='a' * 64, constant=257,
                         caller_methods=[7], caller_class=3, opcode=182, diagnostic=None,
                         descriptor='()Lexample/Value;')
        self.selection = dict(dispatch_rows_pruned=False, selected_methods={'9': {}},
                              selected_classes=[dict(class_id=3)], selected_dispatch_sites={},
                              selected_dispatch_tables={}, unprovided_diagnostic_symbols=['boom_m7'])

    def code(self, decl):
        return self.attrs

    def member(self, cp):
        self.assertEqual(cp, 257)
        return dict(name='get', descriptor='()Lexample/Value;', interface=False)

    def site(self, label):
        self.assertEqual(label, CALL)
        return self.call

    def table(self, number):
        self.assertEqual(number, 11)
        return self.table_row

    def discover(self):
        return B.discover([self.cls], self.selection, self, lambda owner: self)

    def test_exact_compiler_request_including_unsigned_cp(self):
        self.assertEqual(self.discover()['requests'], [
            dict(method_id=7, class_id=3, class_sha256='a' * 64, code_sha256=sha256(BODY).hexdigest(),
                 name='get', descriptor='()Ljava/lang/Object;')])

    def test_shared_call_with_two_return_types(self):
        self.cls['method_ids'].append(8)
        self.methods.append(dict(self.declaration, descriptor='()Lexample/Base;'))
        self.selection['unprovided_diagnostic_symbols'].append('boom_m8')
        self.call['caller_methods'].append(8)
        self.assertEqual([r['method_id'] for r in self.discover()['requests']], [7, 8])

    def test_unselected_array_target_defers_whole_bridge(self):
        self.table_row.update(array_target=13, array_error=0)
        self.assertEqual(self.discover()['unresolved'], {7: 'pending_receiver'})
        self.assertFalse(self.discover()['requests'])

    def test_preserve_abstract_receiver_error(self):
        self.receiver.update(target=None, error=14)
        self.assertEqual(len(self.discover()['requests']), 1)
        self.receiver.update(error=0)
        self.assertRaisesRegex(ValueError, 'receiver result', self.discover)

    def test_unindexed_caller_is_not_compiled(self):
        self.call.update(caller_methods=[10])
        self.assertEqual(self.discover()['unresolved'], {7: 'unindexed'})

    def test_no_class_state_or_changed_code_shape(self):
        self.selection.update(selected_classes=[])
        self.assertFalse(self.discover()['requests'])
        self.selection.update(selected_classes=[dict(class_id=3)])
        self.attrs.update(handlers=[{}])
        self.assertFalse(self.discover()['requests'])
        self.attrs.update(handlers=[], bytes=BODY[:-1] + b'\xac')
        self.assertFalse(self.discover()['requests'])

    def test_changed_cached_table_or_site(self):
        self.selection['selected_dispatch_tables']['11'] = deepcopy(self.table_row)
        self.selection['selected_dispatch_sites'][CALL] = deepcopy(self.call)
        self.assertEqual(len(self.discover()['requests']), 1)
        self.receiver.update(receiver=12)
        self.assertRaisesRegex(ValueError, 'installed dispatch', self.discover)
        self.receiver.update(receiver=8)
        self.call.update(constant=1)
        self.assertRaisesRegex(ValueError, 'installed dispatch', self.discover)

    def test_repeated_pending_identity_or_pruning(self):
        self.selection['selected_methods']['7'] = {}
        self.assertRaisesRegex(ValueError, 'pending method', self.discover)
        self.selection.update(dispatch_rows_pruned=True)
        self.assertRaisesRegex(ValueError, 'Complete receiver', self.discover)


class Assembly(unittest.TestCase):
    def setUp(self):
        self.methods, self.units, self.texts = [], [], {}
        for uid in (8, 7):
            name = f'boom_m{uid}'
            text = (f'option casemap:none\nEXTERN {CALL}:PROC\nPUBLIC {name}\n'
                    f'PUBLIC {name}_body\n.code\n{name} PROC\n    jmp {name}_body\n{name} ENDP\n'
                    f'; original\n{name}_body PROC FRAME\n    call {CALL}\n    ret\n{name}_body ENDP\n\nEND\n')
            self.texts[uid] = text
            digest = sha256(text.encode('ascii')).hexdigest()
            binding = dict(kind='virtual_dispatch', label=CALL, caller_method=uid, caller_class=3,
                           opcode=182, constant=257)
            self.methods.append(dict(UID=uid, Class=3, access=0x1041, emitted_PCs=[0, 1, 4],
                                original_handlers=[], max_locals=1, max_stack=1, bindings=[binding],
                                Code_hex=BODY.hex(), Code_SHA256=sha256(BODY).hexdigest(),
                                assembly_SHA256=digest))
            self.units.append(dict(UID=uid, assembly=dict(uid=uid, digest=dict(sha256=digest)),
                                   complete_COFF_equal=True, exports=[name, name + '_body'], imports=[CALL]))

    def pack(self):
        return B.pack(self.methods, self.units, lambda ref: self.texts[ref['uid']], SOURCE.procedure_spans)

    def test_sorted_shared_external_and_unchanged_code(self):
        out = self.pack()
        self.assertEqual(out['assembly'].count(f'EXTERN {CALL}:PROC'), 1)
        self.assertEqual(out['exports'], ['boom_m7', 'boom_m7_body', 'boom_m8', 'boom_m8_body'])
        self.assertEqual(len(out['procedure_hashes']), 4)
        self.methods.reverse()
        self.assertEqual(out, self.pack())

    def test_changed_method_source(self):
        self.texts[7] += '\n'
        self.assertRaisesRegex(ValueError, 'Unqualified', self.pack)

    def test_changed_method_binding(self):
        self.methods[0]['bindings'][0]['constant'] = 1
        self.assertRaisesRegex(ValueError, 'binding', self.pack)

    def test_reject_missing_import_or_uncorroborated_object(self):
        self.units[0]['imports'] = []
        self.assertRaisesRegex(ValueError, 'imports', self.pack)
        self.units[0]['complete_COFF_equal'] = False
        self.assertRaisesRegex(ValueError, 'Unqualified', self.pack)

    def test_no_extra_procedures_outside_the_verified_pair(self):
        self.texts[8] = self.texts[8].replace('; original', 'boom_extra PROC\nboom_extra ENDP')
        digest = sha256(self.texts[8].encode('ascii')).hexdigest()
        self.units[0]['assembly']['digest']['sha256'] = self.methods[0]['assembly_SHA256'] = digest
        self.assertRaisesRegex(ValueError, 'procedure boundaries', self.pack)


if __name__ == '__main__':
    unittest.main()
