"""Check original invokespecial errors through the normal call-adapter builder."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-ready-batch.py'
spec = importlib.util.spec_from_file_location('special_batch', path)
READY = importlib.util.module_from_spec(spec)
spec.loader.exec_module(READY)
A = READY.ADAPTERS


class SpecialCall(unittest.TestCase):
    def setUp(self):
        self.classes, self.raw, self.types = [], [], {}
        for i, name in enumerate(('p/Bridge', 'p/Middle', 'p/Parent')):
            access = 0x421
            parent = ('p/Middle', 'p/Parent', None)[i]
            self.classes.append(dict(id=i, name=name, access=access, superclass=parent, method_ids=[],
                                     origin=dict(loader='app', sha256=sha256(name.encode()).hexdigest())))
            self.raw.append(SimpleNamespace(name=name, parent=parent, access=access, methods=[],
                                            code=lambda m: m.get('code')))
            self.types[i] = dict(ancestors=list(range(i + 1, 3)))
        self.classes[0]['method_ids'] = [100]
        self.classes[2]['method_ids'] = [101]
        self.member = dict(owner='p/Parent', name='run', descriptor='()V', interface=False)
        code = bytes.fromhex('2ab70001b1')
        self.raw[0].methods = [dict(name='bridge', descriptor='()V', access=1, code=dict(bytes=code))]
        self.raw[0].cp = [None, (10, 0)]
        self.raw[0].member = lambda cp: self.member
        self.raw[2].methods = [dict(name='run', descriptor='()V', access=0x401)]
        self.sources = SimpleNamespace(classes=self.classes, types=self.types,
            raw=lambda cls: self.raw[cls['id']], lookup=self.lookup, summary=dict(dispatch={}, string_concat={}))
        self.label = 'boom_batch_call_0_1_183'
        self.binding = dict(kind='special_selection_error', label=self.label, opcode=183, constant=1,
                            caller_method=100, caller_class=0, descriptor='()V', resolved_method=101, implemented=False)
        digest = self.classes[0]['origin']['sha256']
        self.method = dict(UID=100, Class=0, bindings=[self.binding], Class_SHA256=digest, Code_hex=code.hex(),
                           Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4], assembly_SHA256='asm')
        self.unit = dict(UID=100, imports=[self.label], complete_COFF_equal=True,
                         assembly=dict(digest=dict(sha256='asm')))
        self.selection = {key: None for key in A.T.A.IDENTITIES}
        self.selection.update(selected_classes=[], selected_function_sha256={}, dispatch_rows_pruned=False,
            unprovided_diagnostic_symbols=[],
            selected_methods={'100': dict(class_id=0, source_sha256=digest, code_sha256=self.method['Code_SHA256'],
                                          name='bridge', descriptor='()V')})

    def lookup(self, loader, name):
        return next((c for c in self.classes if c['name'] == name and c['origin']['loader'] == loader), None)

    def prepare(self):
        return READY.prepare_adapters(self.sources, self.selection, [self.method], [self.unit], [self.label])

    def test_abstract_super_call_has_no_receiver_table(self):
        before = deepcopy(self.selection)
        result = self.prepare()
        self.assertEqual(self.selection, before)
        self.assertFalse(result['deferred_whole_sites'])
        self.assertIsNone(result['ready']['dispatch_data'])
        self.assertEqual(result['unit']['imports'], [])
        self.assertEqual(result['unit']['exports'], [self.label])
        self.assertEqual(result['unit']['positions'], [dict(label=self.label, caller=100, PC=1, end_PC=4, opcode=183)])
        self.assertIn(' mov DWORD PTR [rcx],14\n xor eax,eax\n ret\n', result['unit']['assembly'])
        self.assertEqual(result['ready']['special'][self.label]['selected']['method'], 101)

    def test_acc_super_starts_with_direct_parent(self):
        self.classes[1]['method_ids'] = [102]
        self.raw[1].methods = [dict(name='run', descriptor='()V', access=0x401)]
        site = self.prepare()['ready']['special'][self.label]
        self.assertEqual((site['resolved']['method'], site['selected']['method'], site['lookup_class']), (101, 102, 1))
        self.raw[1].methods[0].update(access=1, code=dict(bytes=b'\xb1'))
        self.assertRaisesRegex(ValueError, 'abstract', self.prepare)

    def test_reject_changed_or_non_abstract_declaration(self):
        for flags in [1, 0x409, 0x402, 0x411, 0x501]:
            with self.subTest(flags=flags):
                self.raw[2].methods[0]['access'] = flags
                self.assertRaises(ValueError, self.prepare)
        self.raw[2].methods[0].update(access=0x401, code=dict(bytes=b'\xb1'))
        self.assertRaises(ValueError, self.prepare)

    def test_resolution_cannot_change_owner_or_slot(self):
        self.binding['resolved_method'] = 102
        self.assertRaisesRegex(ValueError, 'resolved', self.prepare)
        self.binding['resolved_method'] = 101
        self.classes[2]['origin']['loader'] = 'other'
        self.assertRaisesRegex(ValueError, 'superclass', self.prepare)

    def test_interface_and_constructor_are_not_class_selection_failures(self):
        self.raw[0].cp[1] = (11, 0)
        self.assertRaisesRegex(ValueError, 'Methodref', self.prepare)
        self.raw[0].cp[1] = (10, 0)
        self.member['name'] = '<init>'
        self.assertRaisesRegex(ValueError, 'name or type', self.prepare)

    def test_reject_wrong_invocation_kind_or_previously_bound_entry(self):
        for change in (dict(kind='virtual_dispatch'), dict(implemented=True), dict(resolved_method=None)):
            with self.subTest(change=change):
                self.method['bindings'] = [dict(self.binding, **change)]
                self.assertRaisesRegex(ValueError, 'error binding', self.prepare)

    def test_changed_code_or_missing_selection(self):
        self.raw[0].methods[0]['code']['bytes'] = bytes.fromhex('002ab70001b1')
        self.assertRaisesRegex(ValueError, 'caller or PC', self.prepare)
        self.raw[0].methods[0]['code']['bytes'] = bytes.fromhex(self.method['Code_hex'])
        self.selection['selected_methods'].clear()
        self.assertRaisesRegex(ValueError, 'caller or PC', self.prepare)

    def test_repeated_constant_keeps_both_pcs(self):
        code = bytes.fromhex('2ab700012ab70001b1')
        self.raw[0].methods[0]['code']['bytes'] = code
        self.method.update(Code_hex=code.hex(), Code_SHA256=sha256(code).hexdigest(), emitted_PCs=[0, 1, 4, 5, 8])
        self.selection['selected_methods']['100']['code_sha256'] = self.method['Code_SHA256']
        self.assertRaisesRegex(ValueError, 'matching binding', self.prepare)
        self.method['bindings'].append(self.binding.copy())
        self.assertEqual([p['PC'] for p in self.prepare()['unit']['positions']], [1, 5])

    def test_unpaired_and_missing_caller_are_rejected(self):
        self.unit['complete_COFF_equal'] = False
        self.assertRaisesRegex(ValueError, 'Unverified', self.prepare)
        self.unit.update(complete_COFF_equal=True, imports=[])
        self.assertRaisesRegex(ValueError, 'object imports', self.prepare)

    def test_modified_procedure_fails_even_with_recomputed_digest(self):
        proposed = self.prepare()['ready']
        proposed['procedures'][self.label] = code = 'xor eax,eax\nret\n'
        proposed['additions']['selected_function_sha256'][self.label] = A._digest(code)
        self.assertRaisesRegex(ValueError, 'Special call', READY.adapter_assembly, proposed, [self.method], [self.unit])

    def test_reject_unconfirmed_same_name_on_unrelated_class(self):
        self.member['owner'] = 'q/Different'
        self.classes.append(dict(id=3, name='q/Different', access=0x421, origin=dict(loader='app')))
        self.assertRaisesRegex(ValueError, 'this class or a superclass', self.prepare)
