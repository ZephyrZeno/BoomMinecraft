"""Exercise factory routing and generated Supplier Code using synthetic entry reports."""
from hashlib import sha256
import importlib.util
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from original_entry_dispatch_batch import ClassFile
from original_entry_lambda_batch import stub
from original_entry_next_batch import run


path = Path(__file__).resolve().parents[1] / 'scripts' / 'original-captured-supplier-source.py'
spec = importlib.util.spec_from_file_location('test_supplier_source', path)
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class CapturedSupplier(unittest.TestCase):
    def setUp(self):
        self.host = ClassFile('p/Host', 0, [(10, 'run', '()V', 1, '2a ba00080000 57 b1'),
                                            (11, 'read', '()Ljava/lang/String;', 2, '01 b0')])
        self.classes = [self.host.cls]
        self.selected = dict(dispatch_rows_pruned=False, selected_methods={'10': self.host.selection(0)})
        self.runs = {k: run(k, 0xb001, 54, []) for k in 'abc'}
        for entry in self.runs.values():
            for offset in (16, 300, 564):
                struct.pack_into('<I', entry['report'], offset, 1)
            for key in ('heap', 'original_Context'):
                entry['observation'][key]['PC'] = 1
        self.asm = stub(54, 8)
        receiver = 'Lp/Host;'
        target = dict(owner=self.host.name, name='read', descriptor='()Ljava/lang/String;')
        self.plan = dict(rule=M.PRIVATE.RULE, binding_label='boom_batch_call_0_8_186', constant=8,
                         source_instruction=dict(method=10, name='run', descriptor='()V', pc=1,
                                                 code_sha256=sha256(self.host.bodies[0]).hexdigest()),
                         generated_name='p/Host$$Test', interface=dict(name=M.SUPPLIER),
                         sam_name='get', sam_descriptor='()Ljava/lang/Object;', sam_arguments=[],
                         sam_result='Ljava/lang/Object;', captures=[receiver], normalized_invocation_kind=5,
                         factory_descriptor=f'({receiver})L{M.SUPPLIER};', instantiated_arguments=[],
                         capture_layout=M.PRIVATE.capture_layout([receiver]),
                         implementation=dict(target, reference_kind=7, interface=False),
                         implementation_member=dict(target, method=11, class_id=0,
                                                    class_sha256=self.host.cls['origin']['sha256'],
                                                    code_sha256=sha256(self.host.bodies[1]).hexdigest()),
                         implementation_result='Ljava/lang/String;', instantiated_result='Ljava/lang/String;')

    def raw(self, cls):
        self.assertEqual(cls, self.host.cls)
        return self.host

    def resolve(self):
        owner = dict(role='remaining-original-diagnostics')
        with patch.object(M.PRIVATE, 'private_site', return_value=self.plan):
            return M.resolve(self, self.selected, self.runs, owner, self.asm)

    def test_factory_is_observed_but_method_is_lazy(self):
        stop = self.resolve()
        self.assertEqual(stop['implementation']['UID'], 11)
        self.assertEqual(len(stop['corroboration']), 3)
        self.assertIsNone(stop['target'])
        self.assertFalse(stop['implementation_observed'] or stop['factory_installed'])
        self.assertFalse(stop['next_is_original_Java_Code_gap'])

    def test_generated_receiver_and_get(self):
        blob, model = M.generate(self.resolve()['contract'])
        self.assertEqual(sha256(blob).hexdigest(), model['sha256'])
        self.assertEqual([m['name'] for m in model['methods']], ['<init>', '$capture', 'get'])
        self.assertEqual(model['methods'][2]['Code_length'], 8)
        self.assertFalse(model['installed'] or model['executed'])

    def test_generated_invocation_cannot_change_target(self):
        self.plan['implementation']['name'] = 'other'
        self.assertRaises(ValueError, M.generate, self.plan)

    def test_unrelated_diagnostic(self):
        self.asm = stub(55, 8)
        self.assertRaises(ValueError, self.resolve)

    def test_repeat_execution(self):
        self.runs['c']['observation']['execution'] = 'execution-a'
        self.assertRaises(ValueError, self.resolve)

    def test_different_image(self):
        self.runs['b']['observation']['actual_PE'] = 'other'
        self.assertRaises(ValueError, self.resolve)

    def test_different_receiver(self):
        self.plan['captures'] = ['Lp/Other;']
        self.assertRaises(ValueError, self.resolve)

    def test_unselected_caller(self):
        self.selected['selected_methods'].clear()
        self.assertRaises(ValueError, self.resolve)

    def test_implementation_code_changed(self):
        self.plan['implementation_member']['code_sha256'] = 'e' * 64
        self.assertRaises(ValueError, self.resolve)

    def test_captured_at_different_position(self):
        self.plan['source_instruction']['pc'] = 7
        self.assertRaises(ValueError, self.resolve)
