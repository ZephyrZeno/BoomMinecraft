"""Batch own-class constructor references from one selected allocating initializer."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load

M = load('original-entry-constructor-factory')


def stub(cid):
    label = f'boom_batch_call_{cid}_7_186'
    return (f'boom_diagnostic_row{cid} DWORD {cid},3,{cid},{10+cid},7,186\n'
            f' QWORD OFFSET boom_diagnostic_label{cid},OFFSET boom_diagnostic_source{cid},0\n'
            f'PUBLIC {label}\n{label} PROC\n lea rdx,boom_diagnostic_row{cid}\n'
            f' lea r8,boom_diagnostic_pool\n jmp boom_diagnostic_stop_context\n{label} ENDP\n')


class InitializerBatch(unittest.TestCase):
    def setUp(self):
        self.classes = [dict(id=i, name=name, access=1, method_ids=[10+i],
                             origin=dict(loader='vanilla-application', source_id='app', sha256=str(i)*64))
                        for i, name in enumerate(('Outer', 'First', 'Second', 'Last', 'Earlier'))]
        # A previous allocation and a repeated NEW must not expand the request.
        self.bodies = [b''.join(bytes([187, 0, cp]) for cp in (4, 1, 2, 1, 3)) + b'\xb1']
        self.bodies.extend([b'\xba\x00\x07\x00\x00\xb1'] * 4)
        self.selected = {}
        self.selection = dict(selected_methods=self.selected, dispatch_rows_pruned=False,
                              unprovided_diagnostic_symbols=[])
        self.namespace = dict(all_normal_additions=[])
        self.plans = {}
        self.handle = dict(name='<init>', descriptor='(LP;)V', reference_kind=8)
        self.descriptor = '()Ljava/util/function/Function;'
        self.method = dict(name='<clinit>', descriptor='()V', access=8)
        for i, cls in enumerate(self.classes):
            digest = sha256(self.bodies[i]).hexdigest()
            self.selected[str(10+i)] = dict(class_id=i, name='<clinit>', descriptor='()V',
                                            code_sha256=digest, source_sha256=cls['origin']['sha256'])
            if not i:
                continue
            label = f'boom_batch_call_{i}_7_186'
            self.selection['unprovided_diagnostic_symbols'].append(label)
            self.selected[str(20+i)] = dict(class_id=i)
            origin = dict(method=10+i, pc=0, code_sha256=digest)
            self.plans[i] = dict(host=dict(class_id=i, origin=cls['origin'], name=cls['name']),
                                 source_instruction=origin, source_instructions=[origin], constant=7,
                                 factory_descriptor=self.descriptor, interface={'name': 'Function'},
                                 sam_name='apply', sam_descriptor='(LObject;)LObject;', captures=[],
                                 instantiated_arguments=['LP;'], instantiated_result='L'+cls['name']+';',
                                 binding_label=label, implementation=dict(self.handle, owner=cls['name']),
                                 implementation_member=dict(method=20+i))
        self.sources = SimpleNamespace(raw=self.raw, classes=self.classes, lookup=lambda loader, name:
                                       next((c for c in self.classes if c['name'] == name), None))
        self.text = ''.join(map(stub, range(1, 5)))
        self.owner = dict(role='remaining-original-diagnostics', assembly_sha256=sha256(self.text.encode()).hexdigest())
        label = self.plans[1]['binding_label']
        diag = M.LAMBDA._diagnostics(self.text, self.owner, {label: (1, 11, 7)})[label]
        self.parent = dict(class_id=0, UID=10, PC=3, depth=2)
        self.site = dict(class_id=1, UID=11, PC=0, depth=3)
        self.stop = dict(verified=True, implementation_observed=False, actual_build='build', actual_PE='pe',
                         site=self.site, failures=[self.parent, self.site], contract=self.plans[1],
                         caller=self.location(1, 0), diagnostic=diag,
                         class_failure_locations={0: self.location(0, 3)})
        c = M.CAPTURED
        for mock in (patch.object(c.M.C, 'handle', lambda raw, cp: dict(self.handle, owner=raw.name)),
                     patch.object(c.M.C, 'source_member', lambda src, cls, name, sig: dict(method=20+cls['id'])),
                     patch.object(c, 'site', lambda src, cls, cp: self.plans[cls['id']]),
                     patch.object(c, 'reference_constructor', return_value=True),
                     patch.object(c.CTOR.F, 'verify_contract', lambda src, plan: plan['source_instructions']),
                     patch.object(c.PROFILE, 'selected_callers', return_value=True),
                     patch.object(c, '_target', lambda src, plan, sel: plan['implementation_member'])):
            mock.start()
            self.addCleanup(mock.stop)

    def raw(self, cls):
        entry = dict(descriptor=self.descriptor, arguments=[5, 6, 7],
                     bootstrap=dict(owner=M.CAPTURED.M.C.BOOTSTRAP, name='metafactory'))
        return SimpleNamespace(name=cls['name'], access=1, methods=[self.method],
                               code=lambda m: dict(bytes=self.bodies[cls['id']]),
                               class_name=lambda cp: self.classes[cp]['name'],
                               symbol=lambda cp: dict(InvokeDynamic=entry))

    def location(self, cid, pc):
        code = M.ENTRY.DIAG.CODE
        caller, _, body = code._method(self.sources, self.classes[cid], 0, self.selected)
        op = next(x for x in code.IR.stream(body['bytes']) if x['pc'] == pc)
        return dict(original=caller, operation=op)

    def batch(self, limit=128):
        return M.initializer_batch(self.sources, self.selection, self.stop, self.text,
                                   self.namespace, max_methods=limit)

    def test_order_budget_and_observation_boundary(self):
        before = deepcopy((self.selection, self.stop, self.namespace))
        batch = self.batch()
        self.assertEqual(batch['requests'], [[1, 7], [2, 7], [3, 7]])
        self.assertEqual([r['allocation']['pc'] for r in batch['factories']], [3, 6, 12])
        self.assertEqual([r['observed'] for r in batch['factories']], [True, False, False])
        self.assertFalse(batch['linked'] or batch['executed'] or batch['execution_inferred'])
        self.assertEqual(self.batch(8)['generated_method_count'], 6)
        self.assertIsNone(self.batch(5))
        for value in (True, 0, 4097):
            self.assertRaises(ValueError, self.batch, value)
        self.assertEqual((self.selection, self.stop, self.namespace), before)

    def test_previously_installed_factory_is_excluded(self):
        self.namespace['all_normal_additions'] = [dict(contract=self.plans[2])]
        self.text = self.text.replace(stub(2), '')
        self.owner['assembly_sha256'] = sha256(self.text.encode()).hexdigest()
        self.assertEqual(self.batch()['requests'], [[1, 7], [3, 7]])
        self.namespace['all_normal_additions'].clear()
        self.assertRaises(ValueError, self.batch)

    def test_other_loader_source_and_generated_classes_are_skipped(self):
        for changed in (dict(loader='bootstrap'), dict(source_id='other'), dict(generated=True)):
            with patch.dict(self.classes[2]['origin'], changed):
                self.assertEqual(self.batch()['requests'], [[1, 7], [3, 7]])

    def test_pending_and_selected_requirements(self):
        del self.selected['22']
        self.assertEqual(self.batch()['requests'], [[1, 7], [3, 7]])
        del self.selected['13']
        self.assertIsNone(self.batch())
        self.selection['unprovided_diagnostic_symbols'].append(self.plans[1]['binding_label'])
        self.assertRaises(ValueError, self.batch)

    def test_unrelated_initializers_and_ambiguous_parents(self):
        with patch.dict(self.site, PC=5):
            self.assertIsNone(self.batch())
        with patch.dict(self.stop, failures=[self.site, self.parent, self.parent]):
            self.assertIsNone(self.batch())
        with patch.dict(self.parent, PC=0):
            self.assertRaises(ValueError, self.batch)
        self.bodies[0] += b'\x00'
        self.assertRaises(ValueError, self.batch)

    def test_only_matching_function_constructors(self):
        for change in (dict(instantiated_arguments=['LQ;']), dict(sam_name='other'),
                       dict(instantiated_result='LSuper;'), dict(interface={'name': 'other'}),
                       dict(source_instructions=self.plans[2]['source_instructions'] * 2)):
            with patch.dict(self.plans[2], change):
                self.assertEqual(self.batch()['requests'], [[1, 7], [3, 7]])
        with patch.dict(self.plans[2]['source_instruction'], pc=5):
            self.assertRaises(ValueError, self.batch)

    def test_stale_initializer_or_diagnostic(self):
        with patch.dict(self.selected['12'], code_sha256='0'*64):
            self.assertRaises(ValueError, self.batch)
        self.text = self.text.replace('2,3,2,12,7,186', '2,3,2,13,7,186')
        self.assertRaises(ValueError, self.batch)
        self.owner['assembly_sha256'] = sha256(self.text.encode()).hexdigest()
        self.assertRaises(ValueError, self.batch)

    def test_seed_must_be_current_and_unresolved(self):
        with patch.dict(self.stop['diagnostic'], row=12):
            self.assertRaises(ValueError, self.batch)
        self.namespace['all_normal_additions'].append(dict(contract=self.plans[1]))
        self.assertRaises(ValueError, self.batch)
