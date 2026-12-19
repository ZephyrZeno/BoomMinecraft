"""Validate bound private call frames and original dependency expansion."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from management_library import load
import normal_lambda_private_supplier_runtime as supplier


B = load('original-bound-lambda-batch')
R, F = B.F, B.F.F


def plan():
    base = supplier.Runtime()
    base.setUp()
    p = base.plan
    args = ['I', 'Ljava/lang/String;']
    captures = ['Lp/Host;', *args]
    p.update(rule=F.RULE, captures=captures, implementation_arguments=captures,
             capture_layout=F.EXACT.capture_layout(captures),
             factory_descriptor='(' + ''.join(captures) + ')L' + p['interface']['name'] + ';')
    for key in ('implementation', 'implementation_member'):
        p[key]['descriptor'] = '(' + ''.join(args) + ')' + p['implementation_result']
    p['invocation'].update(declared_arguments=args, effective_arguments=captures)
    return p


class BoundPrivate(unittest.TestCase):
    def setUp(self):
        self.p = plan()

    def test_capture_order_and_normalized_call(self):
        p = self.p
        before = deepcopy(p)
        blob = R.generated_class(p)
        proof = F.semantics(blob, p)
        self.assertTrue(proof['verified'])
        self.assertEqual((proof['captured_references'], proof['captured_ints']), (2, 1))
        self.assertEqual((proof['implementation_kind'], proof['invocation_opcode']), (7, 182))
        self.assertEqual(proof['receiver_origin'], 'capture0')
        self.assertEqual(p, before)
        self.assertRaises(ValueError, F.semantics, blob[:-1], p)

    def test_gc_prefix_and_parameter_order_are_distinct(self):
        p = self.p
        layout = F.capture_layout(p)
        self.assertEqual((layout['payload_bytes'], layout['reference_prefix']), (20, 2))
        self.assertEqual([f['offset'] for f in layout['fields']], [0, 16, 8])
        self.assertIn('eax,DWORD PTR [rax+16]', R._field_read(layout['fields'][1]))
        self.assertIn('rax,QWORD PTR [rax+8]', R._field_read(layout['fields'][2]))
        self.assertTrue(R._operands(p, p['captures']))
        self.assertFalse(R._operands(p, [p['captures'][0], p['captures'][2], 'I']))

    def test_retained_members_use_the_bound_decoder(self):
        scope = R.PROFILE._members.__globals__
        self.assertTrue(scope['PROFILE'].domain(self.p))
        self.assertFalse(R.MIXED.domain(self.p))
        self.assertTrue(scope['V'].semantics(R.generated_class(self.p), self.p)['verified'])
        layout = F.capture_layout(self.p)
        for i, field in enumerate(layout['fields']):
            field['id'] = 40 + i
        record = dict(contract=self.p, layout=layout)
        self.assertTrue(R._layout(record))
        scope['member_layout'](record)
        layout['reference_prefix'] += 1
        self.assertFalse(R._layout(record))
        self.assertRaises(ValueError, scope['member_layout'], record)

    def test_invalid_scalar_slot(self):
        field = F.capture_layout(self.p)['fields'][1]
        for change in [dict(offset=14), dict(storage_bytes=8), dict(descriptor='Z'), dict(reference=True)]:
            self.assertRaises(ValueError, R._field_read, dict(field, **change))

    def test_lookup_and_private_access_cannot_change(self):
        for key, change in [('implementation_member', dict(access=1)),
                            ('implementation', dict(reference_kind=5)),
                            ('private_access', dict(target_method=222)),
                            ('private_access', dict(hidden_nestmate=False)),
                            ('invocation', dict(virtual_override_selection_required=True)),
                            ('invocation', dict(receiver_source='SAM0'))]:
            p = deepcopy(self.p)
            p[key].update(change)
            self.assertFalse(R.PROFILE.domain(p))
            self.assertRaises(ValueError, F.generated_class, p)

    def test_mismatched_arguments_and_unknown_plans(self):
        for change in [dict(captures=[]), dict(captures=['I']), dict(sam_arguments=['I']),
                       dict(instantiated_arguments=['Lp/Extra;']), dict(capture_layout={})]:
            self.assertFalse(F.domain(dict(self.p, **change)))
        for value in (None, {}, dict(rule=F.RULE)):
            self.assertFalse(R.PROFILE.domain(value))

    def test_only_public_overridable_object_signatures_ignored(self):
        obj = dict(name='java/lang/Object', origin=dict(loader='bootstrap', source_id='jdk:java.base'))
        equals = ('equals', '(Ljava/lang/Object;)Z')
        methods = [dict(name=name, descriptor=desc, access=flags) for name, desc, flags in
                   [(*equals, 1), ('wait', '()V', 17), ('clone', '()Ljava/lang/Object;', 4),
                    ('<init>', '()V', 1), ('other', '()V', 9)]]
        src = SimpleNamespace(lookup=lambda *_: obj, raw=lambda _: SimpleNamespace(methods=methods))
        abstract = {(m['name'], m['descriptor']) for m in methods} | {('equals', '(Lp/A;)Z')}
        self.assertEqual(F._object_overrides(src, abstract), [equals])
        obj['origin']['generated'] = True
        self.assertRaises(ValueError, F._object_overrides, src, abstract)


class DependencyExpansion(unittest.TestCase):
    def setUp(self):
        p = plan()
        self.caller = dict(class_id=0, name='run', descriptor='()V',
                           source_sha256=p['host']['origin']['sha256'],
                           code_sha256=p['source_instruction']['code_sha256'])
        self.target = B._method(p['implementation_member'])
        self.row = dict(kind='invokedynamic', symbol=p['binding_label'], class_id=0,
                        source_sha256=self.caller['source_sha256'],
                        binding=dict(label=p['binding_label'], kind='invokedynamic', caller_class=0,
                                     caller_method=10, constant=8, opcode=186, resolved_method=None,
                                     descriptor=p['factory_descriptor'], implemented=False, protocol=B.PROTOCOL))
        self.raw = SimpleNamespace(
            cp=[None, (15, (6, 2)), (10, (1, 2)), (16, 1), (16, 1),
                (15, (7, 6)), (10, (1, 2)), (12, (1, 2)), (18, (0, 7))],
            bootstraps=[(1, [3, 5, 4])])
        self.src = SimpleNamespace(classes=[p['private_access']['lookup_host']], raw=lambda host: self.raw)
        site = patch.object(R, 'site', return_value=p)
        self.addCleanup(site.stop)
        site.start()

    def expand(self, select, previous=None, **kwargs):
        return B.Expansion(self.src, dict(selected_methods=previous or {}), select, **kwargs)

    def step(self, ids):
        methods = {10: self.caller}
        if 11 in ids:
            methods[11] = self.target
        return dict(methods=methods, frontiers=[self.row], lazy_targets=[])

    def test_reselect_target_without_installing_factory(self):
        expand = self.expand(self.step)
        result = expand([10])
        self.assertEqual(result['methods'][11], self.target)
        self.assertEqual(result['frontiers'], [])
        self.assertEqual(result['required_factories'], [self.row['symbol']])
        self.assertEqual(expand.last['frontiers'], [self.row])
        evidence = expand.proposal()
        self.assertFalse(evidence['link_ready'])
        self.assertEqual(evidence['targets'], [11])
        self.assertEqual([r['explicit'] for r in evidence['rounds']], [[10], [10, 11]])

    def virtual(self):
        base = supplier.Runtime()
        base.setUp()
        p = base.plan
        p.pop('normalized_invocation_kind')
        p['invocation'].pop('normalized_reference_kind')
        p['invocation'].update(reference_kind=5, declared_arguments=[], effective_arguments=p['captures'])
        p['implementation']['reference_kind'] = 5
        p['private_access'].update(original_handle_preserved=True, handle_normalization_required=False)
        p.update(rule=R.MIXED.PRIVATE.F.RULE, source_instructions=[p['source_instruction']])
        self.raw.cp[5] = (15, (5, 6))
        self.raw.member = {
            2: dict(owner=F.C.BOOTSTRAP, name='metafactory', descriptor=F.C.DESCRIPTOR, interface=False),
            6: {key: p['implementation'][key] for key in ('owner', 'name', 'descriptor', 'interface')}
        }.__getitem__
        self.row['binding']['descriptor'] = p['factory_descriptor']
        self.target = B._method(p['implementation_member'])
        site = patch.object(R.MIXED.PRIVATE.F, 'site', return_value=p)
        self.addCleanup(site.stop)
        site.start()
        return p

    def test_bound_virtual_reselects_the_private_target(self):
        p = self.virtual()
        expand = self.expand(self.step)
        result = expand([10])
        self.assertEqual(result['methods'][11], self.target)
        proposal = expand.proposal()
        factory = proposal['factories'][self.row['symbol']]
        self.assertEqual(factory['contract'], p)
        self.assertEqual(factory['semantics']['invocation_opcode'], 182)
        self.assertEqual([r['added'] for r in proposal['rounds']], [[11], []])
        self.assertEqual(proposal['raw_frontiers'], [self.row])
        self.assertFalse(proposal['link_ready'] or proposal['executed'])

    def test_bound_virtual_rejects_wrong_receiver_and_lookup(self):
        p = self.virtual()
        for key, change in [('invocation', dict(receiver_source='argument0')),
                            ('private_access', dict(hidden_nestmate=False)),
                            ('implementation_member', dict(access=1)),
                            ('implementation', dict(reference_kind=7))]:
            with self.subTest(key=key), patch.dict(p[key], change):
                self.assertEqual(self.expand(self.step)([10])['frontiers'], [self.row])

    def test_unsupported_handles_and_wrong_constant_tags_remain_pending(self):
        for index, entry in [(5, (15, (6, 6))), (5, (15, (9, 6))), (6, (11, (1, 2))),
                             (4, (12, 1)), (8, (18, (1, 7)))]:
            old = self.raw.cp[index]
            self.raw.cp[index] = entry
            with self.subTest(entry=entry):
                expand = self.expand(self.step)
                self.assertEqual(expand([10])['frontiers'], [self.row])
                self.assertFalse(expand.proposal()['factories'])
            self.raw.cp[index] = old

    def test_prior_method_must_match(self):
        expand = self.expand(self.step, {'11': self.target})
        self.assertEqual(expand([10])['methods'], {10: self.caller})
        bad = self.expand(self.step, {'11': dict(self.target, code_sha256='0' * 64)})
        self.assertRaisesRegex(ValueError, 'declared target', bad, [10])

    def test_revisit_direct_and_lazy_once(self):
        def select(ids):
            result = self.step(ids)
            result['methods'][22] = dict(self.caller, name='direct')
            if 22 not in ids:
                result['lazy_targets'] = ['boom_m22']
            return result
        expand = self.expand(select)
        self.assertEqual(expand([10])['lazy_targets'], [])
        self.assertEqual(expand.rounds[0]['direct'], [22])
        self.assertEqual(expand.rounds[1]['explicit'], [10, 11, 22])

    def test_unqualified_sites_remain_pending(self):
        for change in [dict(opcode=184), dict(caller_method=12), dict(protocol='other')]:
            row = dict(self.row, binding=dict(self.row['binding'], **change))
            expand = self.expand(lambda ids: dict(self.step(ids), frontiers=[row]))
            self.assertEqual(expand([10])['frontiers'], [row])
            self.assertFalse(expand.proposal()['factories'])

    def test_missing_or_mutated_target_is_rejected(self):
        self.assertRaisesRegex(ValueError, 'omitted', self.expand(lambda _: self.step([10])), [10])

        def select(ids):
            result = self.step(ids)
            if 11 in ids:
                result['methods'][11] = dict(self.target, name='other')
            return result
        self.assertRaisesRegex(ValueError, 'declared target', self.expand(select), [10])

    def test_selected_methods_and_explicit_roots_share_the_limit(self):
        for select in [self.step, lambda _: self.step([10, 11])]:
            self.assertRaisesRegex(ValueError, 'budget', self.expand(select, max_methods=1), [10])


if __name__ == '__main__':
    unittest.main()
