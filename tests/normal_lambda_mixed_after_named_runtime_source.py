"""Portable mixed-adapter boundaries; no Class/assembly writer is executed."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import types
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'mixed_after_named_tests_api', ROOT / 'scripts/normal-lambda-mixed-after-named-runtime-source.py')
API = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(API)
SHA = 'a' * 64


def contract(private=False, constant=7):
    origin = dict(loader='bootstrap', source_id='jdk:java.base', sha256=SHA)
    member = dict(method=31, class_id=0, owner='p/Host', name='target', descriptor='()Ljava/lang/Object;',
                  access=2 if private else 10, loader='bootstrap', source_id='jdk:java.base',
                  class_sha256=SHA, code_sha256=SHA)
    result = dict(rule=API.PRIVATE.F.RULE if private else API.C.RULE,
        host=dict(class_id=0, name='p/Host', origin=origin), constant=constant,
        implementation=dict(reference_kind=5 if private else 6, owner='p/Host', name='target',
                            descriptor='()Ljava/lang/Object;', interface=False),
        implementation_member=member, captures=['Lp/Host;'] if private else [],
        sam_arguments=[], instantiated_arguments=[], implementation_arguments=['Lp/Host;'] if private else [],
        sam_result='Ljava/lang/Object;', instantiated_result='Ljava/lang/Object;',
        implementation_result='Ljava/lang/Object;', bootstrap_member=dict(class_id=1),
        factory_descriptor='(Lp/Host;)Lp/SAM;' if private else '()Lp/SAM;',
        interface=dict(class_id=1), generated_name='p/Host$$BoomNormalLambda$' + str(constant),
        binding_label='factory' + str(constant), ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False),
        source_instruction=dict(method=30, name='caller', descriptor='()V', pc=1, code_sha256=SHA))
    if private:
        result.update(source_instructions=[result['source_instruction']], private_access=dict(
            lookup_host=dict(id=0, name='p/Host', origin=origin, access=1), declaring_Class=origin,
            target_method=31, hidden_nestmate=True, STRONG=True, raw_NestHost_invented=False,
            private_method_non_overridable=True, handle_normalization_required=False),
            invocation=dict(reference_kind=5, opcode=182, exact_original_normal_member_entry_required=True,
                            virtual_override_selection_required=False, declaring_owner_initialization_requested=False,
                            direct_declared_Java_body_required=False))
    return result


def selection(members):
    methods, functions = {}, {}
    for member in members:
        uid = member['method']
        methods[str(uid)] = dict(class_id=member['class_id'], name=member['name'], descriptor=member['descriptor'],
                                 code_sha256=member['code_sha256'], source_sha256=member['class_sha256'])
        functions.update({'boom_m' + str(uid): SHA, 'boom_m' + str(uid) + '_body': SHA})
    return dict(selected_methods=methods, selected_function_sha256=functions,
                selected_classes=[dict(class_id=1, diagnostic=None)])


def ledger_fixture():
    def retained(cid, uid, fid, binding=None, hidden=False):
        row = dict(type_id=cid, class_id=cid, methods=[dict(id=uid, class_id=cid)], runtime_class_name='type' + str(cid))
        field = dict(id=fid)
        if hidden:
            row['static_field'] = field
        elif binding is None:
            row.update(fields=[field], raw_class_name='named' + str(cid))
        else:
            row.update(layout=dict(fields=[field]), contract=dict(binding_label=binding))
        return row
    prefix = dict(original_ranges=dict(types=1, methods=10, fields=20),
        appended_ranges=dict(types=[1, 2], methods=[10, 11], fields=[20, 21]),
        generated=[retained(1, 10, 20, 'prefix')], base={})
    prior = dict(all_slots=[retained(2, 11, 21, hidden=True)], slots=[], templates=[dict(index=0)],
        all_normal_additions=[retained(3, 12, 22, 'old')], all_named_additions=[retained(4, 13, 23)],
        definition_capacity=1, definition_type_base=2, type_capacity=5, method_capacity=14, field_capacity=24,
        runtime_rows=5, total_definition_root_cells=2)
    new = dict(type_id=5, class_id=5, methods=[dict(id=14 + i, class_id=5) for i in range(3)],
               layout=dict(fields=[dict(id=24)]), contract=dict(binding_label='new'))
    namespace = dict(prior, all_normal_additions=prior['all_normal_additions'] + [new],
        normal_additions=prior['all_normal_additions'] + [new], new_normal_additions=[new], named_additions=[],
        old_type_capacity=5, type_capacity=6, old_method_capacity=14, method_capacity=17,
        old_field_capacity=24, field_capacity=25, old_runtime_rows=5, runtime_rows=6)
    return prefix, prior, namespace


class FakeRaw:
    def __init__(self, kind=6):
        self.cp = [None] * 10
        self.cp[1] = (15, (6, 2))
        self.cp[3], self.cp[4], self.cp[5] = (16, 8), (15, (kind, 6)), (16, 8)
        self.cp[7] = (18, (0, 8))
        self.bootstraps = [(1, [3, 4, 5])]
        self.bootstrap = dict(owner=API.C.BOOTSTRAP, name='metafactory', descriptor=API.C.DESCRIPTOR, interface=False)
        self.implementation = dict(owner='p/Host', name='target', descriptor='()Ljava/lang/Object;', interface=False)

    def member(self, index):
        return self.bootstrap if index == 2 else self.implementation


class SourceRoutingTests(unittest.TestCase):
    def test_original_handle_routes_to_unchanged_source_api(self):
        for private in (False, True):
            raw = FakeRaw(5 if private else 6)
            sources = types.SimpleNamespace(raw=lambda host: raw)
            value = contract(private)
            with self.subTest(private=private), patch.object(API.STATIC.F, 'site', return_value=value) as static, \
                    patch.object(API.PRIVATE.F, 'site', return_value=value) as own:
                self.assertEqual(API.site(sources, {}, 7), value)
                self.assertEqual((own.call_count, static.call_count), (1, 0) if private else (0, 1))

    def test_protocol_and_unqualified_handle_reject_before_delegation(self):
        for mutation in (lambda r: r.bootstrap.update(name='altMetafactory'),
                         lambda r: r.cp.__setitem__(3, (3, 1)),
                         lambda r: r.bootstraps.__setitem__(0, (1, [3, 4])),
                         lambda r: r.cp.__setitem__(4, (15, (7, 6))),
                         lambda r: r.cp.__setitem__(4, (15, (9, 6)))):
            raw = FakeRaw(); mutation(raw)
            with self.subTest(mutation=mutation), patch.object(API.STATIC.F, 'site') as static, \
                    patch.object(API.PRIVATE.F, 'site') as own:
                with self.assertRaises(ValueError):API.site(types.SimpleNamespace(raw=lambda host: raw), {}, 7)
                static.assert_not_called(); own.assert_not_called()
        with self.assertRaises(ValueError):API.site(types.SimpleNamespace(raw=lambda host: FakeRaw()), {}, True)

    def test_eligible_rule_cannot_be_changed_by_a_source_delegate(self):
        with patch.object(API.STATIC.F, 'site', return_value=contract(True)):
            with self.assertRaises(ValueError):API.site(types.SimpleNamespace(raw=lambda host: FakeRaw()), {}, 7)

    def test_private_authority_cannot_be_downgraded_or_relabelled(self):
        original = contract(True)
        self.assertTrue(API.domain(original))
        changes = [lambda p:p.update(rule=API.C.RULE),
                   lambda p:p['implementation'].update(reference_kind=7),
                   lambda p:p['private_access']['lookup_host'].update(id=3),
                   lambda p:p['private_access'].update(raw_NestHost_invented=True),
                   lambda p:p['invocation'].update(virtual_override_selection_required=True),
                   lambda p:p['invocation'].update(declaring_owner_initialization_requested=True),
                   lambda p:p['ordinary_target'].update(CallerSensitive=True),
                   lambda p:p.update(normalized_invocation_kind=5)]
        for change in changes:
            bad = copy.deepcopy(original); change(bad)
            with self.subTest(change=change):self.assertFalse(API.domain(bad))

    def test_unknown_or_private_augmented_static_rule_is_rejected(self):
        self.assertTrue(API.domain(contract()))
        for bad in (dict(contract(), rule='unknown'), dict(contract(), private_access={}), None, {}):
            self.assertFalse(API.domain(bad))

    def test_whole_original_contract_comparison_precedes_validation(self):
        original = contract(True)
        sources = types.SimpleNamespace(classes=[{}])
        with patch.object(API, 'site', return_value=original), patch.object(API.PRIVATE.F, 'verify_contract', return_value=True) as verify:
            self.assertTrue(API.verify_contract(sources, original))
            for change in (lambda p:p['source_instruction'].update(pc=2),
                           lambda p:p['implementation_member'].update(code_sha256='b' * 64),
                           lambda p:p['host']['origin'].update(loader='unqualified')):
                bad = copy.deepcopy(original); change(bad)
                with self.subTest(change=change), self.assertRaises(ValueError):API.verify_contract(sources, bad)
            self.assertEqual(verify.call_count, 1)

    def test_rule_layout_preserves_reference_capture_index_and_width(self):
        p = contract(True)
        shape = API.capture_layout(p)
        self.assertEqual((shape['payload_bytes'], shape['reference_prefix']), (8, 1))
        self.assertEqual(shape['fields'][0], dict(index=0, name='c0', descriptor='Lp/Host;', offset=0, reference=True, storage_bytes=8))
        g = dict(contract=p, layout=dict(shape, fields=[dict(shape['fields'][0], id=90)]))
        API.member_layout(g)
        bad = copy.deepcopy(g); bad['layout']['fields'][0]['offset'] = 8
        with self.assertRaises(ValueError):API.member_layout(bad)


class SelectionAndProposalTests(unittest.TestCase):
    def test_proposed_source_symbol_is_accepted_without_live_graph_claim(self):
        member = contract()['implementation_member']; chosen = selection([member])
        result = API.selected_member(member, chosen, {'boom_m31'})
        self.assertFalse(result['actual_graph_admitted'])
        self.assertIn('proposed', result['symbol_scope'])
        for name in ('boom_m31', 'boom_m31_body'):
            bad = copy.deepcopy(chosen); bad['selected_function_sha256'].pop(name)
            with self.subTest(name=name), self.assertRaises(ValueError):API.selected_member(member, bad, {'boom_m31'})
        with self.assertRaises(ValueError):API.selected_member(member, chosen, set())

    def _preflight(self, requests, *, existing=(), omit_target=False):
        plans = {7:contract(), 46:contract(True, 46)}
        obj = dict(plans[7]['implementation_member'], method=40, name='<init>', descriptor='()V')
        chosen = selection([obj] + ([] if omit_target else [plans[7]['implementation_member']]))
        source = types.SimpleNamespace(classes=[{}], lookup=lambda loader, name:{})
        with patch.object(API, '_source_domain', return_value=dict(factory_bindings=list(existing))), \
                patch.object(API, 'site', side_effect=lambda sources, host, cp:plans[cp]), \
                patch.object(API, 'verify_contract', return_value=True), \
                patch.object(API, '_mirrors', return_value={0:{}}), \
                patch.object(API.C, 'source_member', return_value=obj), \
                patch.object(API, 'selected_callers', return_value=[]), patch.object(API, '_record_from_mirror') as writer:
            result = API.preflight(source, {}, chosen, requests, {0:{}}, prefix={})
            writer.assert_not_called()
            return result

    def test_preflight_sorts_complete_mixed_cohort_without_writing(self):
        result = self._preflight([[0,46], [0,7]])
        self.assertEqual([p['constant'] for p in result['contracts']], [7,46])
        self.assertFalse(result['identities_projected']); self.assertFalse(result['Classfiles_generated'])

    def test_preflight_rejects_duplicate_retained_and_missing_implementation(self):
        for requests, options in (([[0,7], [0,7]], {}), ([[0,7]], dict(existing=['factory7'])),
                                  ([[0,7]], dict(omit_target=True)), ([[True,7]], {})):
            with self.subTest(requests=requests, options=options), self.assertRaises(ValueError):
                self._preflight(requests, **options)

    def test_record_replays_source_and_keeps_rule_specific_writer(self):
        for private in (False, True):
            p = contract(private); runtime = API.PRIVATE if private else API.STATIC
            with patch.object(API, 'verify_contract', return_value=True) as verify, \
                    patch.object(API, '_mirrors', return_value={0:{}}), \
                    patch.object(runtime, 'record', return_value=({'contract':p}, b'fixture')) as writer, \
                    patch.object(API, 'normal_record') as validate:
                source = types.SimpleNamespace(summary={'class_literals':{'index':{}}})
                API.record(source, p, type_id=1, method_id=2, field_id=3, class_file='not-written', host_mirror={})
                verify.assert_called_once_with(source,p); writer.assert_called_once(); validate.assert_called_once()

    def test_validator_requires_original_source_before_specific_record_checker(self):
        p = contract(True); g = {'contract':p}; source = object()
        with patch.object(API, 'verify_contract', return_value=True) as original, \
                patch.object(API.PRIVATE, 'normal_record', return_value='checked') as own, \
                patch.object(API.STATIC, 'normal_record') as static:
            self.assertEqual(API.validator('authority', sources=source)(g,b'fixture',1,2,3),'checked')
            original.assert_called_once_with(source,p); own.assert_called_once(); static.assert_not_called()

    def test_host_mirror_projection_reads_one_index_for_two_sites(self):
        plans = {7: contract(), 46: contract(True, 46)}
        obj = dict(plans[7]['implementation_member'], method=40, name='<init>', descriptor='()V')
        source = types.SimpleNamespace(classes=[{}], lookup=lambda *_: {},
                                       summary={'class_literals': {'index': {'id': 1}}})
        mirrors = {0: {'type_id': 0, 'loader': 3}}
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as z:
            z.writestr('types.jsonl', b'{"type_id":0,"loader":3}\n')
        written = []

        def writer(inputs, plan, **kw):
            written.append(kw['host_mirror'])
            return dict(layout=dict(fields=[])), b'fixture'

        with patch.object(API, '_source_domain', return_value=dict(factory_bindings=[])), \
                patch.object(API, 'site', side_effect=lambda src, host, cp: plans[cp]), \
                patch.object(API, 'verify_contract'), patch.object(API, 'selected_callers', return_value=[]), \
                patch.object(API.C, 'source_member', return_value=obj), \
                patch.object(API.C.S, 'checked', return_value=stream) as checked, \
                patch.object(API, '_mirrors', wraps=API._mirrors) as scan, \
                patch.object(API, '_record_from_mirror', side_effect=writer), patch.object(API, 'validator'):
            API.propose(source, dict(type_capacity=10, method_capacity=20, field_capacity=30),
                        selection([obj, plans[7]['implementation_member']]), [(0, 7), (0, 46)],
                        mirrors, lambda *_: 'fixture', prefix={})
        scan.assert_called_once()
        self.assertEqual(checked.call_count, 2)
        self.assertEqual(written, [mirrors[0], mirrors[0]])
        self.assertIsNot(written[0], mirrors[0])

    def test_duplicate_or_wrong_host_mirror_rejected(self):
        src = types.SimpleNamespace(summary={'class_literals': {'index': {}}})
        for rows in (b'{"type_id":0}\n{"type_id":0}\n', b'{"type_id":0,"loader":4}\n',
                     b'{"type_id":false}\n', b'{"type_id":3}\n'):
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, 'w') as z:
                z.writestr('types.jsonl', rows)
            with self.subTest(rows=rows), patch.object(API.C.S, 'checked', return_value=stream):
                self.assertRaises(ValueError, API._mirrors, src, {0}, {0: {'type_id': 0}})

    def test_changed_index_rejected_at_end_of_batch(self):
        source = types.SimpleNamespace(summary={'class_literals': {'index': {'id': 1}}})
        prior = dict(type_capacity=10, method_capacity=20, field_capacity=30)
        proof = dict(contracts=[contract()], original_targets=[{}], host_mirrors={0: {}})

        def change_index(*args, **kwargs):
            source.summary['class_literals']['index']['id'] = 2
            return dict(layout=dict(fields=[])), b'fixture'

        with patch.object(API, 'preflight', return_value=proof), patch.object(API, 'validator'), \
                patch.object(API, '_record_from_mirror', side_effect=change_index):
            with self.assertRaisesRegex(ValueError, 'index changed'):
                API.propose(source, prior, {}, [], {}, lambda *_: 'fixture', prefix={})

    def test_proposal_uses_one_contiguous_order_across_rules(self):
        plans = [contract(), contract(True,46)]
        proof = dict(contracts=plans, original_targets=[{},{}], selected_callers=[],
                     retained_occupancy={}, host_mirrors={0:{}})
        source = types.SimpleNamespace(summary={'class_literals':{'index':{}}})
        prior = dict(type_capacity=10,method_capacity=20,field_capacity=30)
        before = copy.deepcopy(prior); calls = []
        def writer(inputs, plan, **kw):
            calls.append((plan['rule'],kw['type_id'],kw['method_id'],kw['field_id']))
            return dict(type_id=kw['type_id'], methods=[{'id':kw['method_id']+i} for i in range(3)],
                        layout=dict(fields=[{'id':kw['field_id']+i} for i in range(len(plan['captures']))])), b'fixture'
        def validate(g, blob, cid, uid, fid):
            self.assertEqual(g['type_id'],cid)
            self.assertEqual([m['id'] for m in g['methods']],list(range(uid,uid+3)))
            self.assertEqual([f['id'] for f in g['layout']['fields']],list(range(fid,fid+len(g['layout']['fields']))))
        with patch.object(API,'preflight',return_value=proof), patch.object(API,'_record_from_mirror',side_effect=writer), \
                patch.object(API,'validator',return_value=validate), patch.object(API.C.S, 'checked'):
            out = API.propose(source,prior,{},[],{},lambda cid,plan:'not-written',prefix={})
        self.assertEqual([c[1:] for c in calls],[(10,20,30),(11,23,30)])
        self.assertEqual(out['proposed_capacities'],dict(type_capacity=12,method_capacity=26,field_capacity=31))
        self.assertEqual(prior,before); self.assertFalse(out['actual_graph_admitted'])


class MirrorIndexTests(unittest.TestCase):
    def setUp(self):
        self.prefix = dict(path=r'F:\new\.boom\prefix.json')
        self.old = dict(path=r'E:\old\.boom\batch\a\index.zip', digest=dict(size=37, sha256=SHA))
        self.current = dict(self.old, path=r'F:\new\.boom\batch\a\index.zip')
        pinned = json.dumps(dict(base=dict(batch=r'E:\old\.boom\batch\a'))).encode()
        original = patch.object(API.STATIC.B, 'checked')
        original.start().return_value.read_bytes.return_value = pinned
        self.addCleanup(original.stop)

    def test_identical_and_relocated_mirror(self):
        with patch.object(API.A, 'checked') as verify:
            self.assertEqual(API._mirror_index(self.old, self.old, self.prefix), self.old)
            verify.assert_not_called()
            self.assertEqual(API._mirror_index(self.old, self.current, self.prefix), self.current)
            verify.assert_called_once_with(self.current)

    def test_reject_other_project_batch_digest_or_traversal(self):
        for other in (dict(self.current, path=r'F:\other\.boom\batch\a\index.zip'),
                      dict(self.current, path=r'F:\new\.boom\batch\b\index.zip'),
                      dict(self.current, path=r'F:\new\.boom\batch\b\..\a\index.zip'),
                      dict(self.current, digest=dict(size=37, sha256='b' * 64))):
            with self.subTest(other=other):
                self.assertRaises(ValueError, API._mirror_index, self.old, other, self.prefix)

    def test_relocated_bytes_must_match_the_pinned_index(self):
        with patch.object(API.A, 'checked', side_effect=ValueError('changed index')):
            self.assertRaisesRegex(ValueError, 'changed index', API._mirror_index,
                                   self.old, self.current, self.prefix)


class LedgerAndCompositionTests(unittest.TestCase):
    def test_complete_named_normal_hidden_lineage_is_retained(self):
        prefix, prior, namespace = ledger_fixture()
        before = copy.deepcopy((prefix,prior,namespace))
        result = API.validate_lineage(prefix,prior,namespace)
        self.assertEqual(result['prior_named_classes'],1)
        self.assertEqual((prefix,prior,namespace),before)

    def test_dropped_named_and_old_normal_records_or_holes_are_rejected(self):
        prefix, prior, namespace = ledger_fixture()
        changes = [lambda n:n.update(all_named_additions=[]),
                   lambda n:n['all_named_additions'][0]['methods'][0].update(id=12),
                   lambda n:n.update(all_normal_additions=n['new_normal_additions']),
                   lambda n:n['new_normal_additions'][0]['methods'][1].update(id=19),
                   lambda n:n.update(old_type_capacity=4), lambda n:n.update(runtime_rows=8),
                   lambda n:n.update(templates=[])]
        for change in changes:
            bad = copy.deepcopy(namespace); change(bad)
            with self.subTest(change=change), self.assertRaises(ValueError):API.validate_lineage(prefix,prior,bad)

    def test_namespace_clones_existing_named_writer_with_mixed_validator(self):
        prefix, prior, expected = ledger_fixture()
        def writer(*args):return copy.deepcopy(expected)
        with patch.object(API,'_source_domain'), patch.object(API.AFTER,'namespace',writer):
            result = API.namespace({}, {}, {}, prior, {}, prefix, [], {}, sources=object())
        self.assertEqual(result,expected)
        bad = copy.deepcopy(expected); bad['all_named_additions'] = []
        def bad_writer(*args):return bad
        with patch.object(API,'_source_domain'), patch.object(API.AFTER,'namespace',bad_writer):
            with self.assertRaises(ValueError):API.namespace({}, {}, {}, prior, {}, prefix, [], {}, sources=object())

    def test_private_module_rebinds_owned_functions_without_mutating_originals(self):
        original = types.ModuleType('fixture_module')
        exec('value=3\ndef inner():return value\ndef outer(*, offset=1):return inner()+offset', original.__dict__)
        projected = API.private_module(original,value=8)
        self.assertEqual(original.outer(),4); self.assertEqual(projected.outer(),9)
        projected.value = 10
        self.assertEqual(projected.outer(offset=2),12); self.assertEqual(original.outer(),4)
        self.assertIsNot(projected.inner.__globals__,original.inner.__globals__)

    def test_projector_owns_its_helper_cache_and_does_not_patch_published_globals(self):
        prefix, prior, namespace = ledger_fixture()
        source = types.SimpleNamespace(summary={'class_literals':{'index':{}}})
        before = (API.STATIC.B.D.R.jcls_body, dict(API.STATIC.B.D.R.MODULES), API.STATIC.B.D._append_static_fields)
        observed = {}
        def producer(*args,**kwargs):
            observed['derived'] = D
            observed['validator'] = normal_record
            observed['ledger'] = ledger
            return [], {'fixture':True}
        with patch.object(API,'_source_domain'), patch.object(API,'_validate_records'), \
                patch.object(API,'rule_counts',return_value={'typed_static':1,'own_private_REF5':0}), \
                patch.object(API.STATIC.BASE,'project_units',producer):
            plans, model = API.project_units(source.summary,prefix,prior,namespace,[b'fixture'],{}, {},sources=source)
        self.assertEqual(plans,[])
        self.assertIs(observed['ledger'],API.ledger)
        self.assertIsNot(observed['derived'].R,API.STATIC.B.D.R)
        self.assertIs(observed['derived'].R.MODULES['normal-lambda-primitive-runtime-source'].checked_layout,API.STATIC.P.checked_layout)
        self.assertEqual((API.STATIC.B.D.R.jcls_body,dict(API.STATIC.B.D.R.MODULES),API.STATIC.B.D._append_static_fields),before)
        self.assertFalse(model['published_module_globals_modified'])

    def test_render_routes_both_lowerers_without_executing_a_writer(self):
        records = [{'contract':contract(), 'object_constructor':{}},
                   {'contract':contract(True,46), 'object_constructor':{}}]
        def project(original, edits, bindings):
            self.assertIn('Only original static reference rule',edits[0][0])
            def writer(gs, inputs, failure):
                return dict(fixture_routes=[bindings['ASM'].body(g,inputs)[0] for g in gs])
            return writer, {'fixture':True}
        with patch.object(API,'_source_domain'), patch.object(API,'_validate_records'), \
                patch.object(API,'selected_callers'), patch.object(API,'selected_member'), \
                patch.object(API.STATIC.F.H,'project',side_effect=project), \
                patch.object(API.STATIC.ASM,'body',return_value=('static',{})) as static, \
                patch.object(API.PRIVATE_ASM,'body',return_value=('private',{})) as private:
            out = API.render(records,object(),'boom_fixture',{},set(),prefix={},prior={})
        self.assertEqual(out['fixture_routes'],['static','private'])
        static.assert_called_once(); private.assert_called_once()
        self.assertFalse(out['actual_runtime_or_machine_admission'])

    def test_member_projection_consumes_the_whole_mixed_cohort_once(self):
        prefix, prior, namespace = ledger_fixture()
        records = namespace['new_normal_additions']; source = object()
        with patch.object(API,'_source_domain'), patch.object(API,'_validate_records',return_value=(6,17,25)), \
                patch.object(API,'_members',return_value={'fixture':True}) as producer:
            out = API.members(source,records,namespace,{}, {}, {},prefix=prefix,prior=prior)
        self.assertTrue(out['fixture']); producer.assert_called_once()
        self.assertTrue(producer.call_args.kwargs['reference_captures'])
        with patch.object(API,'_source_domain'):
            with self.assertRaises(ValueError):API.members(source,[],namespace,{}, {}, {},prefix=prefix,prior=prior)


if __name__ == '__main__':
    unittest.main()
