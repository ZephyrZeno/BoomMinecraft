"""Entry factory admission, original Code selection and diagnostic reuse."""
from types import SimpleNamespace
from unittest.mock import patch
import unittest

from management_library import load


TARGET = load('original-entry-target-factories')
R, F = TARGET.F, TARGET.F.F
LAZY = load('original-lazy-dispatch-batch')
OBJ = 'Ljava/lang/Object;'
HOST = 'Lp/Host;'


def fixture(virtual=False, captures=None, arity=3):
    if captures is None:
        captures = [] if virtual else [HOST, 'I', OBJ, 'I']
    args = [OBJ] if virtual else ['I'] * arity
    instantiated = [HOST] if virtual else args
    interface = 'p/Getter' if virtual else 'p/Predicate'
    ret = OBJ if virtual else 'Z'
    kind = 5 if virtual else 6
    desc = '()' + ret if virtual else '(' + ''.join(captures + args) + ')Z'
    target = dict(name='check', owner='p/Host', descriptor=desc)
    p = dict(rule=F.SHARED.RULE if virtual else F.EXACT.RULE, host=dict(class_id=0, origin=dict(sha256='a'*64)),
             generated_name='p/Host$$Fn', interface=dict(name=interface), captures=captures,
             factory_descriptor='(' + ''.join(captures) + ')L' + interface + ';',
             sam_name='apply', sam_descriptor='(' + ''.join(args) + ')' + ret, sam_arguments=args,
             instantiated_descriptor='(' + ''.join(instantiated) + ')' + ret, instantiated_arguments=instantiated,
             implementation_arguments=captures + instantiated, sam_result=ret, implementation_result=ret,
             instantiated_result=ret, implementation=dict(target, interface=False, reference_kind=kind),
             implementation_member=dict(target, class_id=1, access=1 if virtual else 10, method=16,
                                        code_sha256='d'*64, class_sha256='c'*64),
             ordinary_target=dict(CallerSensitive=False, signature_polymorphic=False, class_sha256='c'*64))
    if virtual:
        row = dict(method=12, pc=1, name='a', descriptor='()V', code_sha256='b'*64)
        p.update(constant=4, source_instruction=row, source_instructions=[row, dict(row, method=15, name='b', pc=4)],
                 invocation=dict(reference_kind=5, opcode=182, receiver_source='SAM0',
                                 declaring_owner_initialization_requested=False, direct_declared_Java_body_required=False))
    else:
        p.update(primitive_type_adaptation='exact_descriptor_identity_only',
                 capture_layout=F.EXACT.capture_layout(captures))
    return p


class Factory(unittest.TestCase):
    def test_predicate_typed_loads_and_return(self):
        p = fixture()
        blob = R.generated_class(p)
        self.assertTrue(R.semantics(blob, p)['verified'])
        layout = R.capture_layout(p)
        self.assertEqual(layout['physical_field_order'], [0, 2, 1, 3])
        self.assertEqual((layout['reference_prefix'], layout['payload_bytes']), (2, 24))
        raw = F.C.I.Source(blob)
        ops = list(F.C.I.stream(raw.code(raw.methods[-1])['bytes']))
        self.assertEqual([op['operand']['Local'] for op in ops if op['opcode'] == 21], [1, 2, 3])
        self.assertEqual([op['opcode'] for op in ops[-2:]], [184, 172])
        self.assertRaises(ValueError, R.semantics, blob[:-1], p)

    def test_emitter_frame_capacity(self):
        self.assertTrue(F.domain(fixture(captures=[OBJ], arity=15)))
        self.assertFalse(F.domain(fixture(captures=[OBJ, OBJ], arity=15)))
        self.assertFalse(F.domain(fixture(captures=[], arity=16)))
        self.assertFalse(F.domain(fixture(captures=[], arity=0)))

    def test_no_primitive_conversion(self):
        for change in [dict(sam_result='I'), dict(implementation_arguments=['I']),
                       dict(instantiated_arguments=['Z'] * 3), dict(sam_descriptor='(I)Z'),
                       dict(primitive_type_adaptation='boxing'), dict(capture_layout={})]:
            self.assertFalse(F.domain(dict(fixture(), **change)))
        self.assertFalse(F.domain(fixture(captures=['J'])))

    def test_actual_getter_class(self):
        p = fixture(True)
        self.assertTrue(F.getter(p))
        self.assertEqual(R.semantics(R.generated_class(p), p)['invocation_opcode'], 182)
        self.assertEqual(R.capture_layout(p)['payload_bytes'], 0)

    def test_final_owner_or_final_method_required(self):
        p = fixture(True)
        owner = dict(id=1, name='p/Host', access=1, origin=dict(sha256='c'*64))
        src = SimpleNamespace(classes=[None, owner], raw=lambda c: SimpleNamespace(access=c['access']))
        self.assertRaises(ValueError, F.final_owner, src, p)
        owner['access'] = 17
        F.final_owner(src, p)
        owner['access'] = 1
        p['implementation_member']['access'] = 17
        F.final_owner(src, p)
        owner['origin']['sha256'] = 'f'*64
        self.assertRaises(ValueError, F.final_owner, src, p)

    def test_reject_native_or_changed_access(self):
        for access in (2, 9, 257, 1025):
            p = fixture(True)
            p['implementation_member']['access'] = access
            self.assertFalse(F.domain(p))
        for key in ('CallerSensitive', 'signature_polymorphic'):
            p = fixture()
            p['ordinary_target'][key] = True
            self.assertFalse(F.domain(p))

    def test_binding_may_be_second_occurrence(self):
        p = fixture(True)
        caller = dict(class_id=0, name='b', descriptor='()V', code_sha256='b'*64, source_sha256='a'*64)
        selected = TARGET.caller(p, dict(caller_method=15), {15: caller})
        self.assertEqual(selected['pc'], 4)
        self.assertRaises(ValueError, TARGET.caller, p, dict(caller_method=14), {15: caller})
        self.assertRaises(ValueError, TARGET.caller, p, dict(caller_method=15), {15: dict(caller, name='a')})

    def test_shared_metadata_retains_both_callers(self):
        p = fixture(True)
        src = SimpleNamespace(classes=[object()])
        def member(sources, host, name, descriptor):
            return dict(method={'a': 12, 'b': 15}[name], class_id=0, name=name, descriptor=descriptor,
                        class_sha256='a'*64, code_sha256='b'*64)
        selected = dict(selected_methods={}, selected_function_sha256={})
        with patch.object(F, 'verify_contract', return_value=True), patch.object(F.C, 'source_member', member):
            self.assertRaises(ValueError, R.selected_callers, src, p, selected)
            selected['selected_methods']['15'] = TARGET.BASE._method(member(src, None, 'b', '()V'))
            selected['selected_function_sha256'].update(boom_m15='c'*64, boom_m15_body='d'*64)
            rows = R.selected_callers(src, p, selected)
            self.assertEqual([r['original_method_selected'] for r in rows], [False, True])
            self.assertEqual([r['source_instruction'] for r in rows], p['source_instructions'])
            selected['selected_function_sha256']['boom_m12_body'] = 'e'*64
            self.assertRaises(ValueError, R.selected_callers, src, p, selected)

    def test_non_binding_before_qualification(self):
        self.assertFalse(F.domain(None))
        self.assertFalse(F.domain({}))
        self.assertRaises(ValueError, F.generated_class, {})


class Pending(unittest.TestCase):
    def setUp(self):
        self.rows = LAZY.D.rows([dict(kind='unselected_method', class_id=7, source_sha256='a'*64,
                                      symbol=f'boom_m{i}', binding=None,
                                      method=dict(id=i, code_sha256='b'*64, assembly_emitted=True,
                                                  stage='assembly_emitted_unlinked')) for i in (12, 15)])
        self.labels = ['boom_m12', 'boom_m15']
        self.current = dict(selected_methods={}, selected_function_sha256={},
                            unprovided_diagnostic_symbols=self.labels[:])
        self.previous = dict(unprovided_diagnostic_symbols=['boom_m12'])
        self.delta = dict(source_map_additions=dict(selected_dispatch_sites={'site': {}},
                                                    selected_dispatch_tables={'42': {}}),
                          new_diagnostic_symbols=['boom_m15'])
        self.dispatch = dict(verified=True, receiver_pruning=False, complete_cached_data_replay=True,
                             sites=['site'], tables=['42'], unselected_target_UIDs=[12, 15])

    def partition(self):
        return LAZY._partition(self.rows, self.previous, self.current, self.delta, self.labels, self.dispatch)

    def test_reuse_and_append_are_disjoint(self):
        self.assertEqual(self.partition(), ({'boom_m12'}, {'boom_m15'}))

    def test_unrelated_or_duplicate_stop(self):
        self.delta['new_diagnostic_symbols'].append('boom_m16')
        self.assertRaises(ValueError, self.partition)
        self.delta['new_diagnostic_symbols'].pop()
        self.labels.append('boom_m15')
        self.assertRaises(ValueError, self.partition)

    def test_preserve_every_receiver(self):
        for change in (dict(receiver_pruning=True), dict(tables=[]), dict(unselected_target_UIDs=[15])):
            with patch.dict(self.dispatch, change):
                self.assertRaises(ValueError, self.partition)

    def test_stop_cannot_cover_an_executable_entry(self):
        for name in ('boom_m12', 'boom_m15_body'):
            with patch.dict(self.current['selected_function_sha256'], {name: 'e'*64}):
                self.assertRaises(ValueError, self.partition)
        self.current['selected_methods']['12'] = {}
        self.assertRaises(ValueError, self.partition)

    def test_old_row_requires_original_payload(self):
        source = LAZY.D.body(self.rows, context_rows=True)
        row = self.rows[0]
        LAZY._check_payload(source, row, 1)
        for item, index in [(row, 2), (dict(row, class_id=2), 1), (dict(row, source_sha256='e'*64), 1)]:
            self.assertRaises(ValueError, LAZY._check_payload, source, item, index)


if __name__ == '__main__':
    unittest.main()
