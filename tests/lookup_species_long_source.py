"""Offline contracts for named bootstrap fields and the relocated raw call."""
from pathlib import Path
from types import SimpleNamespace
import copy
import importlib.util
import struct
import unittest


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1]/'scripts'/(name+'.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


C = load('lookup-species-long-coupling-source')
L = load('lookup-species-long-linked-source')
GROUPS = load('lookup-class-request-groups')
ROUTE = load('lookup-request-preflight-source')
M, S, K = C.SOURCE, C.R.SUPPORT, C.SOURCE.RETAINED
MH = 'java/lang/invoke/MethodHandle'


class Flow:
    """Synthetic fields and CP numbers independent of any captured Classfile."""
    def __init__(self):
        self.methods = [dict(name='entry', descriptor='('+M.OBJECT*2+')J', access=8),
                        dict(name='<clinit>', descriptor='()V', access=8)]
        self.cp = [None, (7,), (9,), (9,), (7,), (10,)]
        self.members = {2: dict(owner=M.HOLDER, name='argI1', descriptor='I'),
                        3: dict(owner=M.HOLDER, name='argL0', descriptor=M.OBJECT),
                        5: dict(owner=MH, name='invokeBasic', descriptor='('+M.OBJECT+'I)J', interface=False)}
        self.body = dict(max_stack=3, max_locals=4, handlers=[],
                         bytes=bytes.fromhex('2a c00001 59 4b b40002 3d 2a b40003 4e 2d c00004 2b 1c b60005 ad'))

    def member(self, index):
        return self.members[index]

    def class_name(self, index):
        return {1: M.HOLDER, 4: MH}[index]

    def code(self, method):
        return self.body


class FlowTests(unittest.TestCase):
    def test_primitive_and_long_are_not_reference_roots(self):
        shape = M.entry_shape(Flow())
        maps = {r['pc']: r for r in shape['expected_reference_maps']}
        self.assertEqual(shape['maximum_operand_slots'], 3)
        self.assertEqual(maps[9]['operand_values'], [])
        self.assertEqual(maps[14]['operand_values'], [0])
        self.assertEqual(maps[21]['local_slots'], [0, 1, 3])
        self.assertEqual(maps[21]['operand_values'], [0, 1])
        self.assertEqual(maps[24]['operand_values'], [])
        self.assertEqual(shape['result_expression']['arguments'][1]['field_constant'], 2)

    def test_legacy_contract_keeps_its_reference_only_rule(self):
        with self.assertRaises(ValueError):
            M.LONG.entry_shape(Flow())

    def test_different_holder_field_and_call_result_are_rejected(self):
        for cp, key, value in [(2, 'name', 'other'), (3, 'owner', MH), (2, 'descriptor', 'Z'),
                               (3, 'descriptor', 'I'), (5, 'descriptor', '('+M.OBJECT+'I)I')]:
            with self.subTest(cp=cp, key=key), self.assertRaises(ValueError):
                flow = Flow()
                flow.members[cp][key] = value
                M.entry_shape(flow)

    def test_well_typed_argument_substitution_is_not_the_bound_call(self):
        for pc, byte in [(19, 42), (20, 3), (0, 43)]:
            with self.subTest(pc=pc), self.assertRaises(ValueError):
                flow = Flow()
                data = bytearray(flow.body['bytes'])
                data[pc] = byte
                flow.body['bytes'] = bytes(data)
                M.entry_shape(flow)

    def test_wrong_slot_bounds_return_and_cp_tag(self):
        for key, value in [('max_stack', 2), ('max_locals', 3), ('handlers', [1])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                flow = Flow()
                flow.body[key] = value
                M.entry_shape(flow)
        flow = Flow()
        flow.cp[2] = (10,)
        with self.assertRaises(ValueError):
            M.entry_shape(flow)

    def test_field_width_and_identity_are_independent(self):
        fields = [dict(constant=2, field_id=11, holder=9, declared_slot=2, storage_bytes=4,
                       offset=40, name='argI1', descriptor='I', reference=False),
                  dict(constant=3, field_id=10, holder=9, declared_slot=1, storage_bytes=8,
                       offset=32, name='argL0', descriptor=M.OBJECT, reference=True)]
        self.assertTrue(S.check_fields(fields, fields))
        for key, value in [('offset', 32), ('holder', 8), ('storage_bytes', 8), ('field_id', 10),
                           ('constant', 3), ('declared_slot', 1)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.check_fields([dict(fields[0], **{key: value}), fields[1]], fields)
        with self.assertRaises(ValueError):
            S.check_fields(fields[::-1], fields)


class RetainedTests(unittest.TestCase):
    def setUp(self):
        self.obj = dict(path='tested')
        self.row = dict(role='kernel', object=self.obj, complete_COFF_equal=True)
        self.previous = dict(verified=True, objects=[self.obj], changed_units=[self.row])
        self.image = dict(verified=True, objects=[self.obj], changed_units=[], parent=dict(digest=dict(sha256='p')))
        self.io = SimpleNamespace(read=lambda ref: self.previous)

    def test_first_matching_owner_is_pinned(self):
        inputs = []
        self.assertEqual(K.owners(self.io, self.image, 'kernel', self.obj, inputs), [self.row])
        self.assertEqual(inputs, [self.image['parent']])

    def test_no_skip_over_replacement_duplicate_or_cycle(self):
        for prior in [self.image, dict(self.previous, objects=[]),
                      dict(self.previous, objects=[self.obj]*2),
                      dict(self.previous, changed_units=[dict(self.row, object='other')]),
                      dict(self.previous, changed_units=[dict(self.row, complete_COFF_equal=False)])]:
            with self.subTest(prior=prior), self.assertRaises(ValueError):
                K.owners(SimpleNamespace(read=lambda ref: prior), self.image, 'kernel', self.obj, [])

    def test_diagnostic_must_own_its_replacement(self):
        with self.assertRaises(ValueError):
            K.owners(self.io, dict(self.image, clean_actual=True), 'kernel', self.obj, [])

    def test_no_shadowing_or_unknown_bootstrap_names(self):
        holder = dict(name=M.HOLDER, id=8, origin=dict(loader='bootstrap', generated=True, sha256='same'),
                      class_file=dict(digest=dict(sha256='same')))
        empty = SimpleNamespace(lookup=lambda loader, name: None)
        occupied = SimpleNamespace(lookup=lambda loader, name: holder)
        self.assertEqual(C.resolve_class(empty, M.HOLDER, holder, 9), 8)
        for src, name, limit in [(empty, M.HOLDER, 8), (occupied, M.HOLDER, 9), (empty, MH, 9)]:
            with self.assertRaises(ValueError):
                C.resolve_class(src, name, holder, limit)


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.flow = Flow()
        self.flow.methods[0]['descriptor'] = '(' + M.OBJECT*2 + ')' + M.OBJECT
        self.flow.body['bytes'] = bytes.fromhex('2a 2b b60005 b0')

    def test_long_in_intermediate_signature_is_not_lost(self):
        self.assertEqual(ROUTE.BATCH.family_for_raw(self.flow), 'typed')
        for signature in ['('+M.OBJECT+')J', '(J)'+M.OBJECT]:
            self.flow.members[5]['descriptor'] = signature
            self.assertEqual(ROUTE.family_for_raw(self.flow), 'long')

    def test_reference_descriptor_with_letter_j_is_not_a_long(self):
        self.flow.members[5]['descriptor'] = '(Lpkg/J;)'+M.OBJECT
        self.assertEqual(ROUTE.family_for_raw(self.flow), 'typed')

    def test_array_spread_route_is_preserved(self):
        self.flow.body['bytes'] = bytes.fromhex('2a 03 32 b0')
        self.assertEqual(ROUTE.family_for_raw(self.flow), 'spread')

    def test_bad_invoke_constant_is_rejected(self):
        self.flow.cp[5] = (9,)
        with self.assertRaises(ValueError):
            ROUTE.family_for_raw(self.flow)

    def test_choosing_a_reader_does_not_validate_incomplete_code(self):
        self.assertEqual(ROUTE.family_for_raw(self.flow), 'long')
        with self.assertRaises(ValueError):
            ROUTE.FAMILIES['long'].entry_shape(self.flow)


class GroupTests(unittest.TestCase):
    @staticmethod
    def record(pid, sha, flags=10):
        request = dict(available=True, complete_original_arguments_observed=True, length=20, offset=0,
                       lookup_class=dict(represented_type_id=4925, loader_index=0, module_index=0, oop=pid*8),
                       class_data=dict(type_id=4925, oop=pid*8+8), initialize=1, definition_flags=flags,
                       name=dict(text='java/lang/invoke/LambdaForm$MH'),
                       failure_context=dict(kind=20, UID=47313, PC=57),
                       classfile=dict(path=str(pid), digest=dict(sha256=sha, size=20)))
        return dict(pid=pid, request=request, capture='capture-'+str(pid))

    def test_equal_stop_and_size_do_not_merge_different_originals(self):
        groups = GROUPS.partition([self.record(1, 'a'), self.record(2, 'b'), self.record(3, 'a')])
        self.assertEqual([g['processes'] for g in groups], [[1, 3], [2]])
        self.assertEqual(groups[0]['captures'], ['capture-1', 'capture-3'])

    def test_definition_policy_is_part_of_identity(self):
        self.assertEqual(len(GROUPS.partition([self.record(1, 'a'), self.record(2, 'a', 8)])), 2)

    def test_repeated_pid_truncation_and_partial_arguments_are_rejected(self):
        with self.assertRaises(ValueError):
            GROUPS.partition([self.record(1, 'a'), self.record(1, 'a')])
        for key, value in [('length', 19), ('offset', 1), ('complete_original_arguments_observed', False)]:
            row = self.record(2, 'a')
            row['request'][key] = value
            with self.assertRaises(ValueError):
                GROUPS.partition([row])


class LinkedTests(unittest.TestCase):
    def setUp(self):
        self.payload = bytearray(136)
        self.payload[8:15] = b'\x4c\x8d\x05'+struct.pack('<i', 32-15)
        struct.pack_into('<8I4Q', self.payload, 32, 0x4953484d, 1, 64, 2, 2, 109941, 11, 5,
                         4096+112, 17, 19, 0)
        struct.pack_into('<2I', self.payload, 112, 4591, 109940)
        self.image = SimpleNamespace(base=4096, at=lambda offset, size: self.payload[offset:offset+size])
        self.site = dict(caller_type_id=11, label='call', constant=5, mode=2, raw_parameter_type_ids=[4941, 4591, 109940],
                         user_argument_count=2, user_parameter_type_ids=[4591, 109940], return_type_id=109941,
                         invocation_descriptor='(Ljava/lang/Object;I)J', occurrences=[dict(PC=4)])
        slot = dict(definition=dict(runtime_type_id=11), call_sites=[self.site])
        values = dict(ns=dict(slots=[dict(type_id=11, template_index=3)], type_capacity=12,
                              definition_source='source', class_file='class'),
                      table=dict(type_capacity=12, source_epoch=17, namespace_token=19),
                      code=dict(namespace='ns', raw_Classfile='class', slots=[slot]))
        self.io = SimpleNamespace(read=values.__getitem__)
        expected = [dict(caller=11, CP=5, mode=2, request_ABI='MHSI64/1', complete_BSGN=False,
                         result=109941, full_user_argument_ids=[4591, 109940], original_call_PCs=[dict(PC=4)])]
        group = dict(namespace='ns', Classfile='class', definition_source='source', template_index=3)
        self.review = dict(verified=True, raw_MHSI=True, complete_BSGN=False, namespace='ns',
                           full_batch_type_domain=12, new_BSPC='table', all_original_CP_and_PC_occurrences_checked=True,
                           groups=[dict(group=group, source_family='long', carrier='code', requests=expected)],
                           requests=expected)

    def verify(self):
        return L.verify(self.io, self.image, {'call': 8}, 'ns', self.review)

    def test_native_rip_relative_thunk_and_typed_vector(self):
        row, = self.verify()
        self.assertEqual((row['RVA'], row['vector_RVA'], row['return_type']), (32, 112, 109941))

    def test_corrupt_thunk_header_epoch_token_and_argument_vector(self):
        for offset in (8, 11, 32, 36, 40, 44, 48, 52, 56, 60, 64, 72, 80, 88, 112, 116):
            with self.subTest(offset=offset):
                self.payload[offset] ^= 1
                with self.assertRaises(ValueError):
                    self.verify()
                self.payload[offset] ^= 1

    def test_unrelated_call_cannot_substitute(self):
        original = copy.deepcopy(self.site)
        for key, value in [('caller_type_id', 12), ('constant', 8), ('return_type_id', 4591),
                           ('occurrences', [dict(PC=3)]), ('user_parameter_type_ids', [109940, 4591])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.site.update(original)
                self.site[key] = value
                self.verify()


if __name__ == '__main__':
    unittest.main()
