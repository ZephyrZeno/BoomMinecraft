"""Test BoomAOT runtime directory binding, exact x64 service deltas and failed compositions."""
from contextlib import nullcontext
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from boom_aot_registration import coff
from management_library import load
from normal_lambda_constant_pool_tail import base, pool


E = load('boom-aot-extension')
K = load('boom-aot-constant-pool')
BK = load('boom-aot-demand-constants')
BF = load('boom-aot-demand-frames')
BR = load('boom-aot-demand-runtime')
CT = load('boom-aot-demand-directories')
UF = load('boom-aot-demand-fields')
CC = load('boom-aot-demand-constructors')
W = load('boom-aot-stackwalk')
BW = load('boom-aot-demand-stackwalk')
Q = load('boom-aot-class-queries')
D = load('boom-aot-method-dispatch')
BD = load('boom-aot-demand-dispatch')
L = load('boom-aot-class-loading')
BL = load('boom-aot-demand-loading')
BS = load('boom-aot-demand-signatures')
S = load('boom-aot-signatures')
RL = load('boom-aot-relink')
DI = load('boom-aot-demand-image')
OR = load('boom-aot-ordinary-runtime')
OD = load('boom-aot-ordinary-directories')
OI = load('boom-aot-ordinary-image')
HP = load('boom-aot-heap')
Z = load('boom-aot-metadata')
CS = load('boom-aot-demand-storage')


CI = load('boom-aot-demand-initializers')


class InitializationEntries(unittest.TestCase):
    def setUp(self):
        self.row = dict(class_id=3, dependencies=[1, 2], fields=[], diagnostic=None,
                        initializer=dict(method=9, code_sha256='code'), source_sha256='cls')
        self.method = dict(UID=9, Class=3, name='<clinit>', descriptor='()V', access=8,
                           Class_SHA256='cls', Code_SHA256='code', assembly_SHA256='asm')
        self.unit = dict(UID=9, exports=['boom_m9', 'boom_m9_body'], complete_COFF_equal=True,
                         assembly=dict(digest=dict(sha256='asm')))

    @staticmethod
    def source(row):
        lines = CI.STATE.initialization_body(row).splitlines()
        return ''.join(('' if line.startswith('boom_') else ' ') + line + '\n' for line in lines)

    def test_initializer_checks_pending_exception_after_calls(self):
        text, calls, data = CI.procedure(self.row, self.source(self.row))
        self.assertEqual(calls, {'boom_class_ensure32', 'boom_m9_body'})
        self.assertEqual(data, {'boom_class1', 'boom_class2'})
        self.assertEqual(text.count('cmp QWORD PTR [r10+16],0'), 4)
        self.assertLess(text.index('lea rcx,boom_class1'), text.index('lea rcx,boom_class2'))

    def test_implicit_initialization_does_not_invent_a_method(self):
        row = dict(self.row, initializer=None, fields=[dict(index=4, constant=7,
                   string_constant=None, initial_bits=11)])
        _, calls, data = CI.procedure(row, self.source(row))
        self.assertEqual(calls, {'boom_class_ensure32'})
        self.assertEqual(data, {'boom_class1', 'boom_class2', 'boom_s3_4'})
        with self.assertRaises(ValueError):
            CI.procedure(row, self.source(row).replace('boom_class2', 'boom_class1'))

    def test_unavailable_initializer_is_preserved(self):
        self.assertEqual(CI.bodies([self.row], [], []), ([], [9]))
        self.assertEqual(CI.bodies([self.row], [self.method], [self.unit]), ([9], []))
        for change in (dict(access=0), dict(name='other'), dict(Code_SHA256='changed')):
            with self.assertRaises(ValueError):
                CI.bodies([self.row], [dict(self.method, **change)], [self.unit])


class ClassStorage(unittest.TestCase):
    def setUp(self):
        self.states = [dict(class_id=1, diagnostic=None, fields=[
            dict(index=0, access=8, reference=True), dict(index=2, access=8, reference=False)])]

    @staticmethod
    def fixture(added, *, code=b'\xc3', field=8, scalar=32, count=3, pointer=16, root='boom_batch_class_failure_root1',
                magic=0x434c4153, move=24, wrong_map=False):
        cells = [(CS.ROOTS, 0), ('old_root', 0), ('old_scalar', move if added else 8)]
        table = [(CS.COUNT, 0), (CS.CLASS_MAP, 8)]
        thunk = 'boom_batch_initialize_1'
        data = bytes(8)
        if added:
            cells.extend([('boom_s1_0', field), ('boom_batch_class_failure_root1', 16), ('boom_s1_2', scalar)])
            data += pack('<4IQII4Q', magic, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0)
            desc = [('boom_class1', 8)]
            pointers = [(8 + pointer, thunk), (8 + 56, root)]
            directory = [(24, 'boom_s1_0' if wrong_map else 'boom_class1')]
        else:
            desc, pointers, directory = [], [], [(32, thunk)]
        raw = bytearray(coff(('.bss', bytes(40 if added else 16), cells, []),
                             ('.data', data, desc, pointers),
                             ('.rdata', pack('<Q', count if added else 1) + bytes(32), table, directory),
                             ('.text$mn', code, [], []), ('.xdata', bytes(4), [], []), ('.pdata', bytes(12), [], [])))
        pack_into('<I', raw, 20 + 20, 0)
        pack_into('<I', raw, 20 + 36, 0xc0000080)
        return CS.Z.TABLES.Object(raw)

    def test_reference_and_failure_slots_extend_the_root_span(self):
        check = CS.verify_objects(self.fixture(False), self.fixture(True), self.states)
        self.assertEqual((check['roots_before'], check['roots_after']), (1, 3))
        self.assertEqual(check['scalars'], ['boom_s1_2'])
        self.assertEqual(check['roots'], ['boom_s1_0', 'boom_batch_class_failure_root1'])

    def test_changed_map_and_descriptor_rejected(self):
        for change in (dict(pointer=24), dict(magic=0), dict(root='boom_s1_0'), dict(wrong_map=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                CS.verify_objects(self.fixture(False), self.fixture(True, **change), self.states)

    def test_hidden_scalar_or_moved_retained_field_rejected(self):
        for change in (dict(count=4), dict(field=32), dict(scalar=8), dict(move=16), dict(code=b'\x90')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                CS.verify_objects(self.fixture(False), self.fixture(True, **change), self.states)

    def test_duplicate_states_and_nonstatic_cells_rejected(self):
        with self.assertRaises(ValueError):
            CS.layout(self.states * 2)
        self.states[0]['fields'][0]['access'] = 1
        with self.assertRaises(ValueError):
            CS.layout(self.states)


class DemandConstants(unittest.TestCase):
    def test_descriptor_only_types_and_self_reference(self):
        plan = dict(host=dict(name='pkg/Host'), generated_name='pkg/Host$$Lambda',
                    captures=['Lpkg/Host;', 'I', '[Lpkg/Value;'], sam_arguments=[], sam_result='V',
                    instantiated_arguments=[], instantiated_result='V',
                    implementation_arguments=['Lpkg/Host;', 'I', '[Lpkg/Value;'], implementation_result='V')
        names = {'pkg/Host', plan['generated_name'], 'java/lang/Runnable', '[I'}
        self.assertEqual(BK.descriptors(plan, names),
                         ['I', 'Ljava/lang/Object;', 'Ljava/lang/Runnable;', 'Lpkg/Host;', 'V', '[I', '[Lpkg/Value;'])

    def test_restore_requires_both_digest_and_dimensions(self):
        previous, meta = base()
        tail, recipe = K.CP._encode(meta, [pool(1), pool(2)])
        parts, new = K.rom_parts(previous, meta, tail, recipe)
        proof = dict(source_ROM=meta, parent_object='parent', derived_ROM=new,
                     tail='tail', recipe='recipe', rom_digest=K.parts_digest(parts))
        fixtures = {'parent': previous, 'tail': tail}
        with patch.object(BK, 'checked', side_effect=lambda name: SimpleNamespace(read_bytes=lambda: fixtures[name])), \
                patch.object(BK, 'read', return_value=recipe):
            self.assertEqual(list(BK.restore(proof, 'parent')), list(parts))
            for change in (dict(derived_ROM=meta), dict(rom_digest={}), dict(parent_object='other')):
                with self.assertRaises(ValueError):
                    BK.restore(dict(proof, **change), 'parent')
            fixtures['tail'] = tail[:-1] + bytes([tail[-1] ^ 1])
            with self.assertRaises(ValueError):
                BK.restore(proof, 'parent')

    def test_wrong_service_capacity_rejected_before_file_creation(self):
        proof = dict(verified=True, runtime_metadata_installed=False, stackwalk='stack',
                     service=dict(role=K.SERVICE, previous='before'), parent_object='rom',
                     derived_ROM=dict(type_capacity=3), **E.B.FLAGS)
        items = dict(proof=proof, stack=dict(verified=True, types=4, guards='guards'),
                     guards=dict(verified=True, objects=['before', 'rom']))
        with patch.object(BK, 'read', side_effect=items.__getitem__), self.assertRaisesRegex(ValueError, 'Detached'):
            BK.materialize(None, 'proof')


class PoolBytes(unittest.TestCase):
    def setUp(self):
        self.old = dict(type_capacity=1, constant_pool_entries=2, raw_CP_bytes=6)
        self.new = dict(type_capacity=2, constant_pool_entries=7, raw_CP_bytes=90)

    @staticmethod
    def service(meta, *, code=b'\x90\xc3', pointer=136, extra=None):
        raw = bytearray(160)
        pack_into('<4I', raw, 0, 0x4e435050, 1, meta['type_capacity'], meta['constant_pool_entries'])
        pack_into('<Q', raw, 144, meta['raw_CP_bytes'])
        refs = [(32, 'boom_constant_pool_directory'), (40, 'boom_constant_pool_entries'),
                (pointer, 'boom_constant_pool_bytes')]
        if extra:
            refs.append(extra)
        return E.T.Object(coff(('.rdata', raw, [(K.POOL, 0)], refs),
                               ('.text$mn', code, [('boom_pool_service', 0)], [])))

    def test_guarded_service_only_changes_dimensions(self):
        K.service_bytes(self.service(self.old), self.service(self.new), self.old, self.new)

    def test_wrong_instruction_rejected(self):
        with self.assertRaises(ValueError):
            K.service_bytes(self.service(self.old), self.service(self.new, code=b'\x91\xc3'), self.old, self.new)

    def test_stale_entry_count_or_raw_extent_rejected(self):
        for key in self.old:
            with self.subTest(key=key), self.assertRaises(ValueError):
                stale = dict(self.new, **{key: self.old[key]})
                K.service_bytes(self.service(self.old), self.service(stale), self.old, self.new)

    def test_relocated_raw_extent_rejected(self):
        def obj(meta):
            return self.service(meta, extra=(144, 'unrelated'))
        with self.assertRaises(ValueError):
            K.service_bytes(obj(self.old), obj(self.new), self.old, self.new)

    def test_raw_pointer_must_match_abi(self):
        with self.assertRaises(ValueError):
            K.service_bytes(self.service(self.old, pointer=128), self.service(self.new, pointer=128), self.old, self.new)

    def test_readonly_object_reproduced_without_combining_payloads(self):
        previous, meta = base()
        tail, recipe = K.CP._encode(meta, [pool(1)])
        parts, new = K.rom_parts(previous, meta, tail, recipe)
        payload = b''.join(parts)[64:64 + new['readonly_section_bytes']]
        full = K.CP.CP.rom_coff(payload, new)
        self.assertEqual(K.parts_digest(parts), dict(sha256=sha256(full).hexdigest(), size=len(full)))
        self.assertEqual(payload[:24], previous[64:88])

    def test_changed_class_tail_rejected(self):
        previous, meta = base()
        tail, recipe = K.CP._encode(meta, [pool(1)])
        with self.assertRaises(ValueError):
            K.rom_parts(previous, meta, tail + b'x', recipe)


class DemandRuntime(unittest.TestCase):
    def setUp(self):
        self.proof = dict(promoted=dict(promoted=[dict(UID=9)]), separate={'<init>': [2], '<clinit>': [7]})
        self.originals = {i: dict(Class=i + 1, Code_SHA256=str(i)) for i in (9, 2, 7)}
        self.generated = [dict(methods=[dict(id=10, class_id=11, code_sha256='10')])]
        self.rows = [dict(uid=i, class_id=i + 1, code_sha256=str(i)) for i in (2, 7, 9, 10)]

    def match(self):
        return BF.cohorts(self.proof, self.originals, self.generated, self.rows)

    def test_visible_and_hidden_frames_use_distinct_sorted_ids(self):
        self.assertEqual(self.match(), ['boom_trace_method10', 'boom_trace_method2', 'boom_trace_method7',
                                        'boom_trace_method9'])

    def test_bad_source_and_frame_order(self):
        for change in (dict(class_id=9), dict(code_sha256='other'), dict(uid=1)):
            saved = self.rows[0]
            with self.assertRaises(ValueError):
                self.rows[0] = dict(saved, **change)
                self.match()
            self.rows[0] = saved
        self.rows.reverse()
        with self.assertRaises(ValueError):
            self.match()

    def test_duplicate_special_method(self):
        self.proof['separate']['<init>'].append(7)
        with self.assertRaises(ValueError):
            self.match()

    def test_owner_cannot_move_or_be_replaced_twice(self):
        obj = 'rom'
        unit = dict(complete_COFF_equal=True, object=obj)
        ctx = SimpleNamespace(installed={'frames': unit}, build=dict(objects=['first', obj]), previous={})
        ctx.previous['objects'] = ['replacement', obj]
        self.assertEqual(BR.Context.owner(ctx, 'frames'), unit)
        for slots in ([obj, 'other'], ['first', 'replacement'], [obj, obj]):
            ctx.previous['objects'] = slots
            with self.assertRaises(ValueError):
                BR.Context.owner(ctx, 'frames')

    def test_constant_service_cannot_skip_runtime_replacements(self):
        stack = dict(guards='stack-plan')
        units = [dict(role='frames')]
        prior, expected = dict(verified=True), dict(verified=True, objects=['new'])
        runtime = dict(verified=True, stackwalk='stack', units=units, runtime_metadata_installed=False,
                       guards='next', **BR.B.FLAGS)
        data = {'stack-plan': prior, 'runtime': runtime, 'next': expected}
        with patch.object(BK, 'read', side_effect=data.__getitem__), patch.object(
                BK.E, 'guard_plan', return_value=expected) as compose:
            self.assertEqual(BK.predecessor('stack', stack, 'runtime'), expected)
            compose.assert_called_once_with(prior, units, ['frames'])
            with self.assertRaises(ValueError):
                BK.predecessor('different', stack, 'runtime')
            data['next'] = prior
            with self.assertRaises(ValueError):
                BK.predecessor('stack', stack, 'runtime')


class BatchFrames(unittest.TestCase):
    def setUp(self):
        self.name = 'get'.encode('utf-16-le')
        self.desc = '()V'.encode('utf-16-le')
        self.extra = 'map\U00010400'.encode('utf-16-le')
        missing = pack('<6I', 0xffffffff, 0, 0, 0, 0, 0)
        row = pack('<4I4H', 1, 4, 0, 6, 3, 3, 2, 0)
        self.old = BW.COFF.domain(missing + row, self.name + self.desc, 2, 8)
        self.stream = pack('<II', 1, 1) + self.name + b'\0\0' + self.desc + b'\0\0'
        self.prior = dict(method_text_stream_SHA256=sha256(self.stream).hexdigest())
        method = dict(name='get', descriptor='()V', id=2, class_id=2, code_length=4, frame_flags=4,
                      member_flags=0x06010008, access=8)
        self.methods = [method, dict(method, id=3, class_id=3, name='map\U00010400')]

    def test_preserves_missing_slots_and_interns_by_utf16_code_unit(self):
        model, digest = BW.extend(self.old, self.prior, self.methods, 4, 9)
        self.assertEqual(model['text'], self.old['text'] + self.extra)
        self.assertEqual(model['rows'][:48], self.old['rows'])
        self.assertEqual(model['rows'][48:], pack('<4I4H', 2, 0x06010008, 0, 6, 3, 3, 4, 4)
                         + pack('<4I4H', 3, 0x06010008, 12, 6, 5, 3, 4, 4))
        expected = self.stream
        for uid, name in ((2, self.name), (3, self.extra)):
            expected += pack('<II', uid, uid) + name + b'\0\0' + self.desc + b'\0\0'
        self.assertEqual(digest, sha256(expected).hexdigest())
        source = BW.W.frame_assembly(model['rows'], model['text'], 4, 9)
        self.assertIn('boom_stack_walk_frame_metadata DWORD 04D465753h,1,24,4\n', source)
        self.assertIn(' DWORD 22,4\n QWORD 00000000000000009h,0,0\n', source)

    def test_stale_or_noncanonical_strings(self):
        with self.assertRaises(ValueError):
            BW.extend(self.old, dict(method_text_stream_SHA256='stale'), self.methods, 4, 9)
        for text in (self.old['text'][:-2], self.old['text'] + self.extra):
            with self.assertRaises(ValueError):
                BW.extend(dict(self.old, text=text), self.prior, self.methods, 4, 9)
        wrong = bytearray(self.old['rows'])
        pack_into('<I', wrong, 24 + 8, 2)
        with self.assertRaises(ValueError):
            BW.extend(dict(self.old, rows=bytes(wrong)), self.prior, self.methods, 4, 9)

    def test_no_hidden_native_or_misnumbered_generated_method(self):
        for change in [dict(frame_flags=132), dict(frame_flags=36), dict(access=0x100), dict(id=3),
                       dict(class_id=1), dict(class_id=3), dict(code_length=0), dict(code_length=65536)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                BW.extend(self.old, self.prior, [dict(self.methods[0], **change), self.methods[1]], 4, 9)

    def test_malformed_or_stale_domain(self):
        with self.assertRaises(ValueError):
            BW.extend(self.old, self.prior, self.methods, 4, 8)
        with self.assertRaises(ValueError):
            BW.extend(dict(self.old, rows=pack('<II', 0xffffffff, 1) + self.old['rows'][8:]),
                      self.prior, self.methods, 4, 9)
        for rows, text in ((b'', b''), (bytes(23), b''), (bytes(24), b'a')):
            with self.assertRaises(ValueError):
                BW.W.frame_assembly(rows, text, 2, 8)


class FrameCapacity(unittest.TestCase):
    def setUp(self):
        self.old = dict(type_capacity=5, method_capacity=21)
        self.new = dict(type_capacity=6, method_capacity=24)
        self.data = ''.join(prefix + str(self.old[key]) + '\n' for prefix, key in W.LIMITS) + ' ret\n'
        self.before = dict(coverage=dict(original=14, derived=4, unavailable=3, constructors=2,
                                         class_initializers=1, native=5), actual_sparse_Trace_rows=18)
        self.after = dict(coverage=dict(self.before['coverage'], derived=7, constructors=3), actual_sparse_Trace_rows=21)
        self.methods = [dict(name=name) for name in ('<init>', '$capture', 'accept')]

    def test_resize_exact_checks_only(self):
        other = ' cmp DWORD PTR [r10+20],5\n'
        expected = ''.join(prefix + str(self.new[key]) + '\n' for prefix, key in W.LIMITS)
        self.assertEqual(W.resize(self.data + other, self.old, self.new), expected + ' ret\n' + other)

    def test_ambiguous_and_missing_capacity_rejected(self):
        for source in (self.data * 2, self.data.replace('],21', '],20'), self.data.replace('],5', '],6')):
            with self.subTest(source=source), self.assertRaises(ValueError):
                W.resize(source, self.old, self.new)

    def test_bound_not_extended_rejected(self):
        with self.assertRaises(ValueError):
            W.resize(self.data, self.old, dict(self.new, method_capacity=21))

    def test_hidden_method_and_constructor_counts(self):
        W.check_counts(self.before, self.after, self.methods)

    def test_prior_frame_counts_may_not_change(self):
        for key in self.after['coverage']:
            changed = dict(self.after, coverage=dict(self.after['coverage'], **{key: 0}))
            with self.subTest(key=key), self.assertRaises(ValueError):
                W.check_counts(self.before, changed, self.methods)

    def test_sparse_count_must_advance(self):
        with self.assertRaises(ValueError):
            W.check_counts(self.before, dict(self.after, actual_sparse_Trace_rows=18), self.methods)


class Composition(unittest.TestCase):
    def test_missing_predecessor_rejected(self):
        with self.assertRaises(ValueError):
            Z.verify(None, extension='wrong')

    def test_different_component_collisions(self):
        a = SimpleNamespace(SYMBOLS={'r': ['foo']})
        b = SimpleNamespace(SYMBOLS={'r': ['bar']})
        with self.assertRaises(ValueError):
            E.roles_for(dict(a=a, b=b))

    def test_replaced_or_missing_physical_owner(self):
        ctx = E.Context.__new__(E.Context)
        ctx.build = dict(objects=['old'])
        ctx.owners = dict(test=dict(object='old', complete_COFF_equal=True))
        for objects in ([], ['other'], ['old', 'old']):
            ctx.previous = dict(objects=objects)
            with self.assertRaises(ValueError):
                ctx.owner('test')

    def test_repeated_replacement_rejected(self):
        ctx = E.Context.__new__(E.Context)
        ctx.build = ctx.previous = dict(objects=['old'])
        ctx.owners = dict(test=dict(object='old', complete_COFF_equal=True))
        ctx.units = {}
        unit = dict(role='test', object='current', previous='old', complete_COFF_equal=True)
        ctx.capture(unit)
        with self.assertRaises(ValueError):
            ctx.capture(unit)

    def test_direct_coff_needs_digest_and_complete_byte_matches(self):
        unit = dict(role='ROM', previous='old', object=dict(digest='right'), object_digest='right',
                    complete_byte_stream_digest_equal=True)
        with patch.object(E, 'checked', return_value='old'), \
                patch.object(E.B.COFF, 'link_symbols', return_value=({'label'}, set())):
            self.assertEqual(E.physical_symbols(unit, None, ['label'])['exports'], {'label'})
            for change in (dict(object_digest='different'), dict(complete_byte_stream_digest_equal=False),
                           dict(policy={'sites': 1})):
                with self.subTest(change=change), self.assertRaises(ValueError):
                    E.physical_symbols(dict(unit, **change), None, ['label'])


class ClassQueries(unittest.TestCase):
    @staticmethod
    def directory(*, offset=112, missing=False):
        data = bytearray(120)
        pack_into('<4I', data, 0, 0x43464943, 1, 80, 2)
        pack_into('<4I', data, 56, 2, 16, 90, 0)
        data[80:] = pack('<IIQIIQII', 1, 1, 0, 1, 1, 1, 7, 9)
        refs = [(16, 'rows')] + ([] if missing else [(48, 'ids')])
        result = E.T.Object(coff(('.rdata', data, [(Q.SYMBOLS[Q.INTERFACES][0], 0)], refs)))
        for key, (name, *_) in result.symbols.items():
            if name in ('rows', 'ids'):
                result.symbols[key] = (name, 80 if name == 'rows' else offset, 1, 0, 3)
        return result

    def test_interface_append_keeps_receiver_order(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        actual = Q.append(Q.INTERFACES, data, 2, 1)
        self.assertEqual(actual[12:16], pack('<I', 3))
        self.assertEqual(actual[56:60], pack('<I', 3))
        self.assertEqual(actual[80:112], data[80:112])
        self.assertEqual(actual[112:], pack('<IIQIII', 1, 1, 2, 7, 9, 1))

    def test_query_batch_preserves_duplicate_interfaces_and_order(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        data = Q.append(Q.INTERFACES, data, 2, 1)
        actual = Q.append_batch(Q.INTERFACES, data, 3, [2, 1, 2])
        self.assertEqual(actual[12:16], pack('<I', 6))
        self.assertEqual(actual[56:60], pack('<I', 6))
        self.assertEqual(actual[80:128], data[80:128])
        self.assertEqual(actual[128:176], b''.join(pack('<IIQ', 1, 1, n) for n in range(3, 6)))
        self.assertEqual(actual[176:], pack('<6I', 7, 9, 1, 2, 1, 2))

    def test_query_batch_keeps_all_attribute_arenas(self):
        for role in (Q.SIMPLE, Q.GENERIC, Q.RAW, Q.PERMITTED):
            header = Q.LAYOUTS[role][1]
            before = bytes(header) + b'X' * 48 + b'payload'
            actual = Q.append_batch(role, before, 3, [1, 2])
            self.assertEqual(actual[12:16], pack('<I', 5))
            self.assertEqual(actual[header:], b'X' * 48 + pack('<IIQ', 1, 0, 0) * 2 + b'payload')

    def test_query_batch_rejects_bad_tail(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        for interfaces in ([], [1, 2], [1, False], [1, True], [1, 1.0], [1, 0]):
            with self.assertRaises(ValueError):
                Q.append_batch(Q.INTERFACES, data, 2, interfaces)
        with self.assertRaises(ValueError):
            Q.append_batch(Q.SIMPLE, bytes(Q.LAYOUTS[Q.SIMPLE][1] + 31), 2, [1])

    def test_query_batch_requires_contiguous_types(self):
        for ids, size in (([], 3), ([3, 3], 5), ([4, 3], 5), ([3, 4], 6)):
            ctx = SimpleNamespace(old=dict(type_capacity=3),
                                  new=dict(type_capacity=size, new_normal_additions=[dict(type_id=i) for i in ids]))
            with self.assertRaisesRegex(ValueError, 'extent'):
                Q.check_batch(ctx)

    def test_detached_arena_or_missing_pointer_rejected(self):
        for obj in (self.directory(offset=96), self.directory(missing=True)):
            with self.assertRaises(ValueError):
                Q.directory(obj, Q.INTERFACES, 2)

    def test_bad_capacity_or_header_rejected(self):
        with self.assertRaises(ValueError):
            Q.directory(self.directory(), Q.INTERFACES, 3)
        with self.assertRaises(ValueError):
            Q.directory(self.directory(), Q.PERMITTED, 2)

    def test_unqualified_or_recursive_interface_rejected(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        for interface in (0, -1, 2, 3):
            with self.assertRaises(ValueError):
                Q.append(Q.INTERFACES, data, 2, interface)

    def test_incomplete_direct_interface_ids_rejected(self):
        data, _ = Q.directory(self.directory(), Q.INTERFACES, 2)
        with self.assertRaises(ValueError):
            Q.append(Q.INTERFACES, data[:-4], 2, 1)

    def test_absent_metadata_keeps_prior_arena(self):
        for role in (Q.SIMPLE, Q.GENERIC, Q.RAW, Q.PERMITTED):
            header = Q.LAYOUTS[role][1]
            before = bytes(header) + b'X' * 32 + b'payload'
            actual = Q.append(role, before, 2, 1)
            self.assertEqual(actual[header:], b'X' * 32 + pack('<IIQ', 1, 0, 0) + b'payload')


class TypedConstructor(unittest.TestCase):
    @staticmethod
    def record():
        args = ['Ljava/lang/Object;', 'D', 'I', 'Ljava/lang/Object;']
        fields = [dict(descriptor=k, **CC.S.U.field_shape(k)) for k in args]
        ctor = dict(name='<init>', id=10, descriptor='(' + ''.join(args) + ')V', access=0x1002)
        return dict(type_id=5, methods=[ctor], fields=fields, contract=dict(captures=args))

    def test_repeated_reference_and_double_parameters(self):
        g = self.record()
        facts = dict(type_ids={'Ljava/lang/Object;': 2, 'D': 3, 'I': 4})
        args = CC.arguments(g, facts)
        self.assertEqual(args, [[8, 2], [7, 3], [4, 4], [8, 2]])
        data = CC.S.constructor_params(g, 5, [2, 3, 4, 2])
        self.assertEqual(data.count('OFFSET boom_t2'), 2)
        self.assertIn(' DWORD 7,3\n QWORD 0\n DWORD 4,4\n QWORD 0\n', data)

    def test_double_requires_eight_untraced_bytes(self):
        for bad in (dict(storage_bytes=4), dict(reference=True)):
            g = self.record()
            g['fields'][1].update(bad)
            with self.assertRaises(ValueError):
                CC.S.constructor_params(g, 5, [2, 3, 4, 2])

    def test_constructor_binding_rejects_inconsistent_aliases(self):
        site = dict(row=1, type_id=5, uid=10, args=[[8, 2], [7, 3], [4, 4], [8, 2]])
        cases = [dict(site, uid=9), dict(site, type_id=4), dict(site, row=2),
                 dict(site, args=site['args'][:3] + [[8, 3]])]
        for invalid in cases:
            with self.assertRaises(ValueError):
                CC.parameters([self.record()], dict(start=1, sites=[invalid]))

    def test_scalar_cannot_have_object_relocation(self):
        obj = SimpleNamespace(relocations=lambda part: [(8, 1, 8, ('boom_t3', 0, 0, 0, 2))])
        with self.assertRaises(ValueError):
            CC.pointers(obj, {}, {8: None})
        with self.assertRaises(ValueError):
            CC.pointers(obj, {}, {8: ('boom_t4', 0, 0, 0, 2)})
        CC.pointers(obj, {}, {8: ('boom_t3', 0, 0, 0, 2)})


class ClassCapacity(unittest.TestCase):
    @staticmethod
    def editor(data):
        raw = data.encode()
        digest = dict(size=len(raw), sha256=sha256(raw).hexdigest())
        return CT.ASM.Edit(dict(role='demo', object='previous', assembly=dict(digest=digest)), original=raw)

    def test_only_loader_capacity_changes(self):
        header = 'boom_class_lookup_loader_config DWORD 0474C434Ah,1\n'
        row = ' DWORD 8,8,8,8,8,8,8,8,8,8\n'
        edit = self.editor(header + row + 'ALIGN 8\n')
        CT.builtin(edit, 8, 12)
        self.assertEqual(edit.plan()['text'], header + ' DWORD 8,8,8,8,8,12,8,8,8,8\nALIGN 8\n')
        with self.assertRaises(ValueError):
            CT.builtin(edit, 8, 9)

    def test_flags_preserve_individual_class_attributes(self):
        text = ('boom_provider_class_flags_pool DWORD 04A434647h,1,1,16\n'
                'provider_class_flags_rows LABEL BYTE\n DWORD 1,1,1,0\n.code\n')
        records = [dict(class_file='test', class_mirror=dict(raw_access=n)) for n in (48, 49)]
        edit = self.editor(text)
        with patch.object(CT, 'checked'), patch.object(CT.CF, 'original', side_effect=[
                dict(raw_flags=48, modifiers=16), dict(raw_flags=49, modifiers=17)]):
            rows = CT.flags(edit, 1, records)
        self.assertEqual(rows, [(48, 16, 1, 0), (49, 17, 1, 0)])
        self.assertTrue(edit.plan()['text'].endswith(' DWORD 48,16,1,0\n DWORD 49,17,1,0\n.code\n'))

    def test_access_frames_reject_wrong_lookup_owner_or_gap(self):
        r = dict(type_id=2, methods=[dict(id=4, class_id=2)], contract=dict(host=dict(class_id=2)))
        before = dict(type_capacity=2, method_capacity=4)
        after = dict(type_capacity=3, method_capacity=5)
        with self.assertRaisesRegex(ValueError, 'domain'):
            CT.access(None, before, after, [r])
        r['contract']['host']['class_id'] = 1
        r['methods'][0]['id'] += 1
        with self.assertRaisesRegex(ValueError, 'domain'):
            CT.access(None, before, after, [r])


class FieldDirectories(unittest.TestCase):
    def test_reference_and_scalar_field_names(self):
        for desc, width, kind in [('I', 4, 5), ('D', 8, 8), ('[I', 8, 9)]:
            raw = dict(name='a\U00010000', descriptor=desc, access=0x1012)
            field = dict(raw, index=0, storage_bytes=width, reference=kind == 9, id=9)
            row, name = UF.field_record(field, raw, 14, 0, 37)
            self.assertEqual((row['kind'], row['name_offset'], row['name_units']), (kind, 37, 3))
            self.assertEqual(name, [97, 0xd800, 0xdc00])
            with self.assertRaises(ValueError):
                UF.field_record(dict(field, reference=kind != 9), raw, 14, 0, 37)

    def test_page_count_at_boundary(self):
        for fields, pages in ((1023, 1), (1024, 1), (1025, 2)):
            ns = dict(field_capacity=fields, pages=pages, type_capacity=20, name_units=100)
            self.assertEqual(UF.dimensions(ns)['PAGES'], pages)
            with self.assertRaises(ValueError):
                UF.dimensions(dict(ns, pages=pages+1))

    def test_captured_fields_can_cross_page_boundary(self):
        name = UF.PAGE + '0 LABEL BYTE\n'
        marker = '\n.const\nALIGN 8\nPUBLIC ' + UF.HEADER + '\n'
        old = dict(TYPES=5, FIELDS=1023, NAME_UNITS=62, PAGES=1)
        new = dict(TYPES=7, FIELDS=1025, NAME_UNITS=64, PAGES=2)
        header = UF.HEADER + ' DWORD 055464D50h,2,5,1023\n DWORD 62,1,0,12,8,64\n'
        edit = ClassCapacity.editor(name + (' QWORD 0\n' * (5 * 1023)) + marker + header)
        rows = [dict(id=i, address_map=i, class_id=5, field_index=i-1023, access=0x1012, kind=9,
                     reference=True, name_offset=i-961, name_units=1, storage_bytes=8) for i in (1023, 1024)]
        UF.extend_pool(edit, old, new, rows)
        text = edit.plan()['text']
        page = text.index(UF.PAGE + '1 LABEL BYTE')
        self.assertLess(text.index('OFFSET boom_field_map1023'), page)
        self.assertGreater(text.index('OFFSET boom_field_map1024'), page)
        self.assertIn(' DWORD 64,2,0,12,8,64', text)

    def test_field_consumers_patch_only_compares(self):
        old = dict(TYPES=4, FIELDS=8, NAME_UNITS=16, PAGES=1)
        new = dict(TYPES=5, FIELDS=9, NAME_UNITS=18, PAGES=1)
        def code(d):
            return b''.join(bytes.fromhex(op) + pack('<I', d[key]) for op, key in (
                ('81f9', 'FIELDS'), ('81fa', 'NAME_UNITS'), ('41817a08', 'TYPES'),
                ('41817a0c', 'FIELDS'), ('41817a58', 'NAME_UNITS'), ('41817a5c', 'PAGES')))
        self.assertEqual(UF.compare_code(code(old) + pack('<I', 8), old, new), code(new) + pack('<I', 8))
        for data in (code(old)[:-1], code(old) * 2):
            with self.assertRaises(ValueError):
                UF.compare_code(data, old, new)


class BatchDispatch(unittest.TestCase):
    def test_only_add_new_tables_with_explicit_symbols(self):
        before = dict(selected_dispatch_tables={'8': 'old'}, dispatch_rows_pruned=False,
                      selected_dispatch_data_sha256={'boom_batch_vtable8': 'original'})
        add = dict(selected_dispatch_tables={'9': 'new'}, selected_dispatch_data_sha256={
            'boom_batch_vtable9': 'table', 'boom_batch_vconstraints_test': 'constraint'})
        providers = {'boom_batch_vtable9': 'owner'}
        merged = BD.selection_for(before, add, providers)
        self.assertEqual(merged['selected_dispatch_tables'], {'8': 'old', '9': 'new'})
        self.assertEqual(before['selected_dispatch_tables'], {'8': 'old'})
        for current, extra, objects in ((merged, add, providers), (before, add, {}),
                                        (dict(before, dispatch_rows_pruned=True), add, providers),
                                        (before, dict(add, selected_dispatch_data_sha256={}), providers)):
            with self.assertRaises(ValueError):
                BD.selection_for(current, extra, objects)

    def test_virtual_dispatch_must_have_the_matching_slot(self):
        table = {'7': dict(id=7, interface=False, resolved_method=0)}
        model = dict(rows=[[0, 1, 2, 0x05010000, 0, 1]])
        row = dict(table_id=7, method_uid=0)
        self.assertEqual(BD.disposition(table, dict(virtual=[row]), {}, model), [])
        for added in (dict(virtual=[]), dict(interface=[row]), dict(virtual=[row, row]),
                      dict(virtual=[dict(row, method_uid=1)])):
            with self.assertRaises(ValueError):
                BD.disposition(table, added, {}, model)

    def test_ordinary_table_retained_without_method_handle(self):
        table = {'7': dict(id=7, interface=False, resolved_method=0)}
        model = dict(rows=[[0, 1, 2, 0, 0, 0]])
        result, = BD.disposition(table, dict(virtual=[]), {}, model)
        self.assertEqual(result['identity'], model['rows'][0])
        self.assertEqual(result['table_id'], 7)

    def test_only_object_members_can_skip_interface_directory(self):
        table = {'7': dict(id=7, interface=True, resolved_method=0)}
        model = dict(rows=[[0, 1, 2, 0, 0, 0]])
        objects = dict(interface=dict(object_methods=[0]))
        result, = BD.disposition(table, dict(interface=[]), objects, model)
        self.assertEqual(result['method_uid'], 0)
        objects['interface']['object_methods'].clear()
        with self.assertRaises(ValueError):
            BD.disposition(table, dict(interface=[]), objects, model)


class DispatchBinding(unittest.TestCase):
    model = dict(rows=[dict(method_uid=3, holder=7, table_id=9)], type_capacity=8, method_capacity=6,
                 source_epoch=1, namespace_token=2)

    @staticmethod
    def directory(*, table=9, holder=7, wrong_branch=False, offset=80, extra=False):
        name = 'boom_mhn_virtual_dispatch_3'
        raw = pack('<4I24xQQIII28x', 0x4456484d, 1, 64, 1, 1, 2, 8, 6, 3)
        data = [(16, 'boom_mhn_method_pool'), (24, 'boom_mhn_virtual_pool'), (32, 'midv_directory_rows'),
                (72, name), (80, 'boom_t7'), (88, 'boom_t' + str(holder))]
        code = bytearray.fromhex('4c8d05000000004c8d0d00000000e900000000')
        if wrong_branch:
            code[14] = 0xe8
        refs = [(3, 'boom_batch_vtable' + str(table)), (10, 'midv_constraints_3'), (15, 'boom_batch_virtual_invoke')]
        if extra:
            refs.append(refs[-1])
        result = E.T.Object(coff(('.text$mn', code, [(name, 0)], []),
                                 ('.rdata', raw, [(D.PREFIX['virtual'] + 'directory', 0)], [])))
        result.public[name] = (name, 0, 1, 32, 2)
        result.sections[1]['flags'] = 0x60000020
        local = {name: result.public[name], 'midv_directory_rows': ('midv_directory_rows', 64, 2, 0, 3),
                 'midv_constraints_3': ('midv_constraints_3', offset, 2, 0, 3)}

        def relocations(part):
            rows, kind, width = (refs, 4, 4) if part['id'] == 1 else (data, 1, 8)
            for pos, label in rows:
                yield pos, kind, width, local.get(label, (label, 0, 0, 0, 2))

        result.relocations = relocations
        return result

    def test_directory_matches_tail_jump_and_constraints(self):
        D.physical(self.directory(), 'virtual', self.model)

    def test_wrong_dispatch_relocations_rejected(self):
        for arg in (dict(table=8), dict(holder=8), dict(offset=72), dict(extra=True)):
            with self.subTest(arg=arg), self.assertRaises(ValueError):
                D.physical(self.directory(**arg), 'virtual', self.model)

    def test_tail_call_cannot_become_a_call(self):
        with self.assertRaises(ValueError):
            D.physical(self.directory(wrong_branch=True), 'virtual', self.model)

    def test_wrong_epoch_or_namespace_rejected(self):
        for key in ('source_epoch', 'namespace_token', 'method_capacity', 'type_capacity'):
            with self.assertRaises(ValueError):
                D.physical(self.directory(), 'virtual', dict(self.model, **{key: 99}))

    def test_reused_holder_does_not_add_an_import(self):
        new = dict(rows=self.model['rows'] + [dict(method_uid=4, holder=7, table_id=22)])
        self.assertEqual(D.delta('interface', self.model, new),
                         dict(exports=['boom_mhn_interface_dispatch_4'], imports=['boom_batch_vtable22']))

    def test_lost_dispatch_binding_rejected(self):
        with self.assertRaises(ValueError):
            D.delta('virtual', self.model, dict(rows=[]))

    def test_partial_extension_must_be_contiguous(self):
        steps = dict(first=1, second=2, third=3)
        self.assertEqual(E.prefix(steps, dict(second=0, first=0)), dict(first=1, second=2))
        for invalid in ({}, dict(second=0), dict(first=0, third=0), steps):
            with self.assertRaises(ValueError):
                E.prefix(steps, invalid)

    def test_undeclared_extension_symbols_rejected(self):
        ctx = E.Context.__new__(E.Context)
        ctx.owner = lambda role: dict(object='old')
        ctx.streamed = lambda *a, **kw: dict(add_exports=['entry'], add_imports=['ref'], removed_imports=[])
        ctx.folder, ctx.assembler, ctx.reserve = 'dst', 'as', 1
        for allowed in ({}, dict(exports=['entry']), dict(imports=['ref'])):
            with self.assertRaises(ValueError):
                ctx.pair('role', b'code', **allowed)


class LoadingEpoch(unittest.TestCase):
    def test_hidden_registry_places_complete_batch_before_names(self):
        rows = pack('<8I', 0xffffffff, 9, 4, 0, 0xffffffff, 7, 4, 0)
        original = b'types\n' + L.BOUNDARY + b'names\n'
        with patch.dict(L.COFF.HEADERS, {L.REGISTRY: ()}):
            result = L.project(L.REGISTRY, original, old_epoch=1, epoch=2, old_types=bytes(32),
                               types=bytes(32) + rows, manifests=[])
        self.assertEqual(result, b'types\n DWORD 4294967295,9,4,0\n DWORD 4294967295,7,4,0\n'
                         + L.BOUNDARY + b'names\n')

    def test_hidden_registry_rejects_partial_or_changed_prefix(self):
        with patch.dict(L.COFF.HEADERS, {L.REGISTRY: ()}):
            for types in (bytes(16), bytes(33), b'x' + bytes(31)):
                with self.assertRaises(ValueError):
                    L.project(L.REGISTRY, L.BOUNDARY, old_epoch=1, epoch=2, old_types=bytes(16),
                              types=types, manifests=[])

    def test_loading_identity_only_omits_per_launch_path(self):
        def record(path, content, host):
            return dict(type_id=5, contract=dict(host=host), class_file=dict(path=path, digest=content))
        with patch.object(BL, 'checked') as check:
            first = BL.identity([record('a', 'bytes', 4)])
            self.assertEqual(first, BL.identity([record('b', 'bytes', 4)]))
            self.assertNotEqual(first, BL.identity([record('a', 'other', 4)]))
            self.assertNotEqual(first, BL.identity([record('a', 'bytes', 2)]))
            self.assertEqual(check.call_count, 4)

    def test_hex_and_decimal_capacity_are_position_bound(self):
        raw = (b'pool DWORD 99,1,3,3\n QWORD OFFSET data,00000000000000011h\n'
               b' DWORD 3,20\npayload DWORD 3,17\n')
        actual = L.replace_fields(raw, 'pool', {12: (4, 3, 4), 24: (8, 17, 26), 32: (4, 3, 4)})
        self.assertEqual(actual, b'pool DWORD 99,1,3,4\n QWORD OFFSET data,0000000000000001Ah\n'
                         b' DWORD 4,20\npayload DWORD 3,17\n')

    def test_misaligned_missing_or_wrong_generation_rejected(self):
        raw = b'pool DWORD 99,1,3,3\n QWORD 7\n'
        for fields in ({12: (4, 4, 5)}, {16: (4, 7, 8)}, {18: (8, 7, 8)}):
            with self.assertRaises(ValueError):
                L.replace_fields(raw, 'pool', fields)

    def test_ambiguous_or_missing_header_rejected(self):
        raw = b'pool DWORD 99,1,3,3\n'
        for source in (raw * 2, b''):
            with self.assertRaises(ValueError):
                L.replace_fields(source, 'pool', {12: (4, 3, 4)})

    def test_exact_hidden_class_mirror(self):
        actual = L.mirror(pack('<Q8IQ', 0, 0xffffffff, 1, 2, 3, 2, 48, 65, 0, 0))
        self.assertEqual(actual, dict(present=True, component=None, superclass=1, loader=2, module=3,
                                      flags=2, raw_access=48, major=65))

    def test_relocated_or_nonempty_reserved_mirror_rejected(self):
        for offset in (0, 36, 40):
            data = bytearray(48)
            data[offset] = 1
            with self.assertRaises(ValueError):
                L.mirror(data)

    def test_loading_generation_must_cover_every_input(self):
        ctx = SimpleNamespace(build=dict(EXE='old.exe'), previous=dict(objects=[dict(path='p'), dict(path='q')]),
                              units={'r': dict(previous=dict(path='p'), object=dict(path='x'))})
        args, result = dict(old_epoch=1, epoch=2), dict(r=dict(guards=2))
        with patch.object(L, 'occurrences', side_effect=[(2, 0), (0, 2), (0, 0)]):
            L.scope(ctx, args, result)
        for bad in ((1, 0), (0, 1)):
            with patch.object(L, 'occurrences', side_effect=[(2, 0), (0, 2), bad]), self.assertRaises(ValueError):
                L.scope(ctx, args, result)


class SignatureExtension(unittest.TestCase):
    def test_signature_pool_appends_all_references(self):
        raw = (b'boom_mhn_basic_signature_pool DWORD 043505342h,1,128,2\n QWORD 11,22,OFFSET sorts\n'
               b' DWORD 2,255\nboom_mhn_basic_signature_type_sorts LABEL BYTE\n BYTE 1,1\nEND\n')
        result = S.pool_source('BSPC', raw, b'\1\1', b'\1' * 5)
        self.assertTrue(result.endswith(b' BYTE 1,1\n' + b' BYTE 1\n' * 3 + b'END\n'))
        for bad in (b'\1\1', b'\1\1\1\2', b'\0\1\1'):
            with self.assertRaises(ValueError):
                S.pool_source('BSPC', raw, b'\1\1', bad)

    def test_type_extension_rejects_gaps_arrays_or_named_references(self):
        first = dict(type_id=2, class_mirror=dict(flags=2, component=None))
        for cid, flags, component in ((4, 2, None), (3, 2, 1), (3, 0, None)):
            last = dict(type_id=cid, class_mirror=dict(flags=flags, component=component))
            ctx = SimpleNamespace(old=dict(type_capacity=2), new=dict(type_capacity=4, new_normal_additions=[first, last]))
            with self.assertRaisesRegex(ValueError, 'hidden references'):
                S.extend_types(ctx, {}, b'\1\1')

    def test_invoke_site_keeps_full_abi2_request(self):
        site = dict(normalization_symbol='key', type_capacity=99, full_parameter_type_IDs=[1, 3], full_return_type_ID=4)
        raw = b'BSGN' + bytes(44) + pack('<I', 111) + bytes(12)
        data = b'key LABEL BYTE\n BYTE ' + b','.join(str(x).encode() for x in raw) + b'\n'
        current = BS.next_site(site, data)
        self.assertEqual(current, dict(site, type_capacity=111, canonical_BSGN_hex=raw.hex(),
                                       canonical_BSGN_SHA256=sha256(raw).hexdigest()))
        self.assertEqual(site['type_capacity'], 99)

    def test_pool_sort_only_appends_a_reference(self):
        raw = (b'boom_mhn_basic_signature_pool DWORD 043505342h,1,128,2\n QWORD 11,22,OFFSET sorts\n'
               b' DWORD 2,255\nboom_mhn_basic_signature_type_sorts LABEL BYTE\n BYTE 1,1\nEND\n')
        actual = S.pool_source('BSPC', raw, b'\1\1', b'\1\1\1')
        self.assertEqual(actual, raw.replace(b'128,2', b'128,3').replace(b'2,255', b'3,255')
                         .replace(b'END\n', b' BYTE 1\nEND\n'))
        with self.assertRaises(ValueError):
            S.pool_source('BSPC', raw, b'\1\1', b'\1\1\2')

    def test_template_requires_same_hidden_class_file(self):
        row = dict(template_index=0, class_id=4, type_id=4, class_file='f')
        ns = dict(templates=[dict(index=0, class_file='f')], all_slots=[row])
        self.assertEqual(S.template_symbols(ns, S.TEMPLATE + '0'), ['boom_class4'])
        for bad in (dict(type_id=7), dict(class_file='g'), dict(template_index=1)):
            with self.assertRaises(ValueError):
                S.template_symbols(dict(ns, all_slots=[dict(row, **bad)]), S.TEMPLATE + '0')

    def test_native_inputs_rejected_before_call(self):
        def unreachable(*args):
            self.fail('invalid request reached signature generator')
        for request in [(1, 6, [], 1), (2, 1, [], 1), (1, 2, [2], 1), (2, 6, [], 0), (2, 6, [], -1)]:
            with self.assertRaises(ValueError):
                S.NATIVE.packet(unreachable, dict(type_capacity=2), b'\0\1', *request)

    @staticmethod
    def native(mode):
        C = S.NATIVE.C
        def call(pool, query, output, size):
            data = bytearray(64)
            pack_into('<4I', data, 0, 0x4e475342, 2, 64, 64)
            pack_into('<I', data, 48, 2 if mode == 'wrong' else 1)
            C.memmove(output, bytes(data), 64)
            if mode == 'input':
                C.memset(query, 0, 1)
            if mode == 'overflow':
                C.memset(output + size, 0, 1)
            if mode == 'tail':
                C.memset(output + 64, 0, 1)
            return int(mode == 'failed')
        model = dict(type_capacity=1, source_epoch=7, namespace_token=8,
                     canonical_type_ids=dict.fromkeys(('Object', 'MemberName', 'NativeEntryPoint', *'ZBCSIJFDV'), 0))
        return S.NATIVE.packet(call, model, b'\1', 2, 6, [], 0)

    def test_native_return_buffer(self):
        self.assertEqual(len(self.native('ok')), 64)

    def test_wrong_capacity_status_and_overwritten_input_rejected(self):
        for mode in ('wrong', 'input', 'overflow', 'tail', 'failed'):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.native(mode)


class OrdinaryImage(unittest.TestCase):
    def setUp(self):
        self.frames = dict(role=OI.N.P.ROM)
        self.virtual = dict(role=OI.N.D.ROLES['virtual'])
        self.dirs = dict(dispatch=dict(virtual=dict(added=[7]), interface=dict(added=[])),
                         units=[self.frames, self.virtual])

    def test_directory_roles_match_the_dispatch_growth(self):
        self.assertEqual(OI.roles(self.dirs), [self.frames['role'], self.virtual['role']])
        self.dirs['dispatch']['virtual']['added'] = []
        self.dirs['units'].pop()
        self.assertEqual(OI.roles(self.dirs), [self.frames['role']])

    def test_reject_any_missing_duplicate_or_foreign_unit(self):
        for units in ([self.frames], [self.frames, self.virtual, self.virtual], [self.virtual],
                      [self.frames, dict(role='other')]):
            with self.assertRaisesRegex(ValueError, 'Incomplete ordinary directory'):
                OI.roles(dict(self.dirs, units=units))

    def test_does_not_write_outputs_with_insufficient_disk_space(self):
        with patch.object(OI, 'read', return_value={}), \
                patch.object(OI, 'records', return_value=({}, {}, {}, dict(guards='guards'))), \
                patch.object(OI.RL, 'required_space', return_value=800), \
                patch.object(OI.shutil, 'disk_usage', return_value=SimpleNamespace(free=799)), \
                patch.object(OI, 'compose') as compose:
            result = OI.prepare('candidate', 'feedback', Path('entry/image'), 400)
            self.assertEqual(result, dict(deferred='disk_space', required_bytes=800, free_bytes=799))
            compose.assert_not_called()

    def test_retained_diagnostic_requires_the_original_physical_owner(self):
        owner = dict(object='bank')
        self.assertEqual(DI.surviving(dict(objects=['bank']), owner, 'text', []), (owner, 'text'))
        with self.assertRaisesRegex(ValueError, 'Missing installed diagnostic'):
            DI.surviving(dict(objects=['other']), owner, 'text', [])


class OrdinaryDirectories(unittest.TestCase):
    def setUp(self):
        self.methods = {2: dict(Class=4, Code_SHA256='a'), 7: dict(Class=4, Code_SHA256='b')}
        self.frames = [dict(uid=2, class_id=4, code_sha256='a'), dict(uid=7, class_id=4, code_sha256='b')]

    def test_trace_labels_bind_to_the_complete_method_set(self):
        self.assertEqual(OD.frame_labels(self.frames, self.methods), ['boom_trace_method2', 'boom_trace_method7'])
        for rows in ([], self.frames[:1], list(reversed(self.frames)), self.frames * 2):
            with self.assertRaisesRegex(ValueError, 'Original trace'):
                OD.frame_labels(rows, self.methods)

    def test_wrong_class_and_changed_code_are_rejected(self):
        for changed in (dict(class_id=5), dict(code_sha256='a')):
            with self.assertRaisesRegex(ValueError, 'method identity'):
                OD.frame_labels([self.frames[0], dict(self.frames[1], **changed)], self.methods)

    def test_installed_directory_requires_the_exact_predecessor_and_slot(self):
        ctx = SimpleNamespace(owner=lambda role: dict(object='before'), build=dict(objects=['before', 'retained']),
                              assembler='ml')
        unit = dict(role='frames', object='now', previous='before')
        runtime = dict(units=[unit])
        with patch.object(OD.I, 'verify_pair') as check:
            self.assertIs(OD.installed(ctx, dict(objects=['now', 'retained']), runtime, 'frames'), unit)
            check.assert_called_once_with(unit, 'ml')
            for slots in (['retained', 'now'], ['now', 'before'], ['now', 'now'], ['unrelated', 'retained']):
                with self.assertRaisesRegex(ValueError, 'runtime slot'):
                    OD.installed(ctx, dict(objects=slots), runtime, 'frames')

    def test_no_partial_runtime_on_deferred_assembly(self):
        ctx = SimpleNamespace(assembler='ml', reserve=1, folder=Path('work'))
        with patch.object(OD.O.C, 'streamed', return_value=dict(deferred='disk_space')), \
                patch.object(OD.E, 'physical_symbols') as symbols:
            with self.assertRaises(OD.X.Deferred):
                OD.pair(ctx, dict(role=OD.P.ROM, object='old'), b'assembly')
            symbols.assert_not_called()


class OrdinaryTargets(unittest.TestCase):
    def setUp(self):
        self.pending = dict(UID=1, old_row=[1, 10, 1, 2, None, 'boom_m1'], new_row=[1, 10, 1, 1, 'boom_m1', None])
        self.gap = dict(UID=2, old_row=[2, 10, 1, 0, None, None], new_row=[2, 10, 1, 1, 'boom_m2', None])
        self.step = dict(promoted=[self.pending, self.gap])
        self.plan = dict(original_methods=[1, 2], pack=dict(object='pack'),
                         symbol_owners={'boom_m1': 'pack', 'boom_m2': 'pack'})

    def test_only_gaps_add_an_import(self):
        self.assertEqual(OR.imports(self.step, self.plan), ['boom_m2'])

    def test_rejects_another_owner_or_different_target(self):
        self.plan['symbol_owners']['boom_m1'] = 'foreign'
        with self.assertRaisesRegex(ValueError, 'Wrong ordinary call target'):
            OR.imports(self.step, self.plan)
        self.plan['symbol_owners']['boom_m1'] = 'pack'
        self.gap['new_row'][4] = 'boom_m1'
        with self.assertRaisesRegex(ValueError, 'Wrong ordinary call target'):
            OR.imports(self.step, self.plan)

    def test_missing_repeated_or_reordered_promotion(self):
        for rows in ([], [self.pending], [self.gap, self.pending], [self.pending] * 2):
            with self.assertRaisesRegex(ValueError, 'Incomplete ordinary promotions'):
                OR.imports(dict(promoted=rows), self.plan)

    def test_installed_target_table_keeps_its_slot(self):
        role = OR.P.DIRECTORY
        old = dict(object='old', complete_COFF_equal=True)
        current = dict(role=role, previous='old', object='current')
        ctx = SimpleNamespace(installed={role: old}, build=dict(objects=['old', 'next']), assembler='asm',
                              previous=dict(objects=['current', 'next']), members=dict(units=[current]))
        with patch.object(OR.I, 'verify_pair') as verify:
            self.assertEqual(OR.owner(dict(objects=['current', 'next']), ctx), (old, current))
            self.assertEqual(verify.call_count, 2)
            for objects in (['next', 'current'], ['old', 'current'], ['current', 'current']):
                with self.assertRaisesRegex(ValueError, 'Wrong installed target slot'):
                    OR.owner(dict(objects=objects), ctx)


class DirectConstructors(unittest.TestCase):
    def setUp(self):
        owner = dict(name='p/Item', method_ids=[41], origin=dict(sha256='class'))
        self.member = dict(owner='p/Item', name='<init>', descriptor='()V', interface=False)
        raw = SimpleNamespace(symbol=lambda cp: {'Method': self.member} if cp == 7 else {})
        self.sources = SimpleNamespace(classes=[{}, owner], raw=lambda cls: raw, archive_scope=nullcontext)
        self.caller = dict(UID=5, Class=0, name='create', Code_hex='2ab70007b1', emitted_PCs=[0, 1, 4])
        self.target = dict(UID=41, Class=1, declared_slot=0, name='<init>', descriptor='()V',
                           access=0, Class_SHA256='class')
        self.units = [dict(UID=5, imports=['boom_m41'], assembly='caller'), dict(UID=41, imports=[])]
        self.source = 'boom_m5_body_L1:\n    call boom_m41\n'
        self.sites = [dict(UID=41, calls=[dict(caller=5, PC=1, constant=7)])]

    def check(self, labels=(), *, pending=()):
        data = SimpleNamespace(read_text=lambda encoding: self.source)
        with patch.object(DI.P, 'checked', return_value=data):
            return DI.P.direct_constructors(self.sources, {5: self.caller, 41: self.target}, self.units, labels, pending=pending)

    def test_same_pack_constructor_has_a_direct_original_call(self):
        self.assertEqual(self.check(['boom_m5']), self.sites)
        self.caller.update(Code_hex='2ab700072ab70007b1', emitted_PCs=[0, 1, 4, 5, 8])
        self.source += self.source.replace('_L1:', '_L5:')
        self.sites[0]['calls'].append(dict(caller=5, PC=5, constant=7))
        self.assertEqual(self.check(), self.sites)

    def test_unreferenced_or_pending_constructor_and_class_initializer_are_deferred(self):
        self.assertIsNone(self.check(['boom_m41']))
        self.units[0]['imports'] = []
        self.assertIsNone(self.check())
        self.target['name'] = '<clinit>'
        self.assertIsNone(self.check())

    def test_constructor_stop_is_eligible_only_for_explicit_retirement(self):
        name = 'boom_m41'
        self.assertEqual(self.check([name, 'boom_m5'], pending=[name]), self.sites)
        for pending in ([name, name], ['boom_m5'], ['boom_m88']):
            with self.assertRaisesRegex(ValueError, 'pending constructor targets'):
                self.check([name, 'boom_m5'], pending=pending)

    def test_constructor_replay_keeps_the_unrelated_rows(self):
        first, last = dict(symbol='boom_m41'), dict(symbol='boom_m59')
        model = dict(rows=[first, last], ABI=1)
        old = dict(role=DI.P.CTOR, object='base', projected_sha256=sha256(b'old').hexdigest())
        edits = dict(retired=[first])
        current = dict(role=DI.P.CTOR, object='now', previous='base', changes=edits, removed_exports=['boom_m41'],
                       projected_sha256=sha256(b'new').hexdigest())
        self.assertEqual(DI.P.remaining_constructors('old', model, old, old), ('old', model))
        with patch.object(DI.P.B.BANKS.CTOR, 'retire', return_value=('new', edits)) as project, \
                patch.object(DI.P.B.BANKS.CTOR, 'restore', return_value='old') as inverse:
            self.assertEqual(DI.P.remaining_constructors('old', model, old, current),
                             ('new', dict(model, rows=[last])))
            project.assert_called_once_with('old', model, ['boom_m41'])
            inverse.assert_called_once_with('new', edits)
            for change in (dict(previous='other'), dict(changes={}), dict(projected_sha256='changed'),
                           dict(removed_exports=['boom_m41'] * 2), dict(removed_exports=['boom_m90'])):
                with self.assertRaisesRegex(ValueError, 'constructor'):
                    DI.P.remaining_constructors('old', model, old, dict(current, **change))
            inverse.return_value = 'changed'
            with self.assertRaisesRegex(ValueError, 'constructor removals'):
                DI.P.remaining_constructors('old', model, old, current)
        self.assertEqual(model['rows'], [first, last])

    def test_wrong_constructor_identity_is_rejected(self):
        for change in (dict(name='run'), dict(descriptor='(I)V'), dict(owner='q/Item'), dict(interface=True)):
            with patch.dict(self.member, change), self.assertRaisesRegex(ValueError, 'original constructor call'):
                self.check()
        for change in (dict(access=8), dict(access=0x100), dict(access=0x400), dict(descriptor='()I')):
            with patch.dict(self.target, change), self.assertRaisesRegex(ValueError, 'instance constructor'):
                self.check()

    def test_wrong_opcode_or_missing_call_cannot_bind_a_constructor(self):
        with patch.dict(self.caller, Code_hex='2ab60007b1'), self.assertRaisesRegex(ValueError, 'invokespecial'):
            self.check()
        text = self.source
        for self.source in (text.replace('_L1:', '_L0:'), text + text, '    call boom_m41\n'):
            with self.assertRaisesRegex(ValueError, 'invokespecial'):
                self.check()
        self.source = text.replace('call boom_m41', 'call boom_m410')
        with self.assertRaisesRegex(ValueError, 'Missing direct constructor call'):
            self.check()

    def test_only_ordinary_methods_receive_call_target_rows(self):
        plan = dict(original_methods=[5, 41], direct_constructors=self.sites,
                    pack=dict(object='pack', resolved_imports=['boom_m41']),
                    symbol_owners=dict.fromkeys(('boom_m5', 'boom_m41', 'boom_m41_body'), 'pack'))
        row = dict(UID=5, old_row=[5, 0, 1, 0, None, None], new_row=[5, 0, 1, 1, 'boom_m5', None])
        step = dict(promoted=[row])
        self.assertEqual(OR.imports(step, plan), ['boom_m5'])
        for rows in ([row, dict(UID=41)], [dict(UID=41)], []):
            with self.assertRaisesRegex(ValueError, 'Incomplete ordinary promotions'):
                OR.imports(dict(promoted=rows), plan)
        for change in (dict(symbol_owners=dict(plan['symbol_owners'], boom_m41_body='foreign')),
                       dict(pack=dict(plan['pack'], resolved_imports=[])),
                       dict(direct_constructors=[dict(UID=41, calls=[])])):
            with self.assertRaisesRegex(ValueError, 'direct constructor binding'):
                OR.imports(step, dict(plan, **change))


class OrdinarySymbols(unittest.TestCase):
    def setUp(self):
        self.methods = [dict(UID=34), dict(UID=49)]
        self.units = [dict(UID=m['UID'], complete_COFF_equal=True) for m in self.methods]
        self.closure = dict(retire=['boom_m34'], absent_imports=[], diagnostic_imports=[], all_imports_resolved=True)
        self.dispatch = dict(status='dispatch_paired', closure=self.closure, deferred_calls=[], receiver_pruning=False,
                             selection='audit', units=[dict(role='calls')], **DI.B.FLAGS)
        self.extra = dict(required_initializers=[], required_class_states=[], **DI.B.FLAGS)

    def check(self):
        return DI.P.ordinary_batch(self.dispatch, self.extra, self.methods, self.units)

    def test_dispatch_can_be_absent_if_not_needed(self):
        self.assertEqual(set(self.check()), {34, 49})
        self.dispatch = dict(self.dispatch, status='no_dispatch', units=[])
        self.assertEqual(set(self.check()), {34, 49})

    def test_method_pack_requires_exact_pairs(self):
        for key, value in [('complete_COFF_equal', False), ('UID', 34), ('UID', 51)]:
            self.units[1] = dict(UID=49, complete_COFF_equal=True)
            self.units[1][key] = value
            with self.assertRaisesRegex(ValueError, 'Incomplete ordinary method batch'):
                self.check()

    def test_no_missing_imports_or_unrelated_retirements(self):
        for field, value in [('retire', ['boom_m10']), ('retire', ['boom_m34'] * 2),
                             ('absent_imports', ['absent']), ('diagnostic_imports', ['stub'])]:
            self.dispatch['closure'] = dict(self.closure, **{field: value})
            with self.assertRaisesRegex(ValueError, 'Unresolved ordinary dependencies'):
                self.check()

    def test_rejects_pruning_and_unpaired_dispatch(self):
        for change in [dict(receiver_pruning=True), dict(status='no_dispatch'), dict(units=[]), dict(selection=None)]:
            with self.assertRaises(ValueError):
                DI.P.ordinary_batch(dict(self.dispatch, **change), self.extra, self.methods, self.units)

    def test_no_callback_or_class_work_in_ordinary_plan(self):
        for source, field in [(self.extra, 'required_initializers'), (self.extra, 'required_class_states'),
                              (self.dispatch, 'deferred_calls')]:
            source[field] = ['missing']
            with self.assertRaisesRegex(ValueError, 'Unresolved ordinary dependencies'):
                self.check()
            source[field] = []


class InstalledBanks(unittest.TestCase):
    def setUp(self):
        self.prior = {'ordinary': dict(object='old'), 'constructor': dict(object='other')}
        self.change = dict(role='ordinary', previous='old', object='new', complete_COFF_equal=True)
        self.build = dict(objects=['new', 'other'])

    def test_retained_constructor_and_replaced_method_bank(self):
        owners = DI.current_banks(self.build, self.prior, [self.change])
        self.assertEqual(owners, dict(ordinary=self.change, constructor=self.prior['constructor']))
        self.assertEqual(self.prior['ordinary']['object'], 'old')

    def test_repeated_foreign_or_detached_bank(self):
        for changes in ([self.change] * 2, [dict(self.change, role='unknown')],
                        [dict(self.change, previous='foreign')], [dict(self.change, complete_COFF_equal=False)]):
            with self.assertRaises(ValueError):
                DI.current_banks(self.build, self.prior, changes)

    def test_require_one_physical_owner_and_no_predecessor(self):
        for objects in (['other'], ['old', 'new', 'other'], ['new', 'other', 'other']):
            with self.assertRaises(ValueError):
                DI.current_banks(dict(objects=objects), self.prior, [self.change])


class DemandImage(unittest.TestCase):
    def test_continuous_chain_retains_original_slot_and_forwards_symbols(self):
        old = dict(path='old')
        intermediate = dict(path='intermediate')
        final = dict(path='final')
        current = {'dispatch': dict(object=intermediate, previous=old)}
        unit = dict(role='dispatch', previous=intermediate, object=final)
        owners = dict(method=intermediate)
        with patch.object(DI, 'checked', side_effect=lambda x: x), patch.object(
                DI.B.COFF, 'link_symbols', return_value=({'method', 'rows'}, {'helper'})):
            DI.combine(current, unit, ['rows'], owners)
        self.assertEqual(owners, dict(method=final, rows=final))
        self.assertEqual(current['dispatch']['previous'], old)
        self.assertEqual(current['dispatch']['imports'], {'helper'})

    def test_changed_role_cannot_skip_an_intermediate(self):
        current = {'dispatch': dict(object='mid', previous='old')}
        unit = dict(role='dispatch', previous='old', object='end')
        with self.assertRaisesRegex(ValueError, 'Disjoint'):
            DI.combine(current, unit, [], {})

    def test_no_retired_or_foreign_symbol_owner(self):
        unit = dict(role='dispatch', previous='mid', object='end')
        with patch.object(DI, 'checked'), patch.object(DI.B.COFF, 'link_symbols', return_value=({'row'}, set())):
            for owners in (dict(missing='mid'), dict(row='other')):
                with self.assertRaisesRegex(ValueError, 'symbol owner'):
                    DI.combine({}, unit, ['row'], owners)

    def test_only_rebuilt_constant_object_can_use_exact_bytes(self):
        unit = dict(role=DI.K.K.ROM, complete_byte_stream_digest_equal=True,
                    object=dict(digest='hash'), object_digest='hash')
        DI.verify_pair(unit, None)
        for bad in (dict(unit, role='other'), dict(unit, object_digest='other')):
            with self.assertRaises(ValueError):
                DI.verify_pair(bad, None)


class CallbackLink(unittest.TestCase):
    def setUp(self):
        self.a, self.b, self.c, self.end = [dict(path=k) for k in ('old', 'new', 'extra', 'stack-helper')]
        self.build = dict(objects=[self.a, self.end], guard_plan='first')
        self.plan = dict(verified=True, objects=[self.b, self.c, self.end])
        self.units = [dict(object=o, complete_COFF_equal=True) for o in (self.b, self.c)]

    def test_new_input_precedes_final_helper(self):
        plan = RL.physical_plan(self.build, self.plan, list(reversed(self.units)))
        self.assertEqual(plan['previous_plan'], 'first')
        self.assertEqual([r['previous'] for r in plan['protected_units']], [self.a, None])

    def test_incomplete_link_or_duplicate_rejected(self):
        for changed in (self.units[:1], self.units * 2, self.units + [dict(object=self.a)],
                        [dict(self.units[0], complete_COFF_equal=False), self.units[1]]):
            with self.assertRaises(ValueError):
                RL.physical_plan(self.build, self.plan, changed)

    def test_replaced_helper_and_wrong_predecessor_rejected(self):
        with self.assertRaises(ValueError):
            RL.physical_plan(self.build, dict(self.plan, objects=[self.b, self.end, self.c]), self.units)
        with self.assertRaises(ValueError):
            RL.physical_plan(self.build, self.plan, [dict(self.units[0], previous=self.c), self.units[1]])


class HeapLinkInputs(unittest.TestCase):
    old = dict(path='old.obj')
    lib = dict(path='test.lib')
    lines = ['/DLL', '/OUT:"orig.dll"', '/MAP:"orig.map"', '/EXPORT:boom_heap_create', '"old.obj"', '"test.lib"']

    def render(self, lines):
        return HP.response(lines, Path('isolated'), dict(path='next.obj'), [self.old], self.old, [self.lib])

    def test_only_the_heap_is_rebound(self):
        result = self.render(self.lines)
        self.assertIn('/EXPORT:boom_heap_create\n"next.obj"\n"test.lib"\n', result)
        self.assertNotIn('orig.', result)
        self.assertIn(str(Path('isolated') / 'boom-runtime.dll'), result)

    def test_unexpected_link_arguments_rejected(self):
        for line in ('"extra.lib"', '/OUT:"other"', '/ENTRY:new', '/EXPORT:valid,@12', '@another.rsp'):
            with self.subTest(line=line), self.assertRaises(ValueError):
                self.render([*self.lines, line])

    def test_missing_or_reordered_heap_inputs_rejected(self):
        for lines in (self.lines[:-1], self.lines[:-2] + self.lines[-2:][::-1], self.lines[2:]):
            with self.assertRaises(ValueError):
                self.render(lines)
