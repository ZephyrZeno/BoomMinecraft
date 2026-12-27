"""Independent linked x64 fixture for reference array producers and indexed reads."""
from struct import pack, pack_into
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from linked_consumer_bridge import bridge, emit_callback_exit
from original_array_int_function import array_factory, batch, object_mapper, ARRAY, BINDINGS, ELEMENT


class Image:
    base = 0x140000000

    def __init__(self, *, bounded=False, factory=False, fallback=False, references=0):
        self.references = references
        self.count = 0 if factory else 3 if fallback else 2 if bounded else 1
        self.record = (array_factory() if factory else batch(bounded=bounded, fallback=fallback))[0][0]
        self.factory = dict(edges=[])
        self.frames, self.offsets = [], {}
        self.symbols = dict(boom_layout20=400, boom_batch_field_record10=500,
                            boom_class_ensure32=0x1000, boom_class4=0x7000,
                            boom_m7=0x800, boom_m13=0x900, boom_m40=0x1100,
                            boom_trace_pool=0x7100, boom_trace_leave=0x1800)
        self.blocks = {400: bytearray(pack('<IIQII', 0x4f424a43, 2, 8, 1, 1)),
                       500: bytearray(pack('<6IQ', 0x464d4150, 1, 1, 8, 1, 0, self.base + 800)),
                       800: bytearray(pack('<II', 20, 0))}
        if factory:
            self.blocks = {400: bytearray(pack('<IIQII', 0x4f424a43, 2, 0, 0, 0))}
        if bounded:
            self.symbols['boom_batch_field_record11'] = 600
            self.blocks[400] = bytearray(pack('<IIQII', 0x4f424a43, 2, 12, 1, 2))
            self.blocks[600] = bytearray(pack('<6IQ', 0x464d4150, 1, 1, 4, 0, 0, self.base + 808))
            self.blocks[808] = bytearray(pack('<II', 20, 8))
        if fallback:
            self.blocks[400] = bytearray(pack('<IIQII', 0x4f424a43, 2, 20, 2, 3))
            for i, (width, ref, offset) in enumerate([(4, 0, 16), (8, 1, 0), (8, 1, 8)]):
                slot, row = 500 + 100 * i, 800 + 8 * i
                self.symbols[f'boom_batch_field_record{10 + i}'] = slot
                self.blocks[slot] = bytearray(pack('<6IQ', 0x464d4150, 1, 1, width, ref, 0, self.base + row))
                self.blocks[row] = bytearray(pack('<II', 20, offset))
        if references:
            self.count = references
            self.record = object_mapper([ELEMENT] * references)[0][0]
            self.blocks = {400: bytearray(pack('<IIQII', 0x4f424a43, 2, 8 * references, references, references))}
            for i in range(references):
                slot, row = 0x8000 + 32 * i, 0x8400 + 8 * i
                self.symbols[f'boom_batch_field_record{10 + i}'] = slot
                self.blocks[slot] = bytearray(pack('<6IQ', 0x464d4150, 1, 1, 8, 1, 0, self.base + row))
                self.blocks[row] = bytearray(pack('<II', 20, 8 * i))
        for mid, target in [(40, 7), (41, 40), (42, 13)]:
            self.frame(mid, target)

    def frame(self, mid, target):
        start = self.symbols[f'boom_m{mid}_body'] = 0x2000 + 0x400 * (mid - 40)
        code = self.blocks[start] = bytearray()
        branches = []

        def emit(text, label=None):
            if label:
                self.offsets[mid, label] = len(code)
            code.extend(bytes.fromhex(text))

        def pc(n):
            emit('c7842418010000' + pack('<I', n).hex(), 'pc' + str(n))
            emit('c74304' + pack('<I', n).hex() + 'c74308' + pack('<I', mid).hex())

        def ref(op, name):
            emit(op)
            code.extend(pack('<i', self.symbols[name] - start - len(code) - 4))

        def status():
            for check in ('833b00', '48837b1000', '833b00'):
                # Three field stores put constructor cleanup beyond short JNE range.
                wide = mid == 40 and self.count >= 3
                emit(check + ('0f85' if wide else '75'))
                branches.append((len(code), 4 if wide else 1))
                emit('00000000' if wide else '00')

        if mid == 40:
            pc(1)
            emit('4c89742440')
        elif mid == 41:
            emit('4c8bf0 4889442440')
            if self.references:
                for i in range(self.count):
                    load = '498b0424' if i == 0 else f'498b4424{i * 8:02x}'
                    emit(load + f'48894424{72 + 8 * i:02x}', f'copy{i}')
            elif self.count:
                emit('498b0424 4889442448', 'capture')
            if not self.references and self.count >= 2:
                emit('498b442408 4889442450', 'bound')
            if not self.references and self.count == 3:
                emit('498b442410 4889442458', 'fallback')
            pc(4 + 2 * self.count)
        else:
            if self.references:
                for i in range(self.count):
                    pc(1 + 4 * i)
                    load = '498b06' if i == 0 else f'498b46{i * 8:02x}'
                    emit(load + f'48894424{64 + 8 * i:02x}', f'load{i}')
            elif self.count == 3:
                pc(1)
                emit('418b4610 4889442440', 'bound')
                pc(5)
                emit('498b06 4889442448', 'load')
                pc(9)
                emit('498b4608 4889442450', 'fallback')
            elif self.count:
                pc(1)
                emit('498b06 4889442440', 'load')
            if not self.references and self.count == 2:
                pc(5)
                emit('418b4608 4889442448', 'bound')
            pc(4 * self.count)
            emit(f'418b442408 8bc0 48894424{64 + 8 * self.count:02x}', 'index')
            pc(2 + 4 * self.count)
            ref('488d0d', 'boom_class4')
            emit('488bd3')
            ref('e8', 'boom_class_ensure32')
            status()
        emit('488bcb 488d542440')
        self.factory['edges'].append(dict(caller=mid, callee=target, call_RVA=start + len(code),
                                          target_RVA=self.symbols[f'boom_m{target}']))
        ref('e8', f'boom_m{target}')
        status()
        if mid == 40:
            if self.references:
                for i in range(self.count):
                    emit(f'498b4424{8 + 8 * i:02x}')
                    pc(7 + 6 * i)
                    emit('498906' if i == 0 else f'498946{i * 8:02x}', f'store{i}')
            elif self.count == 3:
                emit('498b442408')
                pc(7)
                emit('8bc0 41894610', 'bound')
                emit('498b442410')
                pc(13)
                emit('498906', 'store')
                emit('498b442418')
                pc(19)
                emit('49894608', 'fallback')
            elif self.count:
                emit('498b442408')
                pc(7)
                emit('498906', 'store')
            if not self.references and self.count == 2:
                emit('498b442410')
                pc(13)
                emit('8bc0 41894608', 'bound')
            pc(4 + 6 * self.count)
        else:
            emit('4c89b42440010000' if mid == 41 else '4889842440010000', 'save')
            pc(7 + self.count * 2 if mid == 41 else 5 + self.count * 4)
        emit('eb1a c70307000000 eb06 c70304000000', 'done')
        for site, width in branches:
            pack_into('<i' if width == 4 else '<b', code, site, len(code) - site - width)
        emit('48c784244001000000000000 c78424e000000000000000')
        emit_callback_exit(emit, ref, mid)
        self.frames.append((start, start + len(code), 0x5000))

    def at(self, addr, size):
        return bytes(self.blocks[addr][:size])

    def virtual_section(self, addr, size):
        return {'flags': 0x60000020}

    def verify(self):
        return bridge.verify_array_int_function(self, self.symbols, self.record, BINDINGS, self.factory)


class LinkedReferenceMapper(unittest.TestCase):
    @staticmethod
    def verify(image):
        return bridge.verify_reference_int_function(image, image.symbols, image.record, BINDINGS, image.factory)

    def test_object_mapper_passes_int_and_returns_reference(self):
        image = Image(factory=True)
        image.record = object_mapper()[0][0]
        result = self.verify(image)
        self.assertEqual((result['argument_slot'], result['argument_bits'], result['capture_offsets']), (0, 32, []))
        self.assertEqual((result['result'], result['result_bits'], result['call_PC']), (ELEMENT, 64, 2))
        self.assertEqual(result['failure_branches'], 6)
        self.assertFalse(result['execution_inferred'])
        with self.assertRaises(ValueError):
            image.verify()

    def test_five_reference_arguments_before_the_index(self):
        image = Image(references=5)
        result = self.verify(image)
        self.assertEqual(result['capture_offsets'], [0, 8, 16, 24, 32])
        self.assertEqual((result['argument_slot'], result['argument_bits'], result['call_PC']), (5, 32, 22))
        self.assertFalse(result['execution_inferred'])
        with self.assertRaises(ValueError):
            image.verify()

    def test_reject_reordered_captures_and_displaced_index(self):
        for mid, label, pos in [(41, 'copy3', 4), (40, 'store4', 3), (42, 'load2', 3),
                                (42, 'load4', 8), (42, 'index', 11)]:
            image = Image(references=5)
            image.blocks[image.symbols[f'boom_m{mid}_body']][image.offsets[mid, label] + pos] ^= 8
            with self.subTest(mid=mid, label=label), self.assertRaises(ValueError):
                self.verify(image)

    def test_array_and_capture_bridges_do_not_match_mapper(self):
        for image in (Image(factory=True), Image(), Image(bounded=True)):
            with self.assertRaises(ValueError):
                self.verify(image)

    def test_reject_changed_argument_return_or_exception_path(self):
        for label, pos in [('pc0', 7), ('pc2', 7), ('index', 4), ('index', 11), ('save', 0), ('done', 1)]:
            image = Image(factory=True)
            image.record = object_mapper()[0][0]
            image.blocks[image.symbols['boom_m42_body']][image.offsets[42, label] + pos] ^= 8
            with self.subTest(label=label, pos=pos), self.assertRaises(ValueError):
                self.verify(image)


class MixedReferenceMappers(unittest.TestCase):
    def setUp(self):
        from original_static_lambda import load

        self.link = load('original-callback-linked')
        self.image = Image(references=5)
        self.record = self.image.record
        self.record['contract']['host'] = dict(origin=dict(loader='app'))
        self.edges = [dict(edge, callee=f"boom_m{edge['callee']}") for edge in self.image.factory['edges']]
        self.sources = SimpleNamespace(lookup=lambda loader, name: dict(name=name, id=BINDINGS[name])
                                       if loader == 'app' else None)

    def plan(self):
        specs = self.link.reference_mappers(self.sources, [Image().record, self.record])
        self.assertEqual([s['record'] for s in specs], [self.record])
        return dict(receivers=[20], sites=[], tables=[], targets=[], reference_mappers=specs)

    def verify(self, plan):
        with patch.object(self.link.LINK, 'verify_generated', return_value=dict(edges=self.edges)):
            return self.link.verify(self.image, self.image.symbols, plan, [], {})['reference_mappers']

    def test_selects_only_the_object_mapper_and_checks_its_linked_code(self):
        self.edges = [self.edges[1], dict(caller=700), self.edges[2], self.edges[0]]
        result, = self.verify(self.plan())
        self.assertEqual(result, LinkedReferenceMapper.verify(self.image))
        self.assertEqual((result['method'], result['argument_slot']), (42, 5))

    def test_rejects_changed_loader_or_implementation_identity(self):
        self.record['contract']['host']['origin']['loader'] = 'mod'
        with self.assertRaisesRegex(ValueError, 'implementation class'):
            self.plan()
        self.record['contract']['host']['origin']['loader'] = 'app'
        self.record['contract']['implementation_member']['class_id'] += 1
        with self.assertRaisesRegex(ValueError, 'implementation class'):
            self.plan()

    def test_rejects_repeated_or_unselected_receiver(self):
        plan = self.plan()
        with self.assertRaisesRegex(ValueError, 'receiver'):
            self.verify(dict(plan, receivers=[21]))
        with self.assertRaisesRegex(ValueError, 'receiver'):
            self.verify(dict(plan, reference_mappers=plan['reference_mappers'] * 2))

    def test_rejects_missing_calls_and_entry_aliases(self):
        plan = self.plan()
        edge = self.edges.pop()
        with self.assertRaisesRegex(ValueError, 'Missing or repeated'):
            self.verify(plan)
        alias = edge['callee'] + '_body'
        self.image.symbols[alias] = edge['target_RVA']
        self.edges.append(dict(edge, callee=alias))
        with self.assertRaisesRegex(ValueError, 'resolved original entry'):
            self.verify(plan)

    def test_rejects_displaced_index_in_linked_mapper(self):
        self.image.blocks[self.image.symbols['boom_m42_body']][self.image.offsets[42, 'index'] + 11] ^= 8
        with self.assertRaises(ValueError):
            self.verify(self.plan())


class ProjectedArrayMappers(unittest.TestCase):
    def setUp(self):
        from original_static_lambda import load

        self.link = load('original-callback-linked')
        self.sources = SimpleNamespace(lookup=lambda loader, name: dict(name=name, id=BINDINGS[name])
                                       if loader == 'app' else None)

    def project(self, image):
        record = image.record
        record['contract']['host'] = dict(origin=dict(loader='app'))
        specs = self.link.array_mappers(self.sources, [Image(references=1).record, record])
        self.assertEqual([spec['record'] for spec in specs], [record])
        return dict(receivers=[20], sites=[], tables=[], targets=[], array_mappers=specs)

    def verify(self, image, plan):
        edges = [dict(edge, callee=f"boom_m{edge['callee']}") for edge in image.factory['edges']]
        with patch.object(self.link.LINK, 'verify_generated', return_value=dict(edges=edges)):
            return self.link.verify(image, image.symbols, plan, [], {})['array_mappers']

    def test_mixed_projection_checks_factory_and_indexed_reads(self):
        for image in (Image(factory=True), Image(), Image(bounded=True), Image(fallback=True)):
            with self.subTest(captures=image.count):
                self.assertEqual(self.verify(image, self.project(image)), [image.verify()])

    def test_reject_repeated_receiver_across_mapper_kinds(self):
        image = Image(factory=True)
        plan = self.project(image)
        obj = Image(references=1).record
        plan['reference_mappers'] = [dict(record=obj, bindings=BINDINGS)]
        with patch.object(self.link.BRIDGE, 'verify_reference_int_function', return_value={}), \
                self.assertRaisesRegex(ValueError, 'receiver'):
            self.verify(image, plan)

    def test_reject_missing_array_receiver_or_binding(self):
        image = Image(factory=True)
        plan = self.project(image)
        with self.assertRaisesRegex(ValueError, 'receiver'):
            self.verify(image, dict(plan, receivers=[]))
        plan['array_mappers'][0]['bindings'].pop('java/util/function/IntFunction')
        with self.assertRaises(ValueError):
            self.verify(image, plan)

    def test_reject_wrong_factory_length_slot(self):
        image = Image(factory=True)
        plan = self.project(image)
        image.blocks[image.symbols['boom_m42_body']][image.offsets[42, 'index'] + 11] ^= 8
        with self.assertRaises(ValueError):
            self.verify(image, plan)


class MixedArrayCallback(unittest.TestCase):
    def setUp(self):
        from original_static_lambda import load

        self.verify = load('original-callback-linked').verify_array_callback
        self.image = Image(fallback=True)
        self.edges = [dict(edge, callee=f"boom_m{edge['callee']}") for edge in self.image.factory['edges']]

    def check(self, edges):
        return self.verify(self.image, self.image.symbols, self.image.record, BINDINGS, dict(edges=edges))

    def test_select_only_the_three_calls_for_this_callback(self):
        proof = self.check([self.edges[1], dict(caller=700), self.edges[2], self.edges[0]])
        self.assertEqual(proof, self.image.verify())
        self.assertEqual(proof['capture_offsets'], [16, 0, 8])
        self.assertEqual(proof['index_slot'], 3)

    def test_missing_or_repeated_edge(self):
        for edges in (self.edges[1:], [*self.edges, self.edges[0]]):
            with self.subTest(edges=edges), self.assertRaisesRegex(ValueError, 'Missing or repeated'):
                self.check(edges)

    def test_same_address_cannot_substitute_for_the_normal_entry(self):
        edge = self.edges[-1]
        alias = edge['callee'] + '_body'
        self.image.symbols[alias] = edge['target_RVA']
        with self.assertRaisesRegex(ValueError, 'resolved original entry'):
            self.check([*self.edges[:-1], dict(edge, callee=alias)])

    def test_reject_changed_edge_address(self):
        self.edges[0]['target_RVA'] += 1
        with self.assertRaisesRegex(ValueError, 'resolved original entry'):
            self.check(self.edges)


class LinkedArrayIndex(unittest.TestCase):
    def test_length_replaces_receiver_in_argument_zero(self):
        proof = Image(factory=True).verify()
        self.assertEqual((proof['length_slot'], proof['length_bits'], proof['capture_offsets']), (0, 32, []))
        self.assertEqual((proof['result'], proof['result_bits'], proof['call_PC']), (ARRAY, 64, 2))
        self.assertEqual(proof['failure_branches'], 6)
        self.assertFalse(proof['execution_inferred'])

    def test_reject_corrupt_array_factory_moves_frames_and_cleanup(self):
        for mid, label, pos in [(41, 'pc4', 7), (40, 'pc4', 7), (42, 'pc0', 7), (42, 'pc2', 7),
                                (42, 'index', 4), (42, 'index', 11), (42, 'save', 0), (42, 'done', 1)]:
            image = Image(factory=True)
            image.blocks[image.symbols[f'boom_m{mid}_body']][image.offsets[mid, label] + pos] ^= 8
            with self.subTest(mid=mid, label=label, pos=pos), self.assertRaises(ValueError):
                image.verify()

    def test_array_factory_has_no_payload_or_implicit_fields(self):
        for pos in (8, 16, 20):
            image = Image(factory=True)
            image.blocks[400][pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image.verify()
        for result in (ELEMENT, '[I', '[[Lexample/Item;', '[L;'):
            image = Image(factory=True)
            p = image.record['contract']
            p['implementation_result'] = p['instantiated_result'] = result
            p['implementation']['descriptor'] = p['implementation_member']['descriptor'] = '(I)' + result
            p['instantiated_descriptor'] = '(I)' + result
            with self.subTest(result=result), self.assertRaises(ValueError):
                image.verify()

    def test_capture_index_and_reference_return(self):
        proof = Image().verify()
        self.assertEqual((proof['index_slot'], proof['index_bits'], proof['capture_offsets']), (1, 32, [0]))
        self.assertEqual((proof['result'], proof['result_bits'], proof['call_PC']), (ELEMENT, 64, 6))
        self.assertEqual(proof['failure_branches'], 6)
        self.assertFalse(proof['execution_inferred'])

    def test_fallback_and_array_precede_bound_in_memory_only(self):
        proof = Image(fallback=True).verify()
        self.assertEqual(proof['capture_offsets'], [16, 0, 8])
        self.assertEqual((proof['index_slot'], proof['index_bits'], proof['call_PC']), (3, 32, 14))
        self.assertFalse(proof['execution_inferred'])

    def test_fallback_rejects_swapped_loads_and_wrong_dynamic_slot(self):
        for mid, label, pos in [(41, 'fallback', 4), (40, 'bound', 5), (40, 'fallback', 3),
                                (42, 'bound', 3), (42, 'fallback', 3), (42, 'index', 11)]:
            image = Image(fallback=True)
            image.blocks[image.symbols[f'boom_m{mid}_body']][image.offsets[mid, label] + pos] ^= 8
            with self.subTest(method=mid, label=label), self.assertRaises(ValueError):
                image.verify()

    def test_bound_and_index_use_distinct_slots(self):
        proof = Image(bounded=True).verify()
        self.assertEqual((proof['index_slot'], proof['capture_offsets'], proof['call_PC']), (2, [0, 8], 10))
        for mid, label, pos in [(41, 'bound', 9), (40, 'bound', 2), (42, 'bound', 0), (42, 'index', 11)]:
            image = Image(bounded=True)
            image.blocks[image.symbols[f'boom_m{mid}_body']][image.offsets[mid, label] + pos] ^= 8
            with self.subTest(method=mid, label=label), self.assertRaises(ValueError):
                image.verify()

    def test_integer_field_is_never_a_gc_reference(self):
        for pos in (12, 16):
            image = Image(bounded=True)
            image.blocks[600][pos] ^= 1
            with self.subTest(pos=pos), self.assertRaises(ValueError):
                image.verify()

    def test_corrupt_moves_and_cleanup(self):
        for mid, label, pos in [(41, 'capture', 0), (40, 'store', 0), (42, 'load', 0), (42, 'index', 0),
                                (42, 'index', 4), (42, 'index', 11), (42, 'save', 0), (42, 'restore', 0),
                                (42, 'pc4', 7), (42, 'done', 1), (40, 'context_restore', 0)]:
            image = Image()
            image.blocks[image.symbols[f'boom_m{mid}_body']][image.offsets[mid, label] + pos] ^= 8
            with self.subTest(method=mid, label=label, pos=pos), self.assertRaises(ValueError):
                image.verify()

    def test_corrupt_field_layout(self):
        for addr, pos in [(400, 8), (400, 16), (500, 12), (500, 16), (800, 0), (800, 4)]:
            image = Image()
            image.blocks[addr][pos] ^= 1
            with self.subTest(address=addr, pos=pos), self.assertRaises(ValueError):
                image.verify()

    def test_wrong_target_or_erased_signature(self):
        for i in range(3):
            image = Image()
            image.factory['edges'][i]['target_RVA'] += 1
            with self.subTest(edge=i), self.assertRaises(ValueError):
                image.verify()
        image = Image()
        image.record['methods'][2]['descriptor'] = '(J)Ljava/lang/Object;'
        with self.assertRaises(ValueError):
            image.verify()


if __name__ == '__main__':
    unittest.main()
