"""Independent x64 bridge fixture and corruption tests for static narrowing callbacks."""
from pathlib import Path
from struct import pack, pack_into
from types import SimpleNamespace
from unittest.mock import patch
import importlib.util
import unittest


spec = importlib.util.spec_from_file_location(
    'consumer_bridge', Path(__file__).resolve().parents[1] / 'scripts' / 'linked-consumer-bridge.py')
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)


def emit_callback_exit(emit, ref, method=42):
    emit('833b007507 48837b1000743a c78424e000000001000000', 'status')
    emit('4c8b13 4c899424c0000000 4c8b5308 4c899424c8000000', 'context_save')
    emit('4c8b5310 4c899424d0000000 4c8b5318 4c899424d8000000')
    ref('488d0d', 'boom_trace_pool')
    emit('488d942400010000 4c8bc3')
    ref('e8', 'boom_trace_leave')
    emit('83bc24e000000000742f', 'skip')
    emit('4c8b9424c0000000 4c8913 4c8b9424c8000000 4c895308', 'context_restore')
    emit('4c8b9424d0000000 4c895310 4c8b9424d8000000 4c895318')
    emit('ff4b0c 833b007507 48837b10007422', 'depth')
    emit('48c784244001000000000000 eb14', 'clear')
    emit('c7030a000000 c7430400000000 c74308' + pack('<I', method).hex())
    emit('488b842440010000 4881c460010000 415f415e415d415c5f5e5bc3', 'restore')


class Frame:
    def __init__(self, *, integer=False, captured=False, reference=False):
        self.flags = 0x60000020
        self.start = 0x1200
        self.symbols = dict(boom_m42_body=self.start, boom_heap_ptr=0x8000,
                            boom_heap_contains=0x1100, boom_runtime_type_map=0x4000, boom_t8=0x4200,
                            boom_runtime_cast=0x2100, boom_class4=0x6000, boom_class_ensure32=0x2200,
                            boom_m13=0x900, boom_trace_pool=0x7300, boom_trace_leave=0x1900)
        self.bindings = {'test/Owner': 4, '[F': 8}
        contract = dict(instantiated_arguments=['[F'], implementation_arguments=['[F'], captures=[],
                        instantiated_descriptor='([F)V', implementation=dict(reference_kind=6),
                        interface=dict(name='java/util/function/Consumer'),
                        implementation_member=dict(method=13, owner='test/Owner', class_id=4, descriptor='([F)V'))
        self.record = dict(contract=contract, type_id=20, methods=[{}, {}, dict(
            id=42, class_id=20, name='accept', descriptor='(Ljava/lang/Object;)V', code_length=9)])
        self.integer = integer
        self.reference = reference
        if integer:
            self.bindings['test/Kind'] = 8
            signature = '(Ljava/lang/Object;)I'
            contract.update(sam_name='applyAsInt', sam_descriptor=signature,
                            sam_arguments=['Ljava/lang/Object;'], sam_result='I',
                            instantiated_arguments=['Ltest/Kind;'], instantiated_descriptor='(Ltest/Kind;)I',
                            instantiated_result='I', implementation_result='I',
                            implementation_arguments=['Ljava/lang/Object;'])
            contract['interface']['name'] = 'java/util/function/ToIntFunction'
            contract['implementation'].update(owner='test/Owner', name='index', descriptor=signature)
            contract['implementation_member'].update(name='index', descriptor=signature, access=0x100a)
            self.record['methods'][2].update(name='applyAsInt', descriptor=signature)
        if captured:
            self.prepare_capture()
        self.code = bytearray(b'\x90')
        self.failures = []

        def put(data):
            self.code.extend(bytes.fromhex(data))

        def ref(opcode, label):
            at = self.start + len(self.code)
            put(opcode)
            self.code.extend(pack('<i', self.symbols[label] - self.start - len(self.code) - 4))
            return at

        def pc(n):
            put('c7842418010000')
            self.code.extend(pack('<I', n))
            put('c74304')
            self.code.extend(pack('<I', n))
            put('c743082a000000')

        def status(near):
            for check in ('833b00', '48837b1000', '833b00'):
                put(check)
                put('0f85' if near else '75')
                self.failures.append((len(self.code), 4 if near else 1))
                self.code.extend(bytes(4 if near else 1))

        if captured:
            pc(1)
            self.load = len(self.code)
            put('498b06 4889442440' if reference else '418b06 4889442440')
        pc(6 if captured else 2)
        put('498b442408 4889842448010000 4885c0')
        self.null_jump = len(self.code)
        put('7417')
        ref('488b0d', 'boom_heap_ptr')
        put('488bd0')
        ref('e8', 'boom_heap_contains')
        put('85c0 0f84')
        bad = len(self.code)
        put('00000000 488b8c2448010000')
        ref('488d15', 'boom_runtime_type_map')
        ref('4c8d05', 'boom_t8')
        put('4c8bcb')
        ref('e8', 'boom_runtime_cast')
        status(True)
        self.store = len(self.code)
        put('4889442448' if captured else '4889442440')
        pc(9 if captured else 5)
        ref('488d0d', 'boom_class4')
        put('488bd3')
        ref('e8', 'boom_class_ensure32')
        status(False)
        put('488bcb 488d542440')
        target = ref('e8', 'boom_m13')
        self.factory = dict(edges=[dict(caller=42, callee=13, call_RVA=target, target_RVA=0x900)])
        status(False)
        if integer:
            self.result = len(self.code)
            if contract['sam_result'] == 'Z':
                put('83e001 4889842440010000')
            else:
                put('4889842440010000' if reference else '8bc0 4889842440010000')
        pc(12 if captured else 8)
        self.finish = len(self.code)
        put('eb1a')
        pack_into('<i', self.code, bad, len(self.code) - bad - 4)
        put('c70307000000 eb06 c70304000000')
        for site, size in self.failures:
            pack_into('<b' if size == 1 else '<i', self.code, site, len(self.code) - site - size)
        put('48c784244001000000000000 c78424e000000000000000')
        self.exit = len(self.code)
        self.exit_offsets = {}

        def exit_code(data, label=None):
            if label:
                self.exit_offsets[label] = len(self.code)
            put(data)

        emit_callback_exit(exit_code, ref)
        self.frames = [(self.start, self.start + len(self.code), 0x5000)]

    def at(self, rva, size):
        if hasattr(self, 'blocks') and rva in self.blocks:
            return bytes(self.blocks[rva][:size])
        return bytes(self.code[rva - self.start:rva - self.start + size])

    def virtual_section(self, start, size):
        return {'flags': self.flags}

    def verify(self):
        check = bridge.verify_to_int if self.integer else bridge.verify
        return check(self, self.symbols, self.record, self.bindings, self.factory)


class CapturedFrame(Frame):
    """One captured value followed by a narrowed Object argument."""

    base = 0x140000000

    def __init__(self, *, reference=False):
        super().__init__(integer=True, captured=True, reference=reference)
        self.symbols.update(boom_m40=0x950, boom_m7=0x810, boom_layout20=400, boom_batch_field_record10=500)
        self.blocks = {400: bytearray(pack('<IIQII', 0x4f424a43, 2, 4, 0, 1)),
                       500: bytearray(pack('<6IQ', 0x464d4150, 1, 1, 4, 0, 0, self.base + 800)),
                       800: bytearray(pack('<II', 20, 0))}
        if reference:
            self.symbols.update(boom_t9=0x4300, boom_object_new=0x7200)
            pack_into('<QI', self.blocks[400], 8, 8, 1)
            pack_into('<II', self.blocks[500], 12, 8, 1)
        self.add_constructor_frame(40, 7)
        self.add_constructor_frame(41, 40)

    def prepare_capture(self):
        p = self.record['contract']
        iface = p['interface']['name']
        field = dict(index=0, name='c0', descriptor='I', offset=0, reference=False, storage_bytes=4)
        layout = dict(abi=2, fields=[field], reference_prefix=0, payload_bytes=4, physical_field_order=[0])
        p.update(captures=['I'], implementation_arguments=['I', 'Ltest/Kind;'],
                 factory_descriptor='(I)L' + iface + ';', capture_layout=layout,
                 host=dict(origin=dict(loader='app')), rule='normal-lambda-static-exact-primitive-v1',
                 primitive_type_adaptation='exact_descriptor_identity_only',
                 ordinary_target=dict(class_sha256='owner', CallerSensitive=False, signature_polymorphic=False))
        p['interface']['class_id'] = self.bindings[iface] = 7
        p['implementation'].update(interface=False, descriptor='(ILtest/Kind;)I')
        p['implementation_member'].update(descriptor='(ILtest/Kind;)I', code_sha256='code', class_sha256='owner')
        self.record.update(layout=dict(layout, fields=[dict(field, id=10)]), object_constructor=dict(method=7))
        self.record['methods'][:2] = [dict(id=40, class_id=20, descriptor='(I)V', code_length=11),
                                      dict(id=41, class_id=20, descriptor=p['factory_descriptor'], code_length=10)]
        self.record['methods'][2]['code_length'] = 13

        if self.reference:
            self.prepare_function()

    def prepare_function(self):
        p = self.record['contract']
        iface, cap, obj = 'java/util/function/Function', 'Ltest/Color;', 'Ljava/lang/Object;'
        signature = '(Ltest/Color;Ltest/Kind;)Ltest/Map;'
        self.bindings.update({iface: 7, 'test/Color': 9})
        p.update(rule='normal-lambda-static-reference-v1', captures=[cap], interface=dict(name=iface, class_id=7),
                 factory_descriptor='(' + cap + ')L' + iface + ';', sam_name='apply', sam_result=obj,
                 sam_descriptor='(' + obj + ')' + obj, instantiated_descriptor='(Ltest/Kind;)Ltest/Map;',
                 instantiated_result='Ltest/Map;', implementation_result='Ltest/Map;',
                 implementation_arguments=[cap, 'Ltest/Kind;'])
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = signature
        ctor, create, sam = self.record['methods']
        ctor.update(descriptor='(' + cap + ')V')
        create.update(descriptor=p['factory_descriptor'])
        sam.update(name='apply', descriptor=p['sam_descriptor'])
        for layout in (self.record['layout'], p['capture_layout']):
            del layout['physical_field_order']
            layout.update(reference_prefix=1, payload_bytes=8)
            layout['fields'][0].update(descriptor=cap, reference=True, storage_bytes=8)

    def emit_allocation(self, code, emit, ref, pc):
        pc(0)
        emit('498b0424 4889842448010000 4885c0 7417')
        ref('488b0d', 'boom_heap_ptr')
        emit('488bd0')
        ref('e8', 'boom_heap_contains')
        emit('85c0 0f8400000000')
        self.bad = len(code) - 4
        emit('488b8c2448010000')
        ref('488d15', 'boom_runtime_type_map')
        self.capture_cast = len(code)
        ref('4c8d05', 'boom_t9')
        emit('4c8bcb')
        ref('e8', 'boom_runtime_cast')
        jumps = []
        for test in ('833b00', '48837b1000', '833b00'):
            emit(test + '0f8500000000')
            jumps.append(len(code) - 4)
        ref('488b0d', 'boom_heap_ptr')
        self.alloc_layout = len(code)
        ref('488d15', 'boom_layout20')
        emit('4c8bc3')
        ref('e8', 'boom_object_new')
        for test in ('833b00 0f85', '48837b1000 0f85', '4885c0 0f84'):
            emit(test + '00000000')
            jumps.append(len(code) - 4)
        return jumps

    def add_constructor_frame(self, mid, target):
        start = self.symbols[f'boom_m{mid}_body'] = 0x2000 + 0x400 * (mid - 40)
        code = self.blocks[start] = bytearray()

        def emit(text, label=None):
            code.extend(bytes.fromhex(text))

        def pc(n):
            emit('c7842418010000' + pack('<I', n).hex())
            emit('c74304' + pack('<I', n).hex() + 'c74308' + pack('<I', mid).hex())

        def ref(op, name):
            emit(op)
            code.extend(pack('<i', self.symbols[name] - start - len(code) - 4))

        jumps = []
        if mid == 40:
            pc(1)
            emit('4c89742440')
        else:
            if self.reference:
                jumps = self.emit_allocation(code, emit, ref, pc)
            emit('4c8bf0 4889442440 498b0424 4889442448')
            pc(6)
        emit('488bcb 488d542440')
        self.factory['edges'].append(dict(caller=mid, callee=target, call_RVA=start + len(code),
                                          target_RVA=self.symbols[f'boom_m{target}']))
        ref('e8', f'boom_m{target}')
        errors = []
        for check in ('833b00', '48837b1000', '833b00'):
            emit(check + '7500')
            errors.append(len(code) - 1)
        if mid == 40:
            emit('498b442408')
            pc(7)
            self.save = len(code)
            emit('498906' if self.reference else '8bc0 418906')
            pc(10)
        else:
            emit('4c89b42440010000')
            pc(9)
        if jumps:
            pack_into('<i', code, self.bad, len(code) + 2 - self.bad - 4)
        emit('eb1a c70307000000 eb06 c70304000000')
        for pos in jumps:
            pack_into('<i', code, pos, len(code) - pos - 4)
        for pos in errors:
            code[pos] = len(code) - pos - 1
        emit('48c784244001000000000000 c78424e000000000000000')
        emit_callback_exit(emit, ref, mid)
        self.frames.append((start, start + len(code), 0x5000))

    def verify(self):
        check = bridge.verify_captured_function if self.reference else bridge.verify_captured_to_int
        return check(self, self.symbols, self.record, self.bindings, self.factory)


class PredicateFrame(CapturedFrame):
    def __init__(self):
        super().__init__(reference=True)

    def prepare_function(self):
        super().prepare_function()
        p = self.record['contract']
        iface = 'java/util/function/Predicate'
        self.bindings[iface] = 7
        p.update(rule='normal-lambda-static-exact-primitive-v1', interface=dict(name=iface, class_id=7),
                 factory_descriptor='(Ltest/Color;)L' + iface + ';', sam_name='test', sam_result='Z',
                 sam_descriptor='(Ljava/lang/Object;)Z', instantiated_descriptor='(Ltest/Kind;)Z',
                 instantiated_result='Z', implementation_result='Z')
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = '(Ltest/Color;Ltest/Kind;)Z'
        for layout in (self.record['layout'], p['capture_layout']):
            layout['physical_field_order'] = [0]
        self.record['methods'][1]['descriptor'] = p['factory_descriptor']
        self.record['methods'][2].update(name='test', descriptor=p['sam_descriptor'])

    def verify(self):
        return bridge.verify_captured_predicate(self, self.symbols, self.record, self.bindings, self.factory)


class CapturedPredicate(unittest.TestCase):
    def test_linked_boolean_result(self):
        proof = PredicateFrame().verify()
        self.assertEqual((proof['capture_type'], proof['type_id'], proof['call_PC']), (9, 8, 9))
        self.assertEqual((proof['capture_bits'], proof['value_bits'], proof['result']), (64, 1, 'Z'))
        self.assertFalse(proof['execution_inferred'])

    def test_wrong_boolean_mask_or_slot(self):
        for offset in (0, 2, 7):
            frame = PredicateFrame()
            frame.code[frame.result + offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                frame.verify()

    def test_wrong_capture_or_argument_cast(self):
        for name in ('test/Color', 'test/Kind'):
            frame = PredicateFrame()
            frame.bindings[name] = 8 if name == 'test/Color' else 9
            with self.subTest(name=name), self.assertRaises(ValueError):
                frame.verify()

    def test_reject_wrong_result_or_interface(self):
        for k, v in (('implementation_result', 'I'), ('sam_result', 'I'), ('instantiated_result', 'I'),
                     ('sam_name', 'apply'), ('interface', dict(name='java/util/function/Function', class_id=7))):
            frame = PredicateFrame()
            frame.record['contract'][k] = v
            with self.subTest(key=k), self.assertRaises(ValueError):
                frame.verify()

    def test_reject_wrong_reference_width_and_constructor(self):
        for index, at in ((400, 8), (500, 12), (0x2000, 'save')):
            frame = PredicateFrame()
            frame.blocks[index][frame.save if at == 'save' else at] ^= 1
            with self.subTest(index=index), self.assertRaises(ValueError):
                frame.verify()

    def test_capture_and_argument_follow_host_loader(self):
        from original_static_lambda import load
        link = load('original-callback-linked')
        frame = PredicateFrame()
        types = {'Ltest/Kind;': 8, 'Ltest/Color;': 9}
        sources = SimpleNamespace(lookup=lambda loader, name: dict(name=name, id=frame.bindings[name]),
                                  ty=lambda loader, arg: dict(id=types[arg]) if loader == 'app' else None)
        normal = dict(per_record={'20': dict(type_ids=types.copy())})
        records = [CapturedFrame().record, CapturedFrame(reference=True).record, frame.record]
        specs = link._narrowing_sites(sources, records, normal, link._captured_predicate)
        spec, = specs
        self.assertEqual((spec['capture_type'], spec['argument_type']), (9, 8))
        plan = dict(receivers=[20], sites=[], tables=[], targets=[], dispatch={}, captured_predicates=specs)
        paths = link.expand_paths(dict(tables={}, sites={}, symbols=[]), plan)
        self.assertTrue({'boom_t8', 'boom_t9', 'boom_layout20', 'boom_batch_field_record10',
                         'boom_object_new', 'boom_m42_body'} <= set(paths['symbols']))
        edges = [dict(row, callee=f"boom_m{row['callee']}") for row in frame.factory['edges']]
        with patch.object(link.LINK, 'verify_generated', return_value=dict(edges=edges)):
            report = link.verify(frame, frame.symbols, plan, [], {})
            self.assertEqual(report['captured_predicates'][0]['value_bits'], 1)
            spec['capture_type'] = 8
            with self.assertRaises(ValueError):
                link.verify(frame, frame.symbols, plan, [], {})
        types['Ltest/Color;'] = 8
        with self.assertRaises(ValueError):
            link._narrowing_sites(sources, records, normal, link._captured_predicate)


class CapturedFunction(unittest.TestCase):
    def test_reference_payload_and_return(self):
        proof = CapturedFrame(reference=True).verify()
        self.assertEqual((proof['capture_type'], proof['type_id'], proof['argument_slot']), (9, 8, 1))
        self.assertEqual((proof['capture_bits'], proof['value_bits'], proof['result']), (64, 64, 'Ltest/Map;'))
        self.assertFalse(proof['execution_inferred'])

    def test_reject_explicit_wrong_payload_order(self):
        frame = CapturedFrame(reference=True)
        frame.record['layout']['physical_field_order'] = [1]
        with self.assertRaises(ValueError):
            frame.verify()

    def test_wrong_gc_layout_or_factory_allocation(self):
        sample = CapturedFrame(reference=True)
        for addr, pos in ((400, 16), (500, 16), (0x2400, sample.bad), (0x2400, sample.capture_cast + 3),
                          (0x2400, sample.alloc_layout + 3), (0x2000, sample.save)):
            with self.subTest(addr=addr, offset=pos), self.assertRaises(ValueError):
                frame = CapturedFrame(reference=True)
                frame.blocks[addr][pos] ^= 1
                frame.verify()

    def test_wrong_width_slot_or_return(self):
        for key in ('load', 'store', 'result', 'exit'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                frame = CapturedFrame(reference=True)
                frame.code[getattr(frame, key)] ^= 1
                frame.verify()

    def test_incompatible_implementation_or_capture(self):
        for key, value in (('implementation_result', 'I'), ('instantiated_result', 'V'),
                           ('captures', ['J']), ('implementation_arguments', ['Ltest/Kind;', 'Ltest/Color;'])):
            with self.subTest(key=key), self.assertRaises(ValueError):
                frame = CapturedFrame(reference=True)
                frame.record['contract'][key] = value
                frame.verify()

    def test_mixed_batch_binds_capture_and_argument_in_host_loader(self):
        from original_static_lambda import load
        link = load('original-callback-linked')
        frame = CapturedFrame(reference=True)
        types = {'Ltest/Kind;': 8, 'Ltest/Color;': 9}
        sources = SimpleNamespace(lookup=lambda loader, name: dict(name=name, id=frame.bindings[name]),
                                  ty=lambda loader, arg: dict(id=types[arg]) if loader == 'app' else None)
        normal = dict(per_record={'20': dict(type_ids=types.copy())})
        records = [CapturedFrame().record, frame.record, Frame().record]
        specs = link._narrowing_sites(sources, records, normal, link._captured_function)
        spec, = specs
        self.assertEqual((spec['capture_type'], spec['argument_type']), (9, 8))
        plan = dict(receivers=[20], sites=[], tables=[], targets=[], dispatch={}, captured_functions=specs)
        paths = link.expand_paths(dict(tables={}, sites={}, symbols=[]), plan)
        self.assertTrue({'boom_t8', 'boom_t9', 'boom_layout20', 'boom_batch_field_record10',
                         'boom_object_new', 'boom_m42_body'} <= set(paths['symbols']))
        edges = [dict(row, callee=f"boom_m{row['callee']}") for row in frame.factory['edges']]
        with patch.object(link.LINK, 'verify_generated', return_value=dict(edges=edges)):
            report = link.verify(frame, frame.symbols, plan, [], {})
            self.assertEqual(report['captured_functions'][0]['call_PC'], 9)
            spec['capture_type'] = 8
            with self.assertRaises(ValueError):
                link.verify(frame, frame.symbols, plan, [], {})
        types['Ltest/Color;'] = 8
        with self.assertRaises(ValueError):
            link._narrowing_sites(sources, records, normal, link._captured_function)


class CapturedToInt(unittest.TestCase):
    def test_int_precedes_checked_reference(self):
        proof = CapturedFrame().verify()
        self.assertEqual((proof['capture_bits'], proof['capture_offset'], proof['argument_slot']), (32, 0, 1))
        self.assertEqual((proof['call_PC'], proof['failure_branches'], proof['value_bits']), (9, 9, 32))
        self.assertLess(proof['cast_RVA'], proof['ensure_RVA'])
        self.assertLess(proof['ensure_RVA'], proof['call_RVA'])
        self.assertLess(proof['call_RVA'], proof['leave_RVA'])
        self.assertFalse(proof['execution_inferred'])

    def test_wrong_payload_owner_width_and_gc_kind(self):
        for addr, pos in ((400, 8), (500, 12), (500, 16), (800, 0), (800, 4)):
            with self.subTest(addr=addr, pos=pos), self.assertRaises(ValueError):
                frame = CapturedFrame()
                frame.blocks[addr][pos] ^= 1
                frame.verify()

    def test_corrupt_argument_copy_or_constructor_store(self):
        for start, pos in ((0x2400, 15), (0x2000, CapturedFrame().save + 3)):
            with self.subTest(start=start), self.assertRaises(ValueError):
                frame = CapturedFrame()
                frame.blocks[start][pos] ^= 1
                frame.verify()

    def test_wrong_capture_load_argument_slot_or_result_width(self):
        for field, offset in (('load', 0), ('load', 7), ('store', 4), ('result', 0)):
            with self.subTest(field=field, offset=offset), self.assertRaises(ValueError):
                frame = CapturedFrame()
                frame.code[getattr(frame, field) + offset] ^= 1
                frame.verify()

    def test_reject_wrong_instantiation_or_added_capture(self):
        for key, value in (('captures', ['I', 'I']), ('implementation_arguments', ['Ltest/Kind;', 'I']),
                           ('sam_result', 'J'), ('factory_descriptor', '(J)Ljava/util/function/ToIntFunction;')):
            with self.subTest(key=key), self.assertRaises(ValueError):
                frame = CapturedFrame()
                frame.record['contract'][key] = value
                frame.verify()

    def test_mixed_batch_checks_argument_binding_and_edges(self):
        from original_static_lambda import load
        link = load('original-callback-linked')
        frame = CapturedFrame()
        sources = SimpleNamespace(lookup=lambda loader, name: dict(name=name, id=frame.bindings[name]),
                                  ty=lambda loader, arg: dict(id=8) if loader == 'app' else None)
        normal = dict(per_record={'20': dict(type_ids={'Ltest/Kind;': 8})})
        specs = link._narrowing_sites(sources, [frame.record, Frame().record], normal, link._captured_to_int)
        spec, = specs
        self.assertEqual(spec['bindings']['test/Kind'], 8)
        plan = dict(receivers=[20], sites=[], tables=[], targets=[], dispatch={}, captured_to_int=specs)
        paths = link.expand_paths(dict(tables={}, sites={}, symbols=[]), plan)
        self.assertTrue({'boom_t8', 'boom_layout20', 'boom_batch_field_record10', 'boom_m42_body'}
                        <= set(paths['symbols']))
        edges = [dict(row, callee=f"boom_m{row['callee']}") for row in frame.factory['edges']]
        with patch.object(link.LINK, 'verify_generated', return_value=dict(edges=edges)):
            report = link.verify(frame, frame.symbols, plan, [], {})
            self.assertEqual(report['captured_to_int'][0]['type_id'], 8)
            spec['argument_type'] = 9
            with self.assertRaises(ValueError):
                link.verify(frame, frame.symbols, plan, [], {})

    def test_cross_loader_or_stale_argument_type(self):
        from original_static_lambda import load
        link = load('original-callback-linked')
        frame = CapturedFrame()
        normal = dict(per_record={'20': dict(type_ids={'Ltest/Kind;': 8})})
        for answer in (None, dict(id=9)):
            with self.subTest(answer=answer), self.assertRaises(ValueError):
                link._narrowing_sites(SimpleNamespace(ty=lambda *_: answer), [frame.record],
                                      normal, link._captured_to_int)


class LinkedConsumer(unittest.TestCase):
    def test_void_reference_array_returns_through_trace_leave(self):
        f = Frame()
        arg = '[Ltest/Shape;'
        descriptor = '(' + arg + ')V'
        f.bindings[arg] = f.bindings.pop('[F')
        contract = f.record['contract']
        contract.update(instantiated_arguments=[arg], implementation_arguments=[arg],
                        instantiated_descriptor=descriptor)
        contract['implementation_member']['descriptor'] = descriptor
        proof = f.verify()
        self.assertEqual((proof['argument'], proof['type_id']), (arg, 8))
        self.assertLess(proof['call_RVA'], proof['leave_RVA'])
        self.assertNotIn('value_bits', proof)

    def test_void_consumer_requires_complete_exit(self):
        for change in ('missing', 'truncated', 'extra'):
            f = Frame()
            if change == 'missing':
                del f.code[f.exit:]
            elif change == 'truncated':
                f.code.pop()
            else:
                f.code.append(0x90)
            f.frames = [(f.start, f.start + len(f.code), 0x5000)]
            with self.subTest(change=change), self.assertRaises(ValueError):
                f.verify()

    def test_void_consumer_restores_context_and_depth(self):
        for label in ('status', 'context_save', 'skip', 'context_restore', 'depth', 'clear', 'restore'):
            f = Frame()
            f.code[f.exit_offsets[label]] ^= 1
            with self.subTest(label=label), self.assertRaises(ValueError):
                f.verify()

    def test_cast_precedes_initialization_and_call(self):
        proof = Frame().verify()
        self.assertEqual(proof['failure_branches'], 9)
        self.assertLess(proof['cast_RVA'], proof['ensure_RVA'])
        self.assertLess(proof['ensure_RVA'], proof['call_RVA'])
        self.assertFalse(proof['execution_inferred'])

    def test_all_external_targets(self):
        for symbol in Frame().symbols.keys() - {'boom_m42_body'}:
            f = Frame()
            f.symbols[symbol] += 1
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                f.verify()

    def test_all_exception_edges(self):
        for site, _ in Frame().failures:
            f = Frame()
            f.code[site] ^= 1
            with self.subTest(site=site), self.assertRaises(ValueError):
                f.verify()

    def test_argument_and_return_path(self):
        for name, offset in [('null_jump', 1), ('store', 4), ('finish', 1), ('finish', -1)]:
            f = Frame()
            f.code[getattr(f, name) + offset] ^= 1
            with self.subTest(instruction=name, offset=offset), self.assertRaises(ValueError):
                f.verify()

    def test_wrong_array(self):
        f = Frame()
        f.bindings = {'test/Owner': 4, '[D': 8}
        with self.assertRaises(ValueError):
            f.verify()

    def test_wrong_factory_edge(self):
        f = Frame()
        f.factory['edges'][0]['call_RVA'] += 1
        with self.assertRaises(ValueError):
            f.verify()

    def test_wrong_frame_or_permissions(self):
        for variant in ('duplicate', 'short', 'writable'):
            f = Frame()
            if variant == 'duplicate':
                f.frames *= 2
            elif variant == 'short':
                f.frames = [(f.start, f.start + 2, 0x5100)]
            else:
                f.flags |= 0x80000000
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                f.verify()


class ProjectedConsumers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from original_static_lambda import load
        cls.link = load('original-callback-linked')

    def setUp(self):
        self.image = Frame()
        self.record = self.image.record
        self.record['object_constructor'] = dict(method=12)
        self.record['methods'][:2] = [dict(id=40), dict(id=41)]
        self.image.symbols.update(boom_m12=0x800, boom_m40=0x950)
        self.edges = [dict(caller=40, callee='boom_m12', target_RVA=0x800),
                      dict(caller=41, callee='boom_m40', target_RVA=0x950),
                      dict(self.image.factory['edges'][0], callee='boom_m13')]
        self.plan = p = self.record['contract']
        p['interface']['class_id'] = 7
        p.update(rule=self.link.META.M.STATIC.F.OLD.F.C.RULE, host=dict(origin=dict(loader='app')),
                 factory_descriptor='()Ljava/util/function/Consumer;', sam_name='accept',
                 sam_descriptor='(Ljava/lang/Object;)V', sam_arguments=['Ljava/lang/Object;'],
                 sam_result='V', implementation_result='V', instantiated_result='V')
        self.classes = {'test/Owner': 4, 'java/util/function/Consumer': 7}
        self.sources = SimpleNamespace(
            lookup=lambda loader, name: dict(name=name, id=self.classes[name]) if loader == 'app' else None,
            ty=lambda loader, arg: dict(id=8) if loader == 'app' and arg == self.arg else None)
        self.argument('[F')

    def argument(self, arg):
        self.arg = arg
        descriptor = '(' + arg + ')V'
        self.plan.update(instantiated_arguments=[arg], implementation_arguments=[arg],
                         instantiated_descriptor=descriptor)
        self.plan['implementation']['descriptor'] = self.plan['implementation_member']['descriptor'] = descriptor
        self.normal = dict(per_record={'20': dict(type_ids={arg: 8})})

    def project(self):
        specs = self.link.narrowing_consumers(self.sources, [self.record], self.normal)
        return dict(receivers=[20], sites=[], tables=[], targets=[], narrowing_consumers=specs)

    def verify(self, plan):
        with patch.object(self.link.LINK, 'verify_generated', return_value=dict(edges=self.edges)):
            result = self.link.verify(self.image, self.image.symbols, plan, [], {})
            return result['narrowing_consumers']

    def test_host_loader_array_and_object_casts(self):
        for arg, key in (('[F', '[F'), ('[Ltest/Vec;', '[Ltest/Vec;'), ('Ltest/Vec;', 'test/Vec')):
            with self.subTest(arg=arg):
                self.argument(arg)
                plan = self.project()
                self.assertEqual(plan['narrowing_consumers'][0]['bindings'][key], 8)
                proof, = self.verify(plan)
                self.assertEqual((proof['argument'], proof['type_id'], proof['failure_branches']), (arg, 8, 9))
                self.assertFalse(proof['execution_inferred'])

    def test_ignore_unchanged_argument_and_captured_callback(self):
        self.argument('Ljava/lang/Object;')
        self.assertEqual(self.project()['narrowing_consumers'], [])
        self.argument('[F')
        self.plan['captures'] = ['Ljava/lang/Object;']
        self.assertEqual(self.project()['narrowing_consumers'], [])

    def test_reject_other_loader_or_type(self):
        self.plan['host']['origin']['loader'] = 'other'
        with self.assertRaises(ValueError):
            self.project()
        self.plan['host']['origin']['loader'] = 'app'
        self.normal['per_record']['20']['type_ids'][self.arg] = 9
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_alias_of_declaring_class(self):
        self.argument('Ltest/Owner;')
        with self.assertRaises(ValueError):
            self.project()

    def test_reject_wrong_linked_cast(self):
        plan = self.project()
        plan['narrowing_consumers'][0]['argument_type'] = 9
        with self.assertRaises(ValueError):
            self.verify(plan)
        self.image.symbols['boom_t8'] += 1
        with self.assertRaises(ValueError):
            self.verify(self.project())

    def test_reject_missing_constructor_or_duplicate_receiver(self):
        plan = self.project()
        ctor = self.edges.pop(0)
        with self.assertRaises(ValueError):
            self.verify(plan)
        self.edges.insert(0, ctor)
        plan['narrowing_consumers'] *= 2
        with self.assertRaises(ValueError):
            self.verify(plan)


class LinkedToIntFunction(unittest.TestCase):
    def test_erased_target_keeps_instantiated_cast(self):
        result = Frame(integer=True).verify()
        self.assertEqual((result['argument'], result['type_id']), ('Ltest/Kind;', 8))
        self.assertEqual((result['result'], result['value_bits']), ('I', 32))
        self.assertLess(result['cast_RVA'], result['ensure_RVA'])
        self.assertLess(result['ensure_RVA'], result['call_RVA'])
        self.assertLess(result['call_RVA'], result['leave_RVA'])
        self.assertEqual(result['failure_branches'], 9)
        self.assertFalse(result['execution_inferred'])

    def test_narrow_target(self):
        f = Frame(integer=True)
        p = f.record['contract']
        p['implementation_arguments'] = p['instantiated_arguments']
        for key in ('implementation', 'implementation_member'):
            p[key]['descriptor'] = p['instantiated_descriptor']
        self.assertEqual(f.verify()['value_bits'], 32)

    def test_reject_wrong_type_or_call(self):
        for symbol in ('boom_t8', 'boom_runtime_cast', 'boom_class4', 'boom_m13', 'boom_trace_leave'):
            f = Frame(integer=True)
            f.symbols[symbol] += 1
            with self.subTest(symbol=symbol), self.assertRaises(ValueError):
                f.verify()

    def test_reject_wide_return_wrong_slot_or_cleanup(self):
        for key, offset in [('result', 0), ('result', 1), ('result', 6), ('finish', 1), ('exit', 3), ('exit', -1)]:
            f = Frame(integer=True)
            f.code[getattr(f, key) + offset] ^= 1
            with self.subTest(field=key, offset=offset), self.assertRaises(ValueError):
                f.verify()

    def test_reject_wrong_signature_access_or_capture(self):
        for key, value in [('sam_name', 'apply'), ('implementation_result', 'J'),
                           ('captures', ['I']), ('implementation_arguments', ['Ltest/Other;']),
                           ('instantiated_descriptor', '(Ljava/lang/Object;)I')]:
            f = Frame(integer=True)
            f.record['contract'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                f.verify()
        for flags in (1, 0x108, 0x408):
            f = Frame(integer=True)
            f.record['contract']['implementation_member']['access'] = flags
            with self.subTest(flags=flags), self.assertRaises(ValueError):
                f.verify()

    def test_reject_skipped_exception_cleanup(self):
        for site, _ in Frame(integer=True).failures:
            f = Frame(integer=True)
            f.code[site] ^= 1
            with self.subTest(site=site), self.assertRaises(ValueError):
                f.verify()


if __name__ == '__main__':
    unittest.main()
