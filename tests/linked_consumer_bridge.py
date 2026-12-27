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
    def __init__(self, *, integer=False):
        self.flags = 0x60000020
        self.start = 0x1200
        self.symbols = dict(boom_m42_body=self.start, boom_heap_ptr=0x8000,
                            boom_heap_contains=0x1100, boom_runtime_type_map=0x4000, boom_t8=0x4200,
                            boom_runtime_cast=0x2100, boom_class4=0x6000, boom_class_ensure32=0x2200,
                            boom_m13=0x900)
        self.bindings = {'test/Owner': 4, '[F': 8}
        contract = dict(instantiated_arguments=['[F'], implementation_arguments=['[F'], captures=[],
                        instantiated_descriptor='([F)V', implementation=dict(reference_kind=6),
                        interface=dict(name='java/util/function/Consumer'),
                        implementation_member=dict(method=13, owner='test/Owner', class_id=4, descriptor='([F)V'))
        self.record = dict(contract=contract, type_id=20, methods=[{}, {}, dict(
            id=42, class_id=20, name='accept', descriptor='(Ljava/lang/Object;)V', code_length=9)])
        self.integer = integer
        if integer:
            self.symbols.update(boom_trace_pool=0x7300, boom_trace_leave=0x1900)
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

        pc(2)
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
        put('4889442440')
        pc(5)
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
            put('8bc0 4889842440010000')
        pc(8)
        self.finish = len(self.code)
        put('eb1a')
        pack_into('<i', self.code, bad, len(self.code) - bad - 4)
        put('c70307000000 eb06 c70304000000')
        for site, size in self.failures:
            pack_into('<b' if size == 1 else '<i', self.code, site, len(self.code) - site - size)
        put('48c784244001000000000000 c78424e000000000000000')
        if integer:
            self.exit = len(self.code)
            emit_callback_exit(lambda data, label=None: put(data), ref)
        self.frames = [(self.start, self.start + len(self.code), 0x5000)]

    def at(self, rva, size):
        return bytes(self.code[rva - self.start:rva - self.start + size])

    def virtual_section(self, start, size):
        return {'flags': self.flags}

    def verify(self):
        check = bridge.verify_to_int if self.integer else bridge.verify
        return check(self, self.symbols, self.record, self.bindings, self.factory)


class LinkedConsumer(unittest.TestCase):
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
