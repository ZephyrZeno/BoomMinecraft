"""Check coupled namespace growth against independently packed AMD64 directory fixtures."""
from copy import deepcopy
from struct import pack
import unittest

from management_library import load


M = load('normal-lambda-coupled-tables')
V = load('normal-lambda-coupled-coff')


def binding(index):
    return dict(field_id=index, holder=index, field_index=0, kind=9 if index else 5,
                width=8 if index else 4, reference=bool(index), access=8,
                storage_symbol=f'boom_s{index}_0', registered_root_index=1 if index else None,
                original_Field64_flags=2 + index, original_Field64_address_function=0)


def fixture():
    static = M.STATIC.project([binding(0)], type_capacity=2, field_capacity=2, root_cells=1,
                              source_sha256='12' * 32)
    vm = dict(original_Class_count=2, original_method_capacity=2, normal_method_rows=1,
              source_epoch=21, namespace_token=37, counts=dict(supported=0, virtual=0, direct=0),
              selectors=[], rows=[[0, 1, 0, 0, 0, 0], [0] * 6])
    ua = dict(type_capacity=2, index=[0, None], normal_runtime_rows=1, original_runtime_row_count=1,
              omitted_nonobject_or_missing_index_slots=1, pool_symbol='pool', index_symbol='index',
              rows_symbol='runtime', source_epoch=4, namespace_token=37,
              pointer_fields={str(n): f'ptr{n}' for n in range(16, 152, 8)},
              type_IDs=dict(Unsafe=1, Class=2, InstantiationException=3, IllegalAccessException=4))
    prev = dict(MHVR=vm, UFST=static, UAIP=ua)
    methods = [dict(id=i+2, class_id=2, name=n) for i, n in enumerate(('<init>', '$capture', 'compare'))]
    namespace = dict(old_type_capacity=2, type_capacity=3, old_method_capacity=2, method_capacity=5,
                     field_capacity=3, old_field_capacity=2, new_reference_fields=1, new_scalar_fields=0,
                     runtime_rows=2, new_normal_additions=[dict(type_id=2, methods=methods)])
    tail = dict(vm, original_Class_count=3, original_method_capacity=5, normal_method_rows=3,
                rows=[[i + 2, 2, i, 0, 0, 0] for i in range(3)])
    fields = dict(additions=[binding(1)], root_cells=3)
    storage = dict(verified=True, original_root_prefix_preserved=True, complete_source_inverse=True,
                   ordinary_roots_before=1, ordinary_roots_after=3, added_class_ids=[1],
                   root_symbols=['boom_s1_0', 'boom_batch_class_failure_root1'])
    return dict(previous=prev, namespace=namespace, prior_runtime_rows=1, virtual_tail=tail,
                fields=fields, storage=storage, dispatch_sha256='23' * 32)


class Object:
    def __init__(self, data, labels):
        self.public = {name: (name, offset, 3, 0, 2) for name, offset in labels.items()}
        self.sections = {3: dict(id=3, name='.rdata', flags=0x40000040, size=len(data))}
        self.data = bytearray(data)
        self.refs = []

    def link(self, offset, name):
        self.refs.append((offset, 1, 8, self.public.get(name, (name, 0, 0, 0, 2))))

    def bytes(self, section, offset, size):
        return bytes(self.data[offset:offset + size])

    def relocations(self, section):
        return iter(self.refs)


class CoupledProjection(unittest.TestCase):
    def callbacks(self):
        params = fixture()
        del params['storage'], params['fields']
        params['selection_patch'] = dict(schema=1, classes=[], additions=dict(selected_methods={'1': {}}))
        return params

    def retained_constructor(self):
        from original_callback_metadata import ConstructorCallbacks
        args = self.callbacks()
        namespace = args['namespace']
        namespace.update(field_capacity=2, new_reference_fields=0)
        record, = namespace['new_normal_additions']
        source, _, _ = ConstructorCallbacks().make(False)
        plan = deepcopy(source['contract'])
        label = 'boom_batch_call_1_7_186'
        plan.update(constant=7, binding_label=label)
        plan['host']['class_id'] = 1
        plan['implementation_member'].update(method=1, class_id=1)
        record.update(contract=plan, layout=dict(fields=[]))
        for method, name, descriptor in zip(record['methods'], ('<init>', '$capture', plan['sam_name']),
                                            ('()V', plan['factory_descriptor'], plan['sam_descriptor']), strict=True):
            method.update(name=name, descriptor=descriptor)
        args['selection_patch'].update(additions={}, pending=[], retired=[label],
                                       tails=dict(requested_method_roots=[], exports=[]))
        return args

    def retained_receiver(self):
        from original_entry_package_lambda import PackageEntry
        fx = PackageEntry()
        self.addCleanup(fx.doCleanups)
        fx.bound_factory()
        plan = deepcopy(fx.compile_bound()['route']['stop']['contract'])
        plan['host']['class_id'] = 1
        plan['implementation_member'].update(method=1, class_id=1)
        label = plan['binding_label'] = f"boom_batch_call_1_{plan['constant']}_186"
        args = self.callbacks()
        record, = args['namespace']['new_normal_additions']
        desc, = plan['captures']
        field = dict(id=2, offset=0, storage_bytes=8, reference=True, descriptor=desc)
        record.update(contract=plan, layout=dict(fields=[field], reference_prefix=1, payload_bytes=8))
        for method, name, descriptor in zip(record['methods'], ('<init>', '$capture', plan['sam_name']),
                                            ('(' + desc + ')V', plan['factory_descriptor'], plan['sam_descriptor']),
                                            strict=True):
            method.update(name=name, descriptor=descriptor)
        args['selection_patch'].update(additions={}, pending=[], retired=[label],
                                       tails=dict(requested_method_roots=[], exports=[]))
        return args

    def test_retained_receiver_has_no_new_static_storage(self):
        args = self.retained_receiver()
        before = deepcopy(args)
        result = M.project_callbacks(**args)
        self.assertEqual(args, before)
        self.assertEqual(result['UFST'], dict(args['previous']['UFST'], type_capacity=3, field_capacity=3,
                                             source_sha256=args['dispatch_sha256']))
        self.assertEqual(result['UAIP']['index'], [0, None, 40])
        self.assertEqual(result['MHVR']['rows'][2:], args['virtual_tail']['rows'])

    def test_retained_receiver_rejects_unaccounted_or_moved_fields(self):
        original = self.retained_receiver()
        for key, value in [('id', 1), ('id', 3), ('offset', 8), ('reference', False),
                           ('storage_bytes', 4), ('descriptor', 'Ljava/lang/Object;')]:
            with self.subTest(key=key, value=value):
                args = deepcopy(original)
                record, = args['namespace']['new_normal_additions']
                record['layout']['fields'][0][key] = value
                self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_retained_receiver_requires_bound_virtual_call(self):
        original = self.retained_receiver()
        for key, value in [('receiver_source', 'SAM0'), ('opcode', 183), ('direct_declared_Java_body_required', True)]:
            with self.subTest(key=key):
                args = deepcopy(original)
                record, = args['namespace']['new_normal_additions']
                record['contract']['invocation'][key] = value
                self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_retained_receiver_requires_exact_retirement_and_field_count(self):
        original = self.retained_receiver()
        for change in ('retirement', 'extra', 'prefix', 'constructor'):
            with self.subTest(change=change):
                args = deepcopy(original)
                ns = args['namespace']
                record, = ns['new_normal_additions']
                if change == 'retirement':
                    args['selection_patch']['retired'] = []
                elif change == 'extra':
                    ns.update(field_capacity=4, new_reference_fields=2)
                elif change == 'prefix':
                    record['layout']['reference_prefix'] = 0
                else:
                    record['methods'][0]['descriptor'] = '()V'
                self.assertRaises(ValueError, M.project_callbacks, **args)

    def constructor_batch(self):
        args = self.retained_constructor()
        ns = args['namespace']
        ns.update(type_capacity=4, method_capacity=8, runtime_rows=3)
        second = deepcopy(ns['new_normal_additions'][0])
        second['type_id'] = 3
        label = 'boom_batch_call_1_10_186'
        second['contract'].update(constant=10, binding_label=label)
        for uid, method in enumerate(second['methods'], 5):
            method.update(id=uid, class_id=3)
        ns['new_normal_additions'].append(second)
        args['selection_patch']['retired'].insert(0, label)
        tail = args['virtual_tail']
        tail.update(original_Class_count=4, original_method_capacity=8, normal_method_rows=5)
        tail['rows'].extend([i + 5, 3, i, 0, 0, 0] for i in range(3))
        return args

    def test_constructor_batch_keeps_static_bank_and_method_order(self):
        args = self.constructor_batch()
        before = deepcopy(args)
        result = M.project_callbacks(**args)
        self.assertEqual(args, before)
        self.assertEqual(result['UFST'], dict(args['previous']['UFST'], type_capacity=4,
                                             source_sha256=args['dispatch_sha256']))
        self.assertEqual(result['UAIP']['index'], [0, None, 40, 80])
        self.assertEqual(result['MHVR']['rows'][2:], args['virtual_tail']['rows'])

    def test_constructor_batch_requires_unique_exact_retirements(self):
        for change in ('missing', 'extra', 'duplicate', 'same_site', 'out_of_order'):
            with self.subTest(change=change):
                args = self.constructor_batch()
                retired = args['selection_patch']['retired']
                if change == 'missing':
                    retired.pop(0)
                elif change == 'extra':
                    retired.append('boom_batch_call_1_8_186')
                elif change == 'duplicate':
                    retired[0] = retired[1]
                elif change == 'same_site':
                    first, second = args['namespace']['new_normal_additions']
                    second['contract'] = deepcopy(first['contract'])
                    retired.pop(0)
                else:
                    retired.reverse()
                self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_constructor_batch_checks_every_record(self):
        for change in ('label', 'descriptor', 'layout', 'host', 'method'):
            with self.subTest(change=change):
                args = self.constructor_batch()
                record = args['namespace']['new_normal_additions'][1]
                plan = record['contract']
                if change == 'label':
                    plan['binding_label'] = 'boom_batch_call_1_7_186'
                elif change == 'descriptor':
                    record['methods'][2]['descriptor'] = '()V'
                elif change == 'layout':
                    record['layout']['fields'] = [dict(id=2)]
                elif change == 'host':
                    plan['host']['class_id'] = True
                else:
                    plan['implementation_member']['method'] = 2
                self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_retained_constructor_only_expands_method_and_type_directories(self):
        args = self.retained_constructor()
        before = deepcopy(args)
        result = M.project_callbacks(**args)
        self.assertEqual(args, before)
        self.assertEqual(result['UFST'], dict(args['previous']['UFST'], type_capacity=3,
                                             source_sha256=args['dispatch_sha256']))
        self.assertEqual(result['UAIP']['index'], [0, None, 40])
        self.assertEqual(result['MHVR']['rows'][2:], args['virtual_tail']['rows'])

    def test_retained_constructor_requires_exact_diagnostic_change(self):
        for change in (dict(classes=[1]), dict(retired=[]), dict(retired=['boom_m1']),
                       dict(retired=['boom_batch_call_1_8_186']), dict(pending=['boom_m2']),
                       dict(tails=dict(requested_method_roots=[], exports=['boom_m2'])),
                       dict(additions=dict(selected_dispatch_sites={'1': {}}))):
            args = self.retained_constructor()
            args['selection_patch'].update(change)
            self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_retained_constructor_rejects_unrelated_methods_and_fields(self):
        for change in ('capture', 'member', 'handle', 'factory', 'fields'):
            args = self.retained_constructor()
            record, = args['namespace']['new_normal_additions']
            contract = record['contract']
            if change == 'capture':
                contract['captures'] = ['Lp/Key;']
            elif change == 'member':
                contract['implementation_member']['method'] = 2
            elif change == 'handle':
                contract['implementation']['reference_kind'] = 6
            elif change == 'factory':
                record['methods'][1]['descriptor'] = '()V'
            else:
                record['layout']['fields'] = [dict(id=2)]
            self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_callback_without_new_static_owner(self):
        args = self.callbacks()
        before = deepcopy(args)
        result = M.project_callbacks(**args)
        self.assertEqual(args, before)
        self.assertEqual(result['UFST'], dict(args['previous']['UFST'], type_capacity=3,
                                             field_capacity=3, source_sha256=args['dispatch_sha256']))
        self.assertEqual(result['UAIP']['index'], [0, None, 40])
        self.assertEqual(result['MHVR']['rows'][2:], args['virtual_tail']['rows'])

    def test_callback_cannot_skip_storage_for_an_original_class(self):
        args = self.callbacks()
        args['selection_patch']['classes'] = [1]
        self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_callback_requires_a_method_batch(self):
        args = self.callbacks()
        args['selection_patch']['additions']['selected_methods'].clear()
        self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_callback_cannot_change_old_field_slots(self):
        args = self.callbacks()
        args['previous']['UFST']['rows'][0]['root_index'] += 1
        self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_callback_cannot_add_an_unaccounted_field(self):
        args = self.callbacks()
        args['namespace']['field_capacity'] += 1
        self.assertRaises(ValueError, M.project_callbacks, **args)

    def test_two_distinct_field_populations(self):
        params = fixture()
        before = deepcopy(params)
        result = M.project(**params)
        self.assertEqual(params, before)
        self.assertEqual(len(result['UFST']['rows']), 2)
        self.assertEqual(result['UFST']['field_capacity'], 3)
        self.assertEqual(result['UFST']['rows'][1]['root_index'], 1)
        self.assertEqual(result['UAIP']['index'], [0, None, 40])
        self.assertEqual(result['MHVR']['rows'][1], [0] * 6)
        self.assertEqual(result['MHVR']['normal_method_rows'], 3)

    def test_capacities(self):
        for key in ('type_capacity', 'method_capacity', 'field_capacity', 'runtime_rows'):
            args = fixture()
            args['namespace'][key] += 1
            self.assertRaises(ValueError, M.project, **args)

    def test_new_method_or_selector_changed(self):
        args = fixture()
        args['namespace']['new_normal_additions'][0]['methods'][1]['class_id'] = 1
        self.assertRaises(ValueError, M.project, **args)
        args = fixture()
        args['virtual_tail']['rows'][1][3] = 1
        self.assertRaises(ValueError, M.project, **args)

    def test_root_order_or_offset(self):
        args = fixture()
        args['storage']['root_symbols'].reverse()
        self.assertRaises(ValueError, M.project, **args)
        args = fixture()
        args['fields']['additions'][0]['registered_root_index'] = 2
        self.assertRaises(ValueError, M.project, **args)

    def test_unexpected_owner(self):
        args = fixture()
        args['storage']['added_class_ids'] = [2]
        self.assertRaises(ValueError, M.project, **args)

    def test_allocation_count(self):
        args = fixture()
        args['previous']['UAIP']['normal_runtime_rows'] = 2
        self.assertRaises(ValueError, M.project, **args)
        self.assertRaises(ValueError, M.render, 'other', {})


class MachineTables(unittest.TestCase):
    def setUp(self):
        self.args = fixture()
        self.models = M.project(**self.args)

    def test_virtual_blank_slots_only_in_retained_prefix(self):
        previous = self.args['previous']['MHVR']
        model = self.models['MHVR']
        data = pack('<4I', 0x5256484d, 1, 128, 5) + bytes(32) + pack('<2Q', 21, 37)
        data += pack('<8I', 32, 0, 16, 3, 0, 0, 0, 1) + bytes(32)
        data += b''.join(pack('<4Iq2I', *row, 0) for row in model['rows'])
        obj = Object(data, dict(boom_mhn_virtual_pool=0, boom_mhn_virtual_rows=128,
                                boom_mhn_virtual_selectors=288))
        for i, name in enumerate(('boom_mhn_method_pool', 'boom_normal_method_pool',
                                  'boom_mhn_virtual_rows', 'boom_mhn_virtual_selectors')):
            obj.link(16 + 8 * i, name)
        self.assertEqual(V.virtual(obj, model, previous), 5)
        obj.data[160] = 1
        self.assertRaises(ValueError, V.virtual, obj, model, previous)
        obj.data[160] = 0
        obj.data[192:224] = bytes(32)
        model['rows'][2] = [0] * 6
        self.assertRaises(ValueError, V.virtual, obj, model, previous)

    def test_field_pointer_and_root_offset(self):
        model = self.models['UFST']
        data = pack('<4I', 0x54534655, 1, 128, 3) + bytes(56)
        data += pack('<6I', 2, 48, 3, 3, 0, 0) + bytes.fromhex('23' * 32)
        data += pack('<6IQ2IQ', 0, 0, 0, 5, 4, 0, 0, 0xffffffff, 8, 0)
        data += pack('<6IQ2IQ', 1, 1, 0, 9, 8, 1, 0, 1, 8, 64)
        obj = Object(data, dict(boom_unsafe_static_pool=0, boom_unsafe_static_rows=128))
        for i, name in enumerate(('boom_java_unsafe_field_pool', 'boom_unsafe_static_rows',
                                  'boom_probe_static_roots', 'boom_probe_static_root_count',
                                  'boom_java_class_pool', 'boom_runtime_type_map', 'boom_heap_ptr')):
            obj.link(16 + i * 8, name)
        for i in (0, 1):
            obj.link(152 + i * 48, f'boom_s{i}_0')
            obj.link(168 + i * 48, 'boom_java_unsafe_field_page0')
        self.assertEqual(V.static(obj, model), 2)
        for offset in (96, 208, 216):
            obj.data[offset] ^= 1
            self.assertRaises(ValueError, V.static, obj, model)
            obj.data[offset] ^= 1
        obj.refs[-2] = (200, 1, 8, ('boom_s0_0', 0, 0, 0, 2))
        self.assertRaises(ValueError, V.static, obj, model)

    def test_first_runtime_row_has_zero_addend_and_real_pointer(self):
        model = self.models['UAIP']
        runtime = [dict(type_id=0, kind=0), dict(type_id=2, kind=0)]
        data = pack('<4I', 1346978133, 1, 192, 3) + bytes(136)
        data += pack('<2Q6I3Q', 4, 37, 1, 2, 3, 4, 1, 0, 0, 0, 40)
        obj = Object(data, dict(pool=0, index=192))
        for at in range(16, 152, 8):
            obj.link(at, f'ptr{at}')
        obj.link(192, 'runtime')
        obj.link(208, 'runtime')
        self.assertEqual(V.allocation(obj, model, runtime), 3)
        self.assertRaises(ValueError, V.allocation, obj, model, runtime[::-1])
        obj.refs[-2] = (200, 1, 8, ('runtime', 0, 0, 0, 2))
        self.assertRaises(ValueError, V.allocation, obj, model, runtime)

    def test_reject_wrong_section_and_unused_pointer(self):
        obj = Object(bytes(64), dict(pool=0))
        obj.link(0, 'other')
        self.assertRaises(ValueError, V._Table(obj, dict(pool=0), 64).finish)
        obj.sections[3]['flags'] |= 0x80000000
        self.assertRaises(ValueError, V._Table, obj, dict(pool=0), 64)
