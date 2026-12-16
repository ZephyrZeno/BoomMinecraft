"""The CPU reader must use the verified JNA conversion and account for every lease."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'registry_reader', Path(__file__).resolve().parents[1] / 'scripts/jna-registry.py')
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)


class RegistryReports(unittest.TestCase):
    def decode(self, **changes):
        counters = dict(requests=4, completed=4, resolved=4, acquired=4, retired=4,
                        borrowed=5, returned=5, open_calls=1, opened=1, close_calls=1,
                        closed=1, peak=1, queries=1, enums=1, enum_success=1, last_op=2, stage=8)
        counters.update(changes)
        return R.decode(struct.pack('<32I', 0x4745524a, 1, 128, 64,
                                    *(counters.get(name, 0) for name in R.FIELDS)))

    def value_report(self, **changes):
        counters = dict(requests=4, completed=4, resolved=4, acquired=4, retired=4,
                        borrowed=9, returned=9, open_calls=1, opened=1, close_calls=1, closed=1,
                        peak=1, last_op=5, stage=16, value_sizes=1, value_reads=1,
                        size_success=1, read_success=1)
        counters.update(changes)
        return R.decode(struct.pack('<40I', 0x4745524a, 2, 160, 64,
                                    *(counters.get(name, 0) for name in R.FIELDS + R.VALUE_FIELDS)))

    def test_size_query_and_data_read_have_separate_counts(self):
        r = self.value_report()
        self.assertEqual((r['size_success'], r['read_success'], r['returned']), (1, 1, 9))

    def test_value_errors_remain_os_results(self):
        for status, field in [(234, 'value_more_data'), (2, 'value_missing'), (5, 'value_errors')]:
            with self.subTest(status=status):
                r = self.value_report(last_status=status, read_success=0, **{field: 1})
                self.assertEqual((r['completed'], r['unsupported'], r[field]), (4, 0, 1))

    def test_rejected_name_needs_a_released_input_lease_and_no_os_call(self):
        r = self.value_report(value_reads=0, read_success=0, completed=3, unsupported=1,
                              rejected_names=1, borrowed=6, returned=6, stage=14)
        self.assertEqual((r['value_sizes'], r['value_reads'], r['rejected_names']), (1, 0, 1))
        with self.assertRaises(ValueError):
            self.value_report(rejected_names=1)

    def test_inconsistent_value_reports(self):
        for changes in (dict(borrowed=8, returned=8), dict(value_sizes=0), dict(read_success=2),
                        dict(value_missing=1), dict(size_success=0, value_more_data=1),
                        dict(value_reads=0, read_success=0), dict(value_errors=1),
                        dict(returned=8), dict(stage=17), dict(last_op=6)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.value_report(**changes)

    def test_version_and_size_are_paired(self):
        for abi, size in [(1, 160), (2, 128), (3, 160)]:
            with self.subTest(abi=abi), self.assertRaises(ValueError):
                R.decode(struct.pack('<4I', 0x4745524a, abi, size, 64) + bytes(size - 16))

    def test_open_query_enum_close(self):
        self.assertEqual(self.decode()['live'], 0)

    def test_exit_drain_is_not_a_java_call(self):
        r = self.decode(drained=1, requests=3, completed=3, resolved=3, acquired=3,
                        retired=3, last_op=4, stage=12)
        self.assertEqual((r['drained'], r['closed']), (1, 1))

    def test_os_error_is_returned_to_java(self):
        r = self.decode(requests=1, completed=1, resolved=1, acquired=1, retired=1,
                        borrowed=2, returned=2, opened=0, open_errors=1, close_calls=0,
                        closed=0, peak=0, queries=0, enums=0, enum_success=0,
                        last_op=1, last_status=2, stage=7)
        self.assertEqual((r['completed'], r['last_status']), (1, 2))

    def test_failed_close_stays_owned_until_drain(self):
        r = self.decode(close_calls=2, close_errors=1, drained=1, last_status=6)
        self.assertEqual((r['closed'], r['live']), (1, 0))

    def test_malformed_size_or_version(self):
        for raw in (bytes(64), bytes(128), struct.pack('<4I', 0x4745524a, 2, 128, 64) + bytes(112)):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                R.decode(raw)

    def test_unbalanced_lifetimes(self):
        for name, value in [('retired', 3), ('opened', 2), ('live', 1), ('returned', 4),
                            ('drained', 2), ('peak', 0), ('closed', 0), ('enum_success', 2),
                            ('resolved', 3), ('last_op', 5), ('stage', 13), ('bad_spans', 1)]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.decode(**{name: value})

    def test_cannot_invent_a_success_without_call_or_lease(self):
        for changes in (dict(borrowed=4, returned=4), dict(enums=0, enum_success=0),
                        dict(queries=0), dict(close_calls=0, closed=0, live=1)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.decode(**changes)


class RegistrySource(unittest.TestCase):
    def setUp(self):
        self.request = dict(verified=True, actual_build='a', actual_PE='b', namespace='n',
                            call=deepcopy(R.ORIGINAL_CALL), call_implemented=False, main_observations=3,
                            additional_diagnostics=2, distinct_processes=5)
        self.layout = dict(verified=True, layouts=deepcopy(R.LAYOUTS))
        self.samples = [dict(verified=True, actual_build='a', actual_PE='b', main_called=True,
                             latest_proxy_committed=True, latest_proxy_initialized=True,
                             original_Context=dict(kind=20, PC=167, UID=223573, depth=0),
                             version=dict(unsupported=1, invalid=0),
                             library=dict(last_module='advapi32')) for _ in range(3)]
        methods = [dict(UID=223806, holder=R.NATIVE, name='invokeInt',
                        descriptor='(Lcom/sun/jna/Function;JI[Ljava/lang/Object;)I',
                        source='527878811901063e116e0e9ac5ae41c4fccd73405931a821ec913f9c2cb4f922'),
                   dict(UID=522809, holder='oshi/hardware/platform/windows/WindowsCentralProcessor',
                        selected=True, name='queryProcessorId'),
                   dict(UID=225642, holder=R.ADVAPI + 'Util', selected=True, name='registryGetKeys')]
        declarations = []
        for uid, name, suffix, args, count in R.METHODS:
            methods.append(dict(UID=uid, holder=R.ADVAPI, name=name, descriptor='(' + R.KEY + args + ')I',
                                source='8c34c77a165ba8add6361454b99fca929a5137a751ab3bab91defe5ed2add26a'))
            arguments = [kind + ' value' for kind in R.WINDOWS_TYPES[name + suffix]]
            declarations.append(name + suffix + '(\n' + ',\n'.join(arguments) + '\n);\n')
        self.header = ''.join(declarations).encode()
        ids = {R.NATIVE: 26943, R.ADVAPI: 27287, 'java/lang/Integer': 4556, 'com/sun/jna/Function': 26923}
        ids.update({'com/sun/jna/' + key: val['id'] for key, val in R.LAYOUTS.items()})
        self.source = dict(verified=True, actual_parent='a', actual_PE='b', namespace='n',
                           processor_paths=[R.PATH], classes=ids, methods=methods)

    def qualify(self):
        return R.qualify(self.request, self.source, self.layout, self.header, self.samples)

    def test_cpu_provider(self):
        self.assertEqual(self.qualify()['exports'],
                         ['RegOpenKeyExW', 'RegCloseKey', 'RegQueryInfoKeyW', 'RegEnumKeyExW', 'RegQueryValueExW'])

    def use_value_source(self):
        self.request.update(call=deepcopy(R.VALUE_CALL), observations=dict(a='a', b='b', c='c'),
                            diagnostics=dict(d='d', e='e'), observed_size_request=True,
                            observed_data_buffer=False, API_executed=False, compiler_requests=[])
        for sample in self.samples:
            sample['registry'] = dict(opened=2, closed=2, live=0, queries=1, enum_success=32,
                                      requests=36, completed=36, unsupported=0)
        pointer = self.source['methods'][-1]
        additions = [dict(pointer, UID=uid, descriptor='(' + R.KEY + R.VALUE_ARGS + arg + R.REF + ')I')
                     for uid, arg in [(225496, '[C'), (225498, R.REF)]]
        self.source['methods'].extend(additions)

        def reader(uid, name, targets):
            return dict(UID=uid, name=name, calls=[
                dict(name=R.VALUE_NAME, owner=R.ADVAPI, descriptor=m['descriptor'], interface=True)
                for m in targets])

        self.source['uses'] = [dict(UID=522809, constants=list(R.VALUE_NAMES)),
                               reader(225594, 'registryGetStringValue', [pointer, pointer]),
                               reader(225607, 'registryGetIntValue', additions)]

    def test_size_query_with_string_and_integer_readers(self):
        self.use_value_source()
        self.assertEqual(self.qualify()['original_call'], R.VALUE_CALL)

    def test_size_query_requires_null_data_and_distinct_diagnostics(self):
        self.use_value_source()
        self.request['call']['types'][4] = self.request['call']['types'][3]
        with self.assertRaises(ValueError):
            self.qualify()
        self.use_value_source()
        self.request['diagnostics']['d'] = 'c'
        with self.assertRaises(ValueError):
            self.qualify()

    def test_value_query_follows_successful_enumeration(self):
        self.use_value_source()
        self.samples[0]['registry']['enum_success'] = 0
        with self.assertRaises(ValueError):
            self.qualify()

    def test_mismatched_cpu_value_or_overload(self):
        self.use_value_source()
        self.source['uses'][0]['constants'].pop()
        with self.assertRaises(ValueError):
            self.qualify()
        self.source['uses'][0]['constants'].append('~MHz')
        self.source['uses'][2]['calls'][1]['descriptor'] = self.source['uses'][1]['calls'][1]['descriptor']
        with self.assertRaises(ValueError):
            self.qualify()

    def test_value_query_windows_byte_pointer(self):
        self.use_value_source()
        self.header = self.header.replace(b'LPBYTE value', b'LPDWORD value')
        with self.assertRaises(ValueError):
            self.qualify()

    def test_different_call_shapes(self):
        for change in (dict(module='Kernel32'), dict(flags=0), dict(export='RegOpenKeyExA'),
                       dict(types=[]), dict(argument_count=4)):
            self.request['call'] = dict(R.ORIGINAL_CALL, **change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.qualify()

    def test_stale_parent_or_observation(self):
        self.samples[-1]['actual_PE'] = 'different'
        with self.assertRaises(ValueError):
            self.qualify()
        self.samples[-1]['actual_PE'] = 'b'
        self.source['actual_parent'] = 'old'
        with self.assertRaises(ValueError):
            self.qualify()

    def test_mismatched_layout(self):
        self.layout['layouts']['NativeString$StringMemory']['offsets']['peer'] = 8
        with self.assertRaises(ValueError):
            self.qualify()

    def test_only_known_cpu_path(self):
        self.source['processor_paths'] = ['unrelated']
        with self.assertRaises(ValueError):
            self.qualify()

    def test_missing_or_mismatched_signature(self):
        self.source['methods'][-1]['descriptor'] = '()I'
        with self.assertRaises(ValueError):
            self.qualify()

    def test_mismatched_windows_arity(self):
        self.header = self.header.replace(b'RegCloseKey(\n', b'RegCloseKey(\nextra\n')
        with self.assertRaises(ValueError):
            self.qualify()

    def test_wrong_pointer_type_at_the_same_arity(self):
        self.header = self.header.replace(b'PHKEY value', b'HKEY value')
        with self.assertRaises(ValueError):
            self.qualify()

    def test_cannot_attach_twice(self):
        with self.assertRaises(ValueError):
            R.project(R.SERVICE + '\nEND\n', '\nEND\n', self.qualify())
