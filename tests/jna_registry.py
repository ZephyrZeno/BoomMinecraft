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
                   dict(UID=522809, selected=True, name='queryProcessorId'),
                   dict(UID=225642, selected=True, name='registryGetKeys')]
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
                         ['RegOpenKeyExW', 'RegCloseKey', 'RegQueryInfoKeyW', 'RegEnumKeyExW'])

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
