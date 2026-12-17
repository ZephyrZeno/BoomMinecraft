"""Win64 Psapi layout, request binding and ownership accounting."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_performance_info', Path(__file__).resolve().parents[1] / 'scripts/jna-performance-info.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


HEADER = b"""
typedef struct _PERFORMANCE_INFORMATION {
    DWORD cb;
    SIZE_T CommitTotal; SIZE_T CommitLimit; SIZE_T CommitPeak;
    SIZE_T PhysicalTotal; SIZE_T PhysicalAvailable; SIZE_T SystemCache;
    SIZE_T KernelTotal; SIZE_T KernelPaged; SIZE_T KernelNonpaged; SIZE_T PageSize;
    DWORD HandleCount; DWORD ProcessCount; DWORD ThreadCount;
} PERFORMANCE_INFORMATION, *PPERFORMANCE_INFORMATION;
BOOL WINAPI GetPerformanceInfo(PPERFORMANCE_INFORMATION pPerformanceInformation, DWORD cb);
"""


def request():
    base = dict(verified=True, actual_build='exe', actual_PE='linked', namespace='classes')
    entry = dict(name='GetPerformanceInfo', descriptor=S.SIGNATURE, uid=55)
    captures = [dict(base, call=deepcopy(S.CALL), only_observed_request_metadata=True,
                     code_or_Context_or_Java_fields_written=False, execution=dict(path=p), exit_code=70)
                for p in ('run1', 'run2')]
    link = dict(base, route=dict(verified=True, entries=[entry]), observed_calls=['first', 'second'],
                request=deepcopy(S.CALL), OS_call_completed=False)
    return link, captures


def report(**values):
    row = dict.fromkeys(S.COUNTERS, 0)
    row.update(requests=1, completed=1, acquired=1, retired=1, resolved=1, borrowed=1,
               released=1, calls=1, successes=1, confirmed=1)
    row.update(values)
    return struct.pack('<20I', 0x49504a42, 1, 80, 104, *row.values())


class PerformanceInfo(unittest.TestCase):
    def test_structure_alignment(self):
        proof = S.qualify(HEADER, *request())
        self.assertEqual(proof['method'], 55)
        layout = proof['layout']
        self.assertEqual(layout['size'], 104)
        self.assertEqual([layout['offsets'][key] for key in
                          ('cb', 'CommitTotal', 'CommitLimit', 'PhysicalTotal', 'PageSize', 'ThreadCount')],
                         [0, 8, 16, 32, 80, 96])

    def test_incompatible_header(self):
        for old, new in [(b'SIZE_T', b'DWORD'), (b'CommitTotal', b'CommitLimit'),
                         (b'BOOL WINAPI', b'void WINAPI'), (b'DWORD cb)', b'WORD cb)'),
                         (b'DWORD ThreadCount;', b'DWORD ThreadCount; DWORD Extra;')]:
            with self.subTest(old=old, new=new), self.assertRaises(ValueError):
                S.layout(HEADER.replace(old, new))

    def test_duplicate_declaration(self):
        self.assertRaises(ValueError, S.layout, HEADER * 2)

    def test_incompatible_proxy(self):
        link, samples = request()
        link['route']['entries'][0]['descriptor'] = '(JI)I'
        self.assertRaises(ValueError, S.qualify, HEADER, link, samples)

    def test_independent_captures(self):
        link, samples = request()
        for group in (samples[:1], [samples[0]]*2):
            self.assertRaises(ValueError, S.qualify, HEADER, link, group)

    def test_different_call(self):
        for key, value in (('module', 'kernel32'), ('export', 'GetPerformanceInfoA'),
                           ('flags', 0), ('types', [None, None]), ('argument_count', 3)):
            link, samples = request()
            samples[1]['call'][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.qualify(HEADER, link, samples)

    def test_mixed_programs(self):
        for key in ('namespace', 'actual_build', 'actual_PE'):
            link, samples = request()
            samples[0][key] = 'other'
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.qualify(HEADER, link, samples)

    def test_reject_ambiguous_provider(self):
        proof = S.qualify(HEADER, *request())
        for shared in ('END\n', S.SERVICE + '\nEND\n', 'EXTERN GetPerformanceInfo:PROC\nEND\n'):
            self.assertRaises(ValueError, S.project, shared, '', proof)

    def test_success_and_non_matching_output(self):
        self.assertEqual(S.decode(report())['confirmed'], 1)
        self.assertEqual(S.decode(report(confirmed=0))['confirmed'], 0)

    def test_os_failure_returns_to_java(self):
        result = S.decode(report(confirmed=0, successes=0, failures=1))
        self.assertEqual((result['completed'], result['failures'], result['unsupported']), (1, 1, 0))

    def test_refusals_and_cleanup(self):
        data = report(requests=13, acquired=11, retired=11, resolved=10, invalid=5,
                      unsupported=7, span_errors=6)
        result = S.decode(data)
        self.assertEqual((result['calls'], result['borrowed'], result['released']), (1, 1, 1))

    def test_invalid_counters(self):
        for key in ('completed', 'requests', 'acquired', 'retired', 'resolved',
                    'borrowed', 'released', 'calls', 'successes'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.decode(report(**{key: 0}))
        for key in ('failures', 'span_errors', 'release_errors', 'tls_errors'):
            with self.subTest(key=key), self.assertRaises(ValueError):
                S.decode(report(**{key: 1}))

    def test_header_and_size(self):
        self.assertRaises(ValueError, S.decode, report()[:-1])
        for i in range(0, 16, 4):
            raw = bytearray(report())
            raw[i] ^= 1
            self.assertRaises(ValueError, S.decode, raw)


if __name__ == '__main__':
    unittest.main()
