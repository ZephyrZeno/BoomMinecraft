"""Check the PDH declarations, captured request and shutdown report."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'jna_pdh', Path(__file__).resolve().parents[1] / 'scripts/jna-pdh.py')
S = importlib.util.module_from_spec(spec)
spec.loader.exec_module(S)


HEADER = b"""
typedef LONG PDH_STATUS;
#define PDH_FUNCTION PDH_STATUS __stdcall
typedef HANDLE PDH_HQUERY;
typedef HANDLE PDH_HCOUNTER;
typedef struct _PDH_RAW_COUNTER {
    volatile DWORD CStatus;
    FILETIME TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
} PDH_RAW_COUNTER, *PPDH_RAW_COUNTER;
PDH_FUNCTION PdhOpenQueryW(_In_opt_ LPCWSTR source, _In_ DWORD_PTR user, _Out_ PDH_HQUERY *query);
PDH_FUNCTION PdhCloseQuery(_In_ PDH_HQUERY query);
PDH_FUNCTION PdhAddEnglishCounterW(_In_ PDH_HQUERY query, _In_ LPCWSTR path, _In_ DWORD_PTR user,
                                   _Out_ PDH_HCOUNTER *counter);
PDH_FUNCTION PdhAddCounterW(_In_ PDH_HQUERY query, _In_ LPCWSTR path, _In_ DWORD_PTR user,
                            _Out_ PDH_HCOUNTER *counter);
PDH_FUNCTION PdhRemoveCounter(_In_ PDH_HCOUNTER counter);
PDH_FUNCTION PdhCollectQueryData(_Inout_ PDH_HQUERY query);
PDH_FUNCTION PdhCollectQueryDataWithTime(_Inout_ PDH_HQUERY query, _Out_ LONGLONG *time);
PDH_FUNCTION PdhGetRawCounterValue(_In_ PDH_HCOUNTER counter, _Out_opt_ LPDWORD type,
                                  _Out_ PPDH_RAW_COUNTER value);
"""


def request():
    base = dict(verified=True, actual_build='exe', actual_PE='image', namespace='types')
    entries, rows = [], {}
    for i, (name, (_, args)) in enumerate(S.FUNCTIONS.items(), start=1):
        entry = dict(name=name.removesuffix('W'), descriptor='(' + args + ')I')
        entries.append(dict(entry, uid=i))
        rows[str(i)] = dict(entry, target=i)
    route = dict(verified=True, execution_inferred=False, entries=entries, declarations=rows)
    samples = [dict(base, call=deepcopy(S.CALL), only_observed_request_metadata=True,
                    code_or_Context_or_Java_fields_written=False, execution=dict(path=k))
               for k in ['first', 'second']]
    return dict(base, route=route, OS_call_completed=False), samples


def report(**values):
    row = dict.fromkeys(S.COUNTERS, 0)
    row.update(requests=4, acquired=4, resolved=4, retired=4, completed=4, open_calls=1,
               opened=1, close_calls=1, closed=1, add_calls=1, added=1, cascade=1,
               timed_collects=1, borrowed=4, returned=4, last_op=2, last_stage=7)
    row.update(values)
    return struct.pack('<36I', 0x48445042, 1, 144, 40, *row.values())


class Pdh(unittest.TestCase):
    def test_live_query(self):
        proof = S.qualify(HEADER, *request())
        self.assertEqual(proof['captures'], 2)
        self.assertEqual(proof['layout']['raw_bytes'], 40)
        self.assertEqual(proof['method'], 1)
        self.assertFalse(proof['API_executed'])
        self.assertEqual(len(proof['methods']), 8)

    def test_windows_widths_and_pointers(self):
        for old, new in [(b'DWORD_PTR', b'DWORD'), (b'PDH_HQUERY *query', b'PDH_HQUERY query'),
                         (b'LONGLONG FirstValue', b'LONG FirstValue'), (b'LPDWORD', b'DWORD'),
                         (b'LPCWSTR', b'LPCSTR'), (b'__stdcall', b'__cdecl')]:
            with self.subTest(old=old), self.assertRaises(ValueError):
                S.sdk(HEADER.replace(old, new, 1))

    def test_ambiguous_or_missing_export(self):
        for header in (HEADER.replace(b'PdhOpenQueryW', b'PdhOpenQueryA'),
                       HEADER + b'PDH_FUNCTION PdhCloseQuery(_In_ PDH_HQUERY query);'):
            self.assertRaises(ValueError, S.sdk, header)

    def test_mismatched_build_or_changed_execution(self):
        for patch in (dict(actual_build='x'), dict(namespace='x'), dict(actual_PE='x'),
                      dict(only_observed_request_metadata=False), dict(verified=False),
                      dict(code_or_Context_or_Java_fields_written=True)):
            link, samples = request()
            samples[1].update(patch)
            self.assertRaises(ValueError, S.qualify, HEADER, link, samples)

    def test_independent_captures(self):
        link, samples = request()
        for data in ([], samples[:1], [samples[0], samples[0]]):
            self.assertRaises(ValueError, S.qualify, HEADER, link, data)

    def test_function_module_and_argument_identity(self):
        for patch in (dict(flags=0), dict(module='other'), dict(export='PdhCloseQuery'),
                      dict(argument_count=2), dict(types=[None, None, None])):
            link, samples = request()
            samples[0]['call'].update(patch)
            self.assertRaises(ValueError, S.qualify, HEADER, link, samples)

    def test_same_signature_is_not_the_same_operation(self):
        link, samples = request()
        a = link['route']['declarations']['2']
        b = link['route']['declarations']['6']
        self.assertEqual(a['descriptor'], b['descriptor'])
        a['name'], b['name'] = b['name'], a['name']
        self.assertRaises(ValueError, S.qualify, HEADER, link, samples)

    def test_duplicate_method(self):
        link, samples = request()
        link['route']['entries'].append(deepcopy(link['route']['entries'][0]))
        self.assertRaises(ValueError, S.qualify, HEADER, link, samples)

    def test_foreign_assembly(self):
        proof = S.qualify(HEADER, *request())
        for text in ('END\n', S.SERVICE + '\nEND\n'):
            self.assertRaises(ValueError, S.project, text, '', proof)

    def test_close_cascades_or_removes_explicitly(self):
        self.assertEqual(S.decode(report())['cascade'], 1)
        row = S.decode(report(remove_calls=1, removed=1, cascade=0, timed_collects=0))
        self.assertEqual(row['removed'], 1)

    def test_drain_does_not_count_as_java_call(self):
        row = S.decode(report(timed_collects=0, reads=1, collects=1, drained=1))
        self.assertEqual(row['completed'], 4)
        self.assertRaises(ValueError, S.decode, report(drained=1))

    def test_os_status_is_not_an_adapter_error(self):
        row = S.decode(report(errors=1, last_status=0x800007D5, last_op=7))
        self.assertEqual(row['unsupported'], 0)
        self.assertEqual(row['errors'], 1)

    def test_reports_reject_unbalanced_handles_and_readers(self):
        for values in [dict(opened=2), dict(closed=0), dict(drained=2), dict(query_live=1),
                       dict(counter_live=1), dict(removed=1), dict(cascade=0), dict(returned=0),
                       dict(release_errors=1), dict(drain_errors=1), dict(retired=3), dict(resolved=3),
                       dict(rejected_handles=1), dict(errors=5), dict(span_errors=1),
                       dict(last_stage=8), dict(last_op=9)]:
            with self.subTest(values=values), self.assertRaises(ValueError):
                S.decode(report(**values))

    def test_header(self):
        self.assertRaises(ValueError, S.decode, report()[:-1])
        for i in range(0, 16, 4):
            raw = bytearray(report())
            raw[i] ^= 1
            self.assertRaises(ValueError, S.decode, raw)


if __name__ == '__main__':
    unittest.main()
