"""Check Java retry control flow and the two Memory arguments independently of the OS."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import unittest

import jna_invoke_int_source as version


path = Path(__file__).resolve().parents[1] / 'scripts/jna-processor-query-source.py'
spec = importlib.util.spec_from_file_location('processor_query', path)
Q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(Q)


class ProcessorQuery(unittest.TestCase):
    def setUp(self):
        base = version.InvokeIntContract()
        base.setUp()
        self.prior = base.proof
        self.calls = [dict(self.prior['request'], request_index=i, current_metadata=[999, 1000])
                      for i in range(1, 4)]
        self.calls.append(dict(self.calls[0], request_index=4, function_name=Q.API,
                               argument_types=[4, 7, 7], relation=65535, buffer_bytes=1,
                               length_cell_bytes=4, different_Memory=True, pointers_retained=False))

    def test_only_the_fourth_call_is_a_size_request(self):
        request = Q.first_query(self.calls, self.prior, 7)
        self.assertEqual(request['argument_types'], [4, 7, 7])
        for i in range(4):
            calls = deepcopy(self.calls)
            calls[i]['request_index'] = 1 if i else 4
            with self.subTest(index=i), self.assertRaises(ValueError):
                Q.first_query(calls, self.prior, 7)

    def test_processor_abi_cannot_reuse_the_version_layout(self):
        for key, value in [('function_name', 'GetLogicalProcessorInformation'),
                           ('argument_types', [4, 6, 6]), ('argument_types', [7, 4, 7]),
                           ('argument_count', 2), ('caller_PC', 7), ('current_metadata', [900, 1000]),
                           ('relation', 0), ('buffer_bytes', 0), ('length_cell_bytes', 8),
                           ('different_Memory', False), ('passed_flags', 1), ('peer_matches', False)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                Q.first_query(self.calls[:3] + [dict(self.calls[3], **{key: value})], self.prior, 7)

    def test_inherited_memory_fields(self):
        origin = dict(loader='vanilla-application', source_id=Q.F.J.JAR, sha256='a' * 64)
        memory = dict(id=7, name=Q.F.MEMORY, origin=origin)
        pointer = dict(id=8, name=Q.F.POINTER, origin=origin)
        fields = [dict(member=dict(name=name, owner=owner, descriptor='J', access=4),
                       storage_bytes=8, offset=offset, reference=False)
                  for name, owner, offset in [('peer', 8, 8), ('size', 7, 16)]]
        data = {'class': 7, 'payload_bytes': 24, 'reference_prefix': 1,
                'fields': [dict(member=dict(owner=7, name='cleanable')), *fields]}
        layout = dict(name=memory['name'], class_id=7, source_sha256=origin['sha256'],
                      defining_loader=origin['loader'], candidate=data, diagnostic=None)
        self.assertEqual(Q.memory_layout(memory, pointer, layout)['size'], 16)
        for key, value in [('reference', True), ('storage_bytes', 4), ('offset', 0)]:
            bad = deepcopy(layout)
            bad['candidate']['fields'][1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                Q.memory_layout(memory, pointer, bad)

    def test_insufficient_buffer_retries_the_allocation(self):
        code = bytes.fromhex('bb0001 b20002 1a 2c 2b b900030400 9a0016 b20002 b900040100 '
                             '3e 1d 107a 9f0004 bf a7ffdf b1')
        self.assertEqual(Q.retry_path(code, 9, 20),
                         dict(query=9, get_last_error=20, error=122, retry=0, success=36))
        for index, value in [(7, 43), (14, 153), (19, 7), (28, 123), (29, 160), (35, 0xe2)]:
            bad = bytearray(code)
            bad[index] = value
            with self.subTest(offset=index), self.assertRaises(ValueError):
                Q.retry_path(bytes(bad), 9, 20)
