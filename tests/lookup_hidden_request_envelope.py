"""Check the diagnostic envelope independently of Java instruction qualification."""
import importlib.util
from pathlib import Path
import struct
import unittest


spec = importlib.util.spec_from_file_location(
    'lambdaform_envelope', Path(__file__).resolve().parents[1] / 'scripts/lookup-hidden-request-source.py')
REQUEST = importlib.util.module_from_spec(spec)
spec.loader.exec_module(REQUEST)


def envelope(family, coder=0):
    name = ('java/lang/invoke/LambdaForm$' + family).encode('utf-16le' if coder else 'latin1')
    header = bytearray(256)
    payload = bytes.fromhex('cafebabe000000410001')
    size = len(payload)
    struct.pack_into('<8I4Q', header, 0, 0x31515242, 2, 256, 4925, 20, 57, 47313, 114, 0, size, 1, 10)
    struct.pack_into('<6IQ', header, 64, 0, 1, 1, 0, 1, 0, size)
    struct.pack_into('<10Q', header, 96, 0, 8, 16, 24, 0, size, 0, 1, 10, 32)
    struct.pack_into('<4I', header, 176, 4925, coder, len(name), 1)
    header[192:192+len(name)] = name
    return bytes(header) + payload


class BootstrapRequests(unittest.TestCase):
    def test_preserve_each_family_in_both_encodings(self):
        for name in ('MH', 'DMH', 'BMH'):
            for coder in (0, 1):
                with self.subTest(family=name, coder=coder):
                    data = envelope(name, coder)
                    request, payload = REQUEST.decode(data)
                    self.assertEqual(request['name']['text'], 'java/lang/invoke/LambdaForm$' + name)
                    self.assertEqual(payload, data[256:])
                    self.assertEqual(request['failure_context']['depth'], 114)
                    self.assertTrue(request['clean_Context_not_claimed'])
                    self.assertFalse(request['full_game_ready'])

    def test_name_must_match_exactly(self):
        for name in ('BM', 'bmh', 'BMH0', 'BMH\0', 'XMH'):
            with self.subTest(family=name), self.assertRaises(ValueError):
                REQUEST.decode(envelope(name))

    def test_bmh_preserves_all_envelope_checks(self):
        data = envelope('BMH')
        for offset in (12, 20, 56, 88, 120, 176, 188, 255, 263):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                REQUEST.decode(data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:])
        with self.assertRaises(ValueError):
            REQUEST.decode(data[:-1])


if __name__ == '__main__':
    unittest.main()
