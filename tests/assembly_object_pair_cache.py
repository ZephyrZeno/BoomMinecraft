"""Check both original outputs and reject malformed assembly cache records."""
from hashlib import sha256
import lzma
import unittest

from compact_assembly_pair import sample
from management_library import load

D = load('assembly-object-pair-cache')


def receipt(pair):
    digest = sha256(pair[0][:4] + bytes(4) + pair[0][8:]).hexdigest()
    return dict(object_bytes=len(pair[0]), object_sha256=[sha256(b).hexdigest() for b in pair],
                normalized_sha256=digest, paired_sha256=digest)


class ObjectPairTests(unittest.TestCase):
    def setUp(self):
        self.pair = (sample(3), sample(4))
        self.proof = receipt(self.pair)
        self.a, self.b = D.encode(self.pair, self.proof)

    def test_separate_timestamps_survive(self):
        self.assertEqual(D.restore(self.a, self.proof, 0), self.pair[0])
        self.assertEqual(D.restore(self.b, self.proof, 1), self.pair[1])
        self.assertRaises(ValueError, D.restore, self.a, self.proof, 1)

    def test_repeated_object_or_changed_body(self):
        for pair in ((self.pair[0],) * 2, (sample(7), sample(7, 0x90))):
            self.assertRaises(ValueError, D.encode, pair, receipt(pair))

    def test_reject_damaged_or_trailing_streams(self):
        for data in (self.a[:-1], self.a + self.b, self.a + b'x', b'bad stream' * 6):
            self.assertRaises(ValueError, D.restore, data, self.proof, 0)

    def test_wrong_bounds_and_index(self):
        for size in (True, -1, 1 << 32, len(self.pair[0]) - 1, len(self.pair[0]) + 1):
            self.assertRaises(ValueError, D.restore, self.a, dict(self.proof, object_bytes=size), 0)
        for side in (False, -1, 2):
            self.assertRaises(ValueError, D.restore, self.a, self.proof, side)

    def test_malformed_coff_even_when_digests_agree(self):
        first = self.pair[0]
        for bad in (bytes(len(first)), first[:-2], first + b'extra', b'XX' + first[2:]):
            self.assertRaises(ValueError, D.restore, lzma.compress(bad), receipt([bad, bad]), 0)

    def test_unverified_normalization(self):
        for key in ('paired_sha256', 'normalized_sha256'):
            self.assertRaises(ValueError, D.restore, self.a, {**self.proof, key: '0' * 64}, 0)
