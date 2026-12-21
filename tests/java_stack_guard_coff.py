"""Verify stack checks at the original method's unwind range and relocation."""
import struct
import unittest

import java_stack_budget as fixture
from management_library import load


G = load('java-stack-guard-coff')


class Object:
    def __init__(self):
        code = bytes.fromhex('81790c80000000 7210 81790c00010000 730c e800000000 7205 ff410c 9090c3')
        self.data = {1: bytearray(code), 2: struct.pack('<3I', 0, len(code), 0), 3: b'\1\0\0\0'}
        self.public = {'boom_m72_body': ('boom_m72_body', 0, 1, 0x20, 2)}
        self.sections = {i: dict(id=i, name=name, size=len(self.data[i]), flags=0x60000020 if i == 1 else 0)
                         for i, name in enumerate(('.text', '.pdata', '.xdata'), 1)}
        self.refs = {1: [(19, 4, 4, (G.HELPER, 0, 0, 0, 2))],
                     2: [(i * 4, 3, 4, ('section', 0, s, 0, 3)) for i, s in enumerate((1, 1, 3))], 3: []}

    def relocations(self, section):
        return iter(self.refs[section['id']])

    def bytes(self, section, at, size):
        return bytes(self.data[section['id']][at:at + size])


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.obj = Object()
        self.expected = {'boom_m72_body': 'rcx'}

    def reject(self):
        self.assertRaises(ValueError, G.verify, self.obj, self.expected)

    def test_original_declarations(self):
        code = fixture.METHOD + fixture.LAMBDA
        _, policy = G.SOURCE.project(code, 2)
        self.assertEqual(G.declarations(code, policy), dict(self.expected, boom_m73_body='rbx'))
        policy['max_depth'] += 1
        self.assertRaises(ValueError, G.declarations, code, policy)

    def test_guard(self):
        result = G.verify(self.obj, self.expected)
        self.assertEqual(result['sites'], 1)
        self.assertEqual(result['registers'], dict(rcx=1))

    def test_register_and_entry_owner(self):
        self.expected['boom_m72_body'] = 'rbx'
        self.reject()
        self.expected = {'boom_m73_body': 'rcx'}
        self.reject()

    def test_relocation_identity_and_width(self):
        pos, kind, width, sym = self.obj.refs[1][0]
        for refs in [[], [(pos, 5, width, sym)], [(pos + 1, kind, width, sym)],
                     [(pos, kind, width, ('wrong', 0, 0, 0, 2))], self.obj.refs[1] * 2,
                     [(2, 4, 4, ('other', 0, 0, 0, 2)), *self.obj.refs[1]]]:
            self.obj.refs[1] = refs
            self.reject()

    def test_branch_or_addend_changed(self):
        for offset in [8, 13, 17, 19, 24, 25]:
            self.obj = Object()
            self.obj.data[1][offset] ^= 1
            self.reject()

    def test_failure_outside_frame_or_inside_prologue(self):
        self.obj.data[2] = struct.pack('<3I', 0, 30, 0)
        self.reject()
        self.obj = Object()
        self.obj.data[3] = b'\1\7\0\0'
        self.reject()
