"""Portable report-decoder/entry-projection tests; byte fixtures are not VM runs."""
import copy
import importlib.util
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


R = load('missing_observation_report', ROOT / 'tests/class_resolution_missing_report.py')
E = load('missing_observation_entry', ROOT / 'tests/class_resolution_missing_entry.py')


class ObservationTests(unittest.TestCase):
    def setUp(self):
        self.case = dict(UID=7, PC=3, row=0, loader=2, before_kind=0, expected_kind=16,
                         pending=0, force_null_opaque=True, positive=True)
        self.spec = dict(qualification_is_test_fixture_only=True, production_profile_bound=False,
                         cases=[self.case], report_bytes=576)
        self.plan = dict(rows48=[dict(internal_name='p/Missing', binary_name='p.Missing', internal_length=9, binary_length=9)])
        self.known = dict(boom_layout4583=0x400, boom_layout4499=0x300)
        self.raw = bytearray(576)
        struct.pack_into('<4I', self.raw, 0, 0x46434c52, 1, 576, 1)
        struct.pack_into('<4I2Q', self.raw, 16, 20, 122, 50646, 0, 0, 0)
        self.raw[48:80] = self.raw[16:48]
        struct.pack_into('<I', self.raw, 80, 1)
        struct.pack_into('<4I', self.raw, 128, 0, 0, 2, 16)
        struct.pack_into('<4I2Q', self.raw, 144, 0, 3, 7, 0, 0, 0)
        struct.pack_into('<4I2Q', self.raw, 176, 16, 3, 7, 0, 0x1000, 0)
        struct.pack_into('<3Q', self.raw, 216, 0x140000400, 0x2000, 0x140000300)
        struct.pack_into('<2I', self.raw, 272, 9, 9)
        self.raw[288:306] = 'p/Missing'.encode('utf-16-le')
        self.raw[416:434] = 'p.Missing'.encode('utf-16-le')
    def verify(self): return R.verify(bytes(self.raw), self.spec, self.plan, self.known)

    def test_positive_decoder_does_not_claim_production_or_full_game(self):
        before = bytes(self.raw)
        result = self.verify()
        self.assertEqual(bytes(self.raw), before)
        self.assertEqual(result['construction_cases'], 1)
        self.assertFalse(result['production_profile_bound'])
        self.assertFalse(result['full_game_ready'])

    def test_original_main_context_and_pending_cannot_be_overwritten(self):
        self.raw[48] ^= 1
        with self.assertRaises(ValueError): self.verify()
        self.raw[48] ^= 1
        struct.pack_into('<Q', self.raw, 192, 0)
        with self.assertRaises(ValueError): self.verify()

    def test_missing_cause_wrong_message_and_callback_failure_are_rejected(self):
        for at, value in [(224, 0), (416, 0x1234), (240, 7)]:
            saved = bytes(self.raw)
            struct.pack_into('<Q' if at == 224 else '<I', self.raw, at, value)
            with self.assertRaises(ValueError): self.verify()
            self.raw[:] = saved

    def test_global_negative_with_high_pending_preserves_every_other_byte(self):
        self.case.update(positive=False, negative_case='high_pending', pending=1 << 32, expected_kind=0)
        struct.pack_into('<I', self.raw, 140, 0)
        struct.pack_into('<4I2Q', self.raw, 144, 0, 3, 7, 0, 1 << 32, 0)
        self.raw[176:208] = self.raw[144:176]
        self.raw[216:] = bytes(len(self.raw) - 216)
        self.assertEqual(self.verify()['guarded_negative_cases'], 1)
        self.raw[196] ^= 1
        with self.assertRaises(ValueError): self.verify()

    def test_production_claim_and_partial_report_fail(self):
        self.spec['production_profile_bound'] = True
        with self.assertRaises(ValueError): self.verify()
        self.spec['production_profile_bound'] = False
        self.raw.pop()
        with self.assertRaises(ValueError): self.verify()

    def test_entry_projection_keeps_entire_original_source_and_game_return(self):
        old = 'option casemap:none\n.code\n call boom_vm_call_game_main\n test eax,eax\n ret\nEND\n'
        text, proof = E.project_entry(old)
        self.assertEqual(text.replace(proof['after'], proof['before']).replace(proof['imports'], ''), old)
        self.assertTrue(proof['return_value_preserved'])
        self.assertFalse(proof['original_Main_Context_writes'])
        with self.assertRaises(ValueError): E.project_entry(old + old)
        with self.assertRaises(ValueError): E.project_entry(old.replace('boom_vm_call_game_main', 'invented'))

    def test_generator_uses_a_real_top_level_context_and_bounded_asm_lines(self):
        rows = [dict(internal_offset=i * 2, internal_length=1, binary_offset=i * 2 + 1,
                     binary_length=1, negative_proof_qualified=0) for i in range(3)]
        shims = [dict(label='fixture_shim_' + str(i), row=i % 3,
                      original_sites=[dict(UID=i + 1, PC=0)] + ([dict(UID=i + 9, PC=0)] if i < 4 else []))
                 for i in range(8)]
        plan = dict(schema='original_replay_missing_Class_bindings_v1', verified=True,
                    closed_source_profile_qualified=0, production_profile_bound=False,
                    rows48=rows, shims=shims, actual_original_call_sites=12, UTF16_units=[65] * 180)
        names = ['CNFE_String', 'NCDFE_String', 'Throwable_initCause', 'Throwable_getCause', 'Throwable_getMessage']
        callbacks = {key: dict(method_id=i + 1, access=0x21) for i, key in enumerate(names)}
        asm, spec = E.assembly(plan, callbacks)
        self.assertIn('mov DWORD PTR [rsi+12],0', asm)
        self.assertNotIn('mov DWORD PTR [rsi+12],2', asm)
        self.assertLess(max(map(len, asm.splitlines())), 200)
        self.assertEqual(len(spec['cases']), 21)
        self.assertTrue(spec['qualification_is_test_fixture_only'])
        self.assertFalse(spec['production_profile_bound'])


if __name__ == '__main__': unittest.main()
