"""Source-only VRG1 integration/inverse and admission guards; no native tools."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import re
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result
S = module('record_guard_source_tests', ROOT/'scripts/vulkan-record-guard-source.py')
F = module('record_guard_original_frame', ROOT/'scripts/vulkan-frame-owner-source.py')
E = module('record_guard_repaired_lower', ROOT/'scripts/vulkan-error-output-owner-source.py')
BASE = (ROOT/'native/providers/vulkan_render_owner.asm.inc').read_text()
FRAME = (ROOT/'native/providers/vulkan_frame_owner_v2.asm.inc').read_text()
GUARD = S.KERNEL.read_text()


class SourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old, _ = E.assembly(BASE, FRAME, inherited_renderer=F, legacy_signatures=True)
        cls.text, cls.proof = S.assembly(BASE, FRAME, GUARD, frame_renderer=F, error_renderer=E, legacy_signatures=True)

    def render(self, **changes):
        args = dict(original_base=BASE, original_frame=FRAME, guard=GUARD,
                    frame_renderer=F, error_renderer=E, legacy_signatures=True)
        args.update(changes)
        return S.assembly(**args)

    def test_three_seam_whole_combined_inverse(self):
        text = self.text[:-len('\n'+GUARD+'\nEND\n')]+'END\n'
        for seam in reversed(S.SEAMS):
            text = S._once(text, seam[2], seam[1])
        self.assertEqual(text, self.old)
        self.assertEqual(self.proof['changed_old_functions'], ['vf_header','vf_enter','boom_vulkan_frame_owner_init'])
        self.assertTrue(self.proof['complete_old_repaired_source_inverse'])

    def test_exact_original648_legacy_combined_authority(self):
        self.assertEqual(S.sha(self.old), 'c36cc13676b2a44965610e83f14ac1faba8bbf714ec1e113289f794498d1c46c')
        self.assertEqual(self.proof['old_repaired_combined_SHA256'], S.sha(self.old))

    def test_both_explicit_legacy_choices_preserve_old_signatures(self):
        for legacy in (False, True):
            text, proof = self.render(legacy_signatures=legacy)
            old, _ = E.assembly(BASE, FRAME, inherited_renderer=F, legacy_signatures=legacy)
            publics = set(re.findall(r'^PUBLIC (\w+)$', text, re.M))
            self.assertEqual(publics-set(re.findall(r'^PUBLIC (\w+)$', old, re.M)), S.EXPORTS)
            self.assertTrue(proof['old_public_signatures_unchanged'])

    def test_repaired_base_prefix_is_byte_exact(self):
        self.assertEqual(self.text.split('; V2 extension follows', 1)[0], self.old.split('; V2 extension follows', 1)[0])
        p = self.proof['inherited_error_output_proof']
        self.assertTrue(p['complete_old_combined_source_inverse'])
        self.assertTrue(p['base_repair']['complete_original_source_inverse'])

    def test_all_unchanged_frame_functions_keep_full_source(self):
        for name in re.findall(r'^VF_FRAME (\w+),', FRAME, re.M):
            if name not in ('vf_enter','boom_vulkan_frame_owner_init'):
                self.assertEqual(S._frame(self.text, name), S._frame(self.old, name))

    def test_release_only_bypasses_live_guard_not_original_entry_protocol(self):
        old = S._frame(FRAME, 'vf_enter')
        expected = old.replace('vf_enter_', 'vrg_re_').replace('VF_FRAME vf_enter,', 'VF_FRAME vrg_release_enter,').replace('VF_RETURN vf_enter,', 'VF_RETURN vrg_release_enter,')
        self.assertEqual(S._frame(GUARD, 'vrg_release_enter'), expected)
        self.assertIn('lock cmpxchg DWORD PTR [rbx+20],edx', expected)
        self.assertIn('cmp DWORD PTR [rbx+168],0', expected)

    def test_all_lifecycle_mutators_use_live_guard_gate(self):
        for name in self.proof['contract']['all_inherited_mutators_use_vf_enter']:
            self.assertIn(' call vf_enter\n', S._frame(self.text, 'boom_vulkan_frame_owner_'+name))
        enter = S._frame(self.text, 'vf_enter')
        self.assertLess(enter.index('cmp QWORD PTR [rbx+184],0'), enter.index('lock cmpxchg'))
        self.assertEqual(S._frame(self.text, 'boom_vulkan_frame_owner_status'), S._frame(self.old, 'boom_vulkan_frame_owner_status'))

    def test_new_stamp_is_explicit_and_old_unextended_instances_rejected(self):
        self.assertEqual(self.text.count('cmp DWORD PTR [rcx+232],031475256h'), 1)
        self.assertIn('cmp DWORD PTR [rcx+236],1', self.text)
        self.assertTrue(self.proof['old_unextended_Sidecar_rejected'])
        self.assertEqual(S.ABI['sidecar_version'], 2)

    def test_monotonic_counter_not_reset_on_attach_close(self):
        for name in ('attach','close'):
            body = S._frame(self.text, 'boom_vulkan_frame_owner_'+name)
            self.assertNotIn('[rbx+176]', body)
        acquire = S._frame(GUARD, 'boom_vulkan_frame_record_acquire')
        self.assertIn('mov edx,0FFFFFFFFh\n cmp rax,rdx\n jae vrg_acquire_bad', acquire)
        self.assertLess(acquire.index('jae vrg_acquire_bad'), acquire.index('inc QWORD PTR [rbx+176]'))
        self.assertEqual(S.ABI['maximum_sequence'], 0xFFFFFFFE)

    def test_complete_Frame128_origin_map_covers_reserved_bytes(self):
        ranges = []
        for row in S.FRAME_ORIGINS:
            ranges += list(range(row['offset'], row['offset']+row['bytes']))
        self.assertEqual(ranges, list(range(128)))
        for off in (352,360,368,376):
            self.assertIn('cmp QWORD PTR [rcx+'+str(off)+'],0', GUARD)
        self.assertIn('mov r8,[rdx+136]', GUARD)
        self.assertIn('mov r9,[rdx+r8*8+1080]', GUARD)

    def test_acquire_compares_input_then_copies_only_canonical_Frame(self):
        acquire = S._frame(GUARD, 'boom_vulkan_frame_record_acquire')
        self.assertLess(acquire.index('call vrg_equal_frame'), acquire.index('inc QWORD PTR [rbx+176]'))
        self.assertIn('lea rcx,[r14+64]\n lea rdx,[rbx+256]\n mov r8d,128\n call vf_copy', acquire)
        self.assertNotIn('mov rdx,r13\n mov r8d,128\n call vf_copy', acquire)

    def test_overlap_checks_before_any_lease_or_output_write(self):
        acquire = S._frame(GUARD, 'boom_vulkan_frame_record_acquire')
        self.assertEqual(acquire.count('call vf_output'), 2)
        self.assertIn('mov rcx,r13\n mov edx,128\n mov r8,r14\n mov r9d,192\n call vf_disjoint', acquire)
        self.assertLess(acquire.index('call vf_disjoint'), acquire.index('mov [rbx+184],r15'))
        self.assertLess(acquire.index('call vrg_canonical_frame'), acquire.index('mov rcx,r14\n mov edx,192\n call vf_zero'))

    def test_release_zero_wrong_and_empty_guard_are_errors(self):
        release = S._frame(GUARD, 'boom_vulkan_frame_record_release')
        self.assertIn('mov rdx,r13\n mov r8d,192\n call vf_output\n test eax,eax\n jz vrg_release_args', release)
        self.assertIn('cmp QWORD PTR [rbx+184],0\n je vrg_release_state', release)
        self.assertIn('cmp [r13+24],rax\n jne vrg_release_bad', release)
        self.assertLess(release.index('call vrg_canonical_frame'), release.index('mov QWORD PTR [rbx+184],0'))

    def test_release_binds_whole_packet_across_equal_sequence_owners(self):
        release = S._frame(GUARD, 'boom_vulkan_frame_record_release')
        self.assertIn('cmp [r13+16],rbx\n jne vrg_release_bad', release)
        self.assertIn('lea rcx,[r13+64]\n lea rdx,[rbx+256]\n call vrg_equal_frame', release)
        for off in (0,4,8,12,32,40,48,52,56):
            pattern = 'cmp DWORD PTR [r13]' if off == 0 else '[r13+'+str(off)+']'
            self.assertIn(pattern, release)
        self.assertEqual(S.ABI['release_argument'], 'const Guard192 pointer')
        self.assertNotRegex(release, r'(?m)^ mov (?:QWORD PTR |DWORD PTR )?\[r13')

    def test_lease_only_unlocked_after_epoch_thread_child_canonical_checks(self):
        release = S._frame(GUARD, 'boom_vulkan_frame_record_release')
        for field in (192,200,208,216,224):
            self.assertIn('cmp [rbx+'+str(field)+'],', release)
        clear = release.index('mov QWORD PTR [rbx+184],0')
        self.assertLess(release.index('call vf_child'), clear)
        self.assertLess(release.index('call vrg_canonical_frame'), clear)
        self.assertNotIn('mov QWORD PTR [rbx+128],0', release)

    def test_no_Vulkan_queue_context_callbacks_or_global_mutable_state(self):
        self.assertNotIn('call QWORD PTR', GUARD)
        self.assertNotIn('.data', GUARD.lower())
        self.assertEqual(set(re.findall(r'^PUBLIC (\w+)$', GUARD, re.M)), S.EXPORTS)
        self.assertEqual(self.proof['new_persistent_roots'], [])
        for key in ('machine_verified','native_verified','original_Java_adapter','full_game_ready'):
            self.assertFalse(self.proof[key])

    def test_bad_old_frame_reserved_use_or_header_change_rejected(self):
        for text in (FRAME+' mov QWORD PTR [rbx+184],0\n', FRAME.replace('mov DWORD PTR [rbx+100],16', 'mov DWORD PTR [rbx+100],15')):
            with self.assertRaises(ValueError):
                self.render(original_frame=text)

    def test_weakened_guard_or_wrong_packet_width_rejected(self):
        for text in (GUARD.replace('mov r8d,16', 'mov r8d,15', 1),
                     GUARD.replace('jz vrg_acquire_bad', 'jnz vrg_acquire_bad', 1),
                     GUARD.replace('cmp [rbx+208],rax','cmp [rbx+208],rcx')):
            with self.assertRaises(ValueError):
                self.render(guard=text)

    def test_unknown_envelopes_or_legacy_option_rejected(self):
        for text in (GUARD+'END\n', GUARD.replace('\n','\r\n'), GUARD+'\0'):
            with self.assertRaises(ValueError):
                self.render(guard=text)
        with self.assertRaises(ValueError):
            self.render(legacy_signatures=1)

    def test_pure_source_no_file_or_process_operation(self):
        before = copy.deepcopy(S.ABI)
        with patch.object(Path, 'open', side_effect=AssertionError('pure source I/O')), \
                patch('subprocess.Popen', side_effect=AssertionError('pure source tool invocation')):
            actual, proof = self.render()
        self.assertEqual(actual, self.text)
        self.assertEqual(proof, self.proof)
        self.assertEqual(S.ABI, before)

    def test_output_cannot_use_formal_tree(self):
        with self.assertRaisesRegex(ValueError, 'Fresh ignored'):
            S.main(['--output', str(ROOT/'native/guard-generated.asm')])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--receipt', type=Path)
    a = p.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    if a.receipt:
        target = a.receipt.resolve()
        S.require(any(target.is_relative_to(ROOT/n) for n in ('.boom','target','dist')) and not target.exists(), 'Fresh ignored receipt required')
        target.parent.mkdir(parents=True,exist_ok=True)
        target.write_text(json.dumps(dict(verified=result.wasSuccessful(),cases=result.testsRun,failures=len(result.failures),errors=len(result.errors),
            source_only=True,source=S.artifact(S.__file__),kernel=S.artifact(S.KERNEL),tests=S.artifact(__file__),
            ML_LINK_Native_GPU_Guest_Git=False),indent=2)+'\n',encoding='utf-8')
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
