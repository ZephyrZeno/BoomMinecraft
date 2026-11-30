"""Source-only publication guards/inverses; these tests never run Vulkan."""
from pathlib import Path
from types import SimpleNamespace
import copy
import importlib.util
import re
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result


S=module('Vulkan_error_output_source',ROOT/'scripts/vulkan-error-output-owner-source.py')
F=module('Vulkan_frozen_frame_source',ROOT/'scripts/vulkan-frame-owner-source.py')
BASE=(ROOT/'native/providers/vulkan_render_owner.asm.inc').read_bytes().decode('utf8')
FRAME=(ROOT/'native/providers/vulkan_frame_owner_v2.asm.inc').read_bytes().decode('utf8')


class Source(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.repaired,cls.proof=S.repair_base(BASE)

    def test_full_base_inverse(self):
        restored=self.repaired
        for edit in reversed(self.proof['edits']):
            self.assertEqual(restored.count(edit['after']),1)
            restored=restored.replace(edit['after'],edit['before'],1)
        self.assertEqual(restored,BASE)

    def test_complete_owned_outputs_publish_after_result(self):
        sites=self.proof['owned_creation_allocation_sites']
        self.assertEqual(len(sites),15)
        for site in sites:
            destination=site['destination'];offset=site['dispatch_offset']
            gate=(r' lea (?:r8|r9),\[rsp\+80\]\n call QWORD PTR \[rbx\+VKR_DISPATCH\+'
                  +str(offset)+r'\]\n VKR_RESULT \w+\n(?: mov DWORD PTR \[rbx\+248\],16\n)?'
                  +r' mov r10,\[rsp\+80\]\n mov \['+re.escape(destination)+r'\],r10\n')
            self.assertRegex(self.repaired,gate)

    def test_Map_only_success_is_mapping_ownership(self):
        before=' lea rax,[rbx+176]\n mov [rsp+40],rax\n call QWORD PTR [rbx+VKR_DISPATCH+336]'
        self.assertNotIn(before,self.repaired)
        self.assertIn(' call QWORD PTR [rbx+VKR_DISPATCH+336]\n VKR_RESULT vkr_read_vk_error\n mov r10,[rsp+80]\n mov [rbx+176],r10\n',self.repaired)
        old=BASE[BASE.index('VKR_FRAME vkr_cleanup,64'):BASE.index(' VKR_RETURN vkr_cleanup,64')]
        new=self.repaired[self.repaired.index('VKR_FRAME vkr_cleanup,64'):self.repaired.index(' VKR_RETURN vkr_cleanup,64')]
        self.assertEqual(old,new)

    def test_Acquire_index_is_DWORD_and_keeps_success_classification(self):
        self.assertIn('vkr_present_acquired:\n mov r10d,[rsp+80]\n mov [rbx+260],r10d\n',self.repaired)
        self.assertNotIn('mov [rbx+260],r10\n',self.repaired)
        self.assertIn(' test eax,eax\n jz vkr_present_acquired\n cmp eax,1000001003\n jne vkr_present_vk_error\n',self.repaired)

    def test_borrowed_images_are_bounded_before_publication(self):
        self.assertIn(' lea r8,[rsp+96]\n lea r9,[r15+150016]\n',self.repaired)
        self.assertIn(' VKR_RESULT vkr_swapchain_vk_error\n mov eax,[rsp+96]\n cmp eax,16\n ja vkr_swapchain_unsupported\n test eax,eax\n jz vkr_swapchain_unsupported\n mov [rbx+248],eax\n',self.repaired)
        self.assertIn(' lea rsi,[r15+150016]\n lea rdi,[rbx+1080]\n rep movsq\n',self.repaired)
        self.assertLessEqual(150016+16*8,262144)

    def test_command_buffer_exception_is_not_arbitrary_poison(self):
        command=[site for site in self.proof['owned_creation_allocation_sites'] if site['command']=='vkAllocateCommandBuffers']
        self.assertEqual(len(command),1)
        self.assertFalse(command[0]['runtime_error_poison_allowed'])
        self.assertTrue(command[0]['failure_all_NULL_exception'])
        self.assertIn('partial successes',self.proof['specification_exceptions']['pipelines'])

    def test_void_getter_and_ResetFences_input_are_unchanged(self):
        for text in (
            ' lea r9,[rbx+104]\n call QWORD PTR [rbx+VKR_DISPATCH+160]\n',
            ' lea rdx,[rbx+560]\n call QWORD PTR [rbx+VKR_DISPATCH+48]\n',
            ' lea r8,[rbx+192]\n call QWORD PTR [rbx+VKR_DISPATCH+368]\n'):
            self.assertIn(text,BASE);self.assertIn(text,self.repaired)

    def test_ABI_exports_FRAME_and_call_sequence_unchanged(self):
        for expression in (r'^VKR_FRAME .+$',r'^ VKR_RETURN .+$',r'^PUBLIC .+$',r'^ call .+$'):
            self.assertEqual(re.findall(expression,BASE,re.M),re.findall(expression,self.repaired,re.M))
        self.assertEqual(BASE.split('.code\n',1)[0],self.repaired.split('.code\n',1)[0])

    def test_existing_queue_and_device_lost_algorithms_unchanged(self):
        for name,size in (('vkr_submit_wait',192),('vkr_wait_one',48),('vkr_begin',128)):
            old,_=S._frame(BASE,name,'VKR_FRAME');new,_=S._frame(self.repaired,name,'VKR_FRAME')
            self.assertEqual(old,new)
        self.assertIn(' cmp eax,-1\n je vkr_present_not_enqueued\n cmp eax,-2\n jne vkr_present_vk_error',self.repaired)

    def test_repaired_input_does_not_apply_twice(self):
        with self.assertRaises(ValueError):S.repair_base(self.repaired)

    def test_wrong_command_or_owner_identity_rejected(self):
        for text in (
            BASE.replace("vkr_n32 BYTE 'vkCreateImage'","vkr_n32 BYTE 'vkCreateBuffer'"),
            BASE.replace('lea r9,[rbx+144]','lea r9,[rbx+145]'),
            BASE.replace("vkr_n42 BYTE 'vkMapMemory'","vkr_n42 BYTE 'vkGetDeviceQueue'")):
            with self.assertRaises(ValueError):S.repair_base(text)

    def test_unclassified_or_extra_command_rejected(self):
        for text in (BASE+' call QWORD PTR [rbx+VKR_DISPATCH+256]\n',
                     BASE+' call QWORD PTR [rbx+VKR_DISPATCH+464]\n',
                     BASE+' call QWORD PTR [rbx+VKR_DISPATCH+336]\n'):
            with self.assertRaises(ValueError):S.repair_base(text)

    def test_temporary_collision_and_wrong_FRAME_rejected(self):
        for text in (BASE.replace('VKR_FRAME vkr_create_transfer,512\n','VKR_FRAME vkr_create_transfer,512\n mov [rsp+80],rax\n'),
                     BASE.replace('VKR_FRAME vkr_create_transfer,512\n','VKR_FRAME vkr_create_transfer,64\n')):
            with self.assertRaises(ValueError):S.repair_base(text)

    def test_query_gate_or_Map_shape_change_rejected(self):
        for text in (BASE.replace(' VKR_RESULT vkr_read_vk_error\n mov rax,[rbx+176]',
                                 ' test eax,eax\n mov rax,[rbx+176]'),
                     BASE.replace(' cmp DWORD PTR [rbx+248],16',' cmp DWORD PTR [rbx+248],32')):
            with self.assertRaises(ValueError):S.repair_base(text)

    def test_invalid_source_envelopes_rejected(self):
        for text in (None,BASE.replace('\n','\r\n'),BASE+'END\n',BASE+'\0',BASE+';'*(2*1024*1024)):
            with self.assertRaises(ValueError):S.repair_base(text)

    def test_frame_variant_sidecar_and_bridge_exact_both_modes(self):
        for legacy in (False,True):
            old,old_proof=F.assembly(BASE,FRAME,legacy_signatures=legacy)
            new,proof=S.assembly(BASE,FRAME,inherited_renderer=F,legacy_signatures=legacy)
            old_prefix,_=F.project_base(BASE);new_prefix,_=F.project_base(self.repaired)
            self.assertEqual(new,old.replace(old_prefix,new_prefix,1))
            self.assertEqual(old.split(old_prefix,1),new.split(new_prefix,1))
            self.assertTrue(proof['complete_old_combined_source_inverse'])
            self.assertTrue(proof['physical_inverse_requires_mapped_same_section_REL32_targets'])
            self.assertEqual(proof['new_persistent_roots'],[])
            self.assertFalse(proof['machine_verified']);self.assertFalse(proof['native_verified'])

    def test_source_API_has_no_implicit_path_or_native_access(self):
        with patch.object(Path,'open',side_effect=AssertionError('Pure API touched filesystem')):
            result,proof=S.assembly(BASE,FRAME,inherited_renderer=F,legacy_signatures=True)
        self.assertTrue(result.endswith('\nEND\n'))
        self.assertFalse(proof['full_game_ready'])

    def test_guarded_sidecar_index_is_not_owned_output(self):
        _,proof=S.assembly(BASE,FRAME,inherited_renderer=F)
        guarded=proof['sidecar_guarded_output']
        self.assertTrue(guarded['guarded_borrowed_DWORD_not_owned_resource'])
        self.assertTrue(guarded['direct_sidecar_Acquire_output_unchanged'])
        self.assertEqual(len(guarded['BaseD260_references']),4)
        self.assertEqual([site['instruction'] for site in guarded['BaseD260_references']].count(' mov eax,[r12+260]'),2)

    def test_sidecar_error_phase_or_status_weakening_rejected(self):
        for frame in (FRAME.replace(' jne vf_begin_no_acquire_error\nvf_begin_acquired:',
                                    ' jne vf_begin_acquired\nvf_begin_acquired:'),
                      FRAME.replace(' mov DWORD PTR [rbx+108],-1',' mov DWORD PTR [rbx+108],0'),
                      FRAME.replace(' mov eax,[rbx+108]\n mov [r13+48],eax',
                                    ' mov eax,[r12+260]\n mov [r13+48],eax')):
            with self.assertRaises(ValueError):S.assembly(BASE,frame,inherited_renderer=F)

    def test_untrusted_prefix_identity_or_multiplicity_rejected(self):
        def wrong_project(original):
            prefix,proof=F.project_base(original);proof=copy.deepcopy(proof);proof['projected_text_SHA256']='0'*64
            return prefix,proof
        bad=SimpleNamespace(assembly=F.assembly,project_base=wrong_project,SEAMS=F.SEAMS)
        with self.assertRaises(ValueError):S.assembly(BASE,FRAME,inherited_renderer=bad)
        def duplicate(original,kernel,**kwargs):
            text,proof=F.assembly(original,kernel,**kwargs);prefix,_=F.project_base(original)
            return text+prefix,proof
        bad=SimpleNamespace(assembly=duplicate,project_base=F.project_base,SEAMS=F.SEAMS)
        with self.assertRaises(ValueError):S.assembly(BASE,FRAME,inherited_renderer=bad)


if __name__=='__main__':
    unittest.main()
