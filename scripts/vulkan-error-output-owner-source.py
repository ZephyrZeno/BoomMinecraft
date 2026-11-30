"""Pure Vulkan lower error-output repair with complete inherited-source inverses.

The delivery variant calls the unchanged frame source renderer first, then
repairs only its generated base prefix. No Vulkan, assembler or linker runs.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
OWNED_COMMANDS = {
    16:'vkCreateInstance', 88:'vkCreateWin32SurfaceKHR', 136:'vkCreateDevice',
    184:'vkCreateCommandPool', 200:'vkAllocateCommandBuffers', 256:'vkCreateImage',
    280:'vkAllocateMemory', 304:'vkCreateBuffer', 352:'vkCreateFence',
    392:'vkCreateSemaphore', 408:'vkCreateSwapchainKHR',
}
OWNED_DESTINATIONS = {
    'rbx+80':16, 'rbx+112':88, 'rbx+96':136, 'rbx+128':184,
    'rbx+136':200, 'rbx+144':256, 'rbx+152':280, 'rbx+160':304,
    'rbx+168':280, 'rbx+184':352, 'rbx+192':352, 'rbx+200':392,
    'rbx+120':408, 'rbx+r12*8+2112':392, 'rbx+r12*8+2240':352,
}
TARGET_FRAMES = {
    'boom_vulkan_render_owner_open':512, 'vkr_select_device':768,
    'vkr_create_transfer':512, 'vkr_create_swapchain':512,
    'boom_vulkan_render_owner_clear_read':256,
    'boom_vulkan_render_owner_present':256,
}
OUTPUT_PATTERN = re.compile(
    r' lea (?P<reg>r8|r9),\[(?P<owner>rbx(?:\+r12\*8)?\+\d+)\]\n'
    r' call QWORD PTR \[rbx\+VKR_DISPATCH\+(?P<dispatch>\d+)\]\n'
    r' VKR_RESULT (?P<failure>\w+)\n')


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(text):
    return hashlib.sha256(text.encode('utf8')).hexdigest()


def _text(text):
    require(type(text) is str and text.endswith('\n') and '\r' not in text and '\0' not in text,
            'Normalized finite LF source text required')
    require(len(text.encode('utf8')) <= 2*1024*1024, 'Bounded source fragment required')
    require(not re.search(r'^\s*END\s*$',text,re.M|re.I), 'Input fragment must not close its wrapper')


def _once(text, before, after):
    require(text.count(before) == 1, 'Unique inherited repair seam required')
    return text.replace(before, after, 1)


def _frame(text, name, macro):
    match = re.search(r'^'+macro+r' '+re.escape(name)+r',(\d+)(?:,\w+)?$', text, re.M)
    require(match is not None, 'Expected complete source function '+name)
    end = re.search(r'^ '+macro.replace('FRAME','RETURN')+' '+re.escape(name)+r',\d+$', text[match.end():], re.M)
    require(end is not None, 'Complete source return required '+name)
    return text[match.start():match.end()+end.end()], int(match.group(1))


def repair_base(original):
    """Repair the explicit ABI1 fragment; return text and a full inverse model."""
    _text(original)
    require('VKR_DISPATCH EQU 1280\n' in original, 'Original base dispatch ABI required')
    names = {int(index)*8:name for index,name in re.findall(r"^vkr_n(\d+) BYTE '([^']+)'",original,re.M)}
    require(set(names) == set(range(0,58*8,8)), 'Complete inherited58-command dispatch catalogue required')
    require(all(names.get(offset) == name for offset,name in OWNED_COMMANDS.items()),
            'Typed creation/allocation command catalogue changed')
    require(all(names.get(offset) == name for offset,name in
        ((336,'vkMapMemory'),(424,'vkGetSwapchainImagesKHR'),(432,'vkAcquireNextImageKHR'))),
        'Map or borrowed-query signature catalogue changed')
    matches = [match for match in OUTPUT_PATTERN.finditer(original)
               if int(match['dispatch']) in OWNED_COMMANDS]
    require(len(matches) == 15 and len({match['owner'] for match in matches}) == 15,
            'Complete fifteen owned output sites required')
    require({match['owner']:int(match['dispatch']) for match in matches} == OWNED_DESTINATIONS,
            'Owner output identity or command signature changed')
    creation_calls = re.findall(r'^ call QWORD PTR \[rbx\+VKR_DISPATCH\+(\d+)\]$',original,re.M)
    require(all(int(offset) in names for offset in creation_calls), 'Unclassified Vulkan dispatch call')
    require(sum(int(offset) in OWNED_COMMANDS for offset in creation_calls) == 15,
            'Additional unclassified creation/allocation call')
    require(all(creation_calls.count(str(offset)) == 1 for offset in (336,424,432)),
            'Exactly one Map, borrowed image query and base Acquire required')
    for name,size in TARGET_FRAMES.items():
        body,actual = _frame(original,name,'VKR_FRAME')
        require(actual == size and '[rsp+80]' not in body,
                'Expected FRAME and unused temporary slot required '+name)
    text = original
    changes = []
    sites = []
    def change(name,before,after):
        nonlocal text
        text = _once(text,before,after)
        changes.append(dict(name=name,before=before,after=after))
    for match in matches:
        owner = match['owner']; offset = int(match['dispatch'])
        before = match.group()
        after = before.replace('['+owner+']','[rsp+80]',1)
        commit = ' mov r10,[rsp+80]\n mov ['+owner+'],r10\n'
        if owner == 'rbx+120':
            # Preserve the exact644 publication seam, still before any next call.
            before += ' mov DWORD PTR [rbx+248],16\n'
            after += ' mov DWORD PTR [rbx+248],16\n'+commit
        else:
            after += commit
        change('owned_'+owner.replace('+','_').replace('*','x'),before,after)
        sites.append(dict(command=names[offset],dispatch_offset=offset,destination=owner,
                          output_bytes=8,temporary='rsp+80..87',
                          runtime_error_poison_allowed=offset != 200,
                          failure_all_NULL_exception=offset == 200))
    change('MapMemory_success_publication',
           ' lea rax,[rbx+176]\n mov [rsp+40],rax\n call QWORD PTR [rbx+VKR_DISPATCH+336]\n VKR_RESULT vkr_read_vk_error\n',
           ' lea rax,[rsp+80]\n mov [rsp+40],rax\n call QWORD PTR [rbx+VKR_DISPATCH+336]\n VKR_RESULT vkr_read_vk_error\n mov r10,[rsp+80]\n mov [rbx+176],r10\n')
    change('Acquire_private_index',
           ' lea rax,[rbx+260]\n mov [rsp+40],rax\n call QWORD PTR [rbx+VKR_DISPATCH+432]\n',
           ' lea rax,[rsp+80]\n mov [rsp+40],rax\n call QWORD PTR [rbx+VKR_DISPATCH+432]\n')
    change('Acquire_success_or_SUBOPTIMAL_publication',
           'vkr_present_acquired:\n or DWORD PTR [rbx+256],10\n',
           'vkr_present_acquired:\n mov r10d,[rsp+80]\n mov [rbx+260],r10d\n or DWORD PTR [rbx+256],10\n')
    change('Swapchain_borrowed_images_success_publication',
           ' mov rcx,[rbx+96]\n mov rdx,[rbx+120]\n lea r8,[rbx+248]\n lea r9,[rbx+1080]\n'
           ' call QWORD PTR [rbx+VKR_DISPATCH+424]\n VKR_RESULT vkr_swapchain_vk_error\n'
           ' cmp DWORD PTR [rbx+248],16\n ja vkr_swapchain_unsupported\n'
           ' cmp DWORD PTR [rbx+248],0\n je vkr_swapchain_unsupported\n',
           ' mov DWORD PTR [rsp+96],16\n mov rcx,[rbx+96]\n mov rdx,[rbx+120]\n'
           ' lea r8,[rsp+96]\n lea r9,[r15+150016]\n call QWORD PTR [rbx+VKR_DISPATCH+424]\n'
           ' VKR_RESULT vkr_swapchain_vk_error\n mov eax,[rsp+96]\n cmp eax,16\n ja vkr_swapchain_unsupported\n'
           ' test eax,eax\n jz vkr_swapchain_unsupported\n mov [rbx+248],eax\n mov ecx,eax\n'
           ' lea rsi,[r15+150016]\n lea rdi,[rbx+1080]\n rep movsq\n')
    require('150016' not in original and ' mov r8d,262144\n' in original,
            'Existing bounded workspace required for sixteen borrowed handles')
    restored = text
    for entry in reversed(changes):
        restored = _once(restored,entry['after'],entry['before'])
    require(restored == original,'Complete original base inverse differs')
    for pattern in (r'^VKR_FRAME .+$',r'^ VKR_RETURN .+$',r'^PUBLIC .+$',r'^ call .+$'):
        require(re.findall(pattern,text,re.M) == re.findall(pattern,original,re.M),
                'Export, FRAME, return or call sequence changed')
    require(original.split('.code\n',1)[0] == text.split('.code\n',1)[0],
            'Immutable dispatch/source header changed')
    return text,dict(schema='source_bound_Vulkan_error_output_repair_v1',
        original_base_SHA256=digest(original),repaired_base_SHA256=digest(text),
        owned_creation_allocation_sites=sites,Map_sites=1,borrowed_query_sites=2,
        edits=changes,complete_original_source_inverse=True,
        unchanged_exports_FRAME_sizes_and_call_order=True,
        unchanged_queue_synchronization_cleanup_and_device_lost=True,
        new_owner_bytes_or_roots_or_callbacks=False,
        specification_exceptions=dict(command_buffers='all NULL on failure',
            descriptor_sets='all VK_NULL_HANDLE on failure',
            pipelines='failed slots NULL; valid partial successes still require destruction'),
        machine_verified=False,native_verified=False)


def _sidecar_contract(kernel):
    _text(kernel)
    begin,_ = _frame(kernel,'boom_vulkan_frame_owner_begin','VF_FRAME')
    abort,_ = _frame(kernel,'boom_vulkan_frame_owner_abort','VF_FRAME')
    status,_ = _frame(kernel,'boom_vulkan_frame_owner_status','VF_FRAME')
    end,_ = _frame(kernel,'boom_vulkan_frame_owner_end','VF_FRAME')
    idle,_ = _frame(kernel,'vf_idle','VF_FRAME')
    retire,_ = _frame(kernel,'vf_retire','VF_FRAME')
    require(' cmp eax,1000001003\n jne vf_begin_no_acquire_error\nvf_begin_acquired:' in begin,
            'Sidecar failed Acquire must not enter acquired phase')
    require(' call vf_idle\n' in begin and ' call vf_retire\n' in begin,
            'Sidecar Acquire failure completion paths changed')
    require(all(value in idle for value in (' mov DWORD PTR [rbx+104],0',
        ' mov DWORD PTR [rbx+108],-1',' mov QWORD PTR [rbx+128],0')) and
        ' mov QWORD PTR [rbx+128],0' in retire,'No-acquire paths must withdraw frame identity')
    require(' cmp QWORD PTR [rbx+128],0\n je vf_abort_no_frame' in abort,
            'Abort must reject absent frame before using acquired index')
    require('[r12+260]' not in status and ' mov eax,[rbx+108]\n mov [r13+48],eax' in status,
            'Status must report sidecar index, not untrusted base query output')
    require(' test r13,r13\n jz vf_end_args\n cmp [rbx+128],r13\n jne vf_end_args' in end and
            ' cmp DWORD PTR [rbx+104],5\n je vf_end_present' in end and
            kernel.count(' call vf_present\n') == end.count(' call vf_present\n') == 1,
            'Present requires an admitted matching frame and submitted phase')
    occurrences = [dict(line=i,instruction=line) for i,line in enumerate(kernel.splitlines(),1)
                   if '[r12+260]' in line]
    require([entry['instruction'] for entry in occurrences] == [
        ' lea rax,[r12+260]',' lea rax,[r12+260]',' mov eax,[r12+260]',' mov eax,[r12+260]'],
        'Unclassified sidecar base index consumer')
    for body in (begin,abort):
        require(' mov eax,[r12+260]\n cmp eax,[r12+248]\n jae ' in body and
                ' cmp eax,16\n jae ' in body,'Acquired index range guards changed')
    return dict(guarded_borrowed_DWORD_not_owned_resource=True,
        direct_sidecar_Acquire_output_unchanged=True,BaseD260_references=occurrences,
        failed_Acquire_withdraws_frame_token=True,status_does_not_publish_BaseD260=True,
        private_present_requires_matching_frame_and_submit_phase=True,
        native_boundary_test_required='error-index poison -> status/abort/retry; do not require BaseD260 to be cleared')


def _namespace(text):
    return text.replace('boom_vulkan_render_owner_','vkf_legacy_').replace('VKR_','VKF_BASE_').replace('vkr_','vkf_base_')


def assembly(original, frame_kernel, *, inherited_renderer, legacy_signatures=False):
    """First render unchanged644, then repair only its complete base prefix."""
    require(type(legacy_signatures) is bool,'Explicit boolean legacy-signature choice required')
    combined,inherited_proof = inherited_renderer.assembly(original,frame_kernel,legacy_signatures=legacy_signatures)
    prefix,prefix_proof = inherited_renderer.project_base(original)
    require(inherited_proof.get('whole_original_source_inverse') is True and
            prefix_proof.get('whole_original_source_inverse') is True,
            'Verified inherited frame source inverse required')
    require(prefix_proof.get('original_text_SHA256') == digest(original) and
            prefix_proof.get('projected_text_SHA256') == digest(prefix),
            'Inherited prefix source identity differs')
    require(combined.count(prefix) == 1,'Single complete inherited prefix required')
    sidecar = _sidecar_contract(frame_kernel)
    repaired,repair = repair_base(original)
    repaired_prefix = prefix
    prefix_changes = []
    require(type(getattr(inherited_renderer,'SEAMS',None)) is list and len(inherited_renderer.SEAMS) == 6,
            'Complete frozen frame projection seam catalogue required')
    def projected_snippet(snippet):
        # E.g.644 inserts the color-usage publication between VkResult and the
        # old image-count initializer. Compose that existing delta, do not omit it.
        for _,before,after in inherited_renderer.SEAMS:
            if before in snippet:
                snippet = _once(snippet,before,after)
        return _namespace(snippet)
    for edit in repair['edits']:
        before,after = projected_snippet(edit['before']),projected_snippet(edit['after'])
        repaired_prefix = _once(repaired_prefix,before,after)
        prefix_changes.append(dict(name=edit['name'],before=before,after=after))
    expected,expected_proof = inherited_renderer.project_base(repaired)
    require(repaired_prefix == expected and expected_proof.get('whole_original_source_inverse') is True,
            'Prefix repair and inherited namespace projection disagree')
    text = _once(combined,prefix,repaired_prefix)
    restored_prefix = repaired_prefix
    for edit in reversed(prefix_changes):
        restored_prefix = _once(restored_prefix,edit['after'],edit['before'])
    require(restored_prefix == prefix and text.replace(repaired_prefix,prefix,1) == combined,
            'Complete old combined assembly inverse differs')
    head,tail = combined.split(prefix,1)
    require(text.split(repaired_prefix,1) == [head,tail], 'Sidecar or legacy bridge changed')
    require('150016' not in frame_kernel,'Borrowed image temporary aliases sidecar workspace')
    return text,dict(schema='source_bound_repaired_Vulkan_frame_lower_v1',
        original_combined_SHA256=digest(combined),repaired_combined_SHA256=digest(text),
        original_projected_prefix_SHA256=digest(prefix),repaired_prefix_SHA256=digest(repaired_prefix),
        sidecar_and_bridge_suffix_SHA256=digest(tail),sidecar_source_SHA256=digest(frame_kernel),
        inherited_source_inverse=inherited_proof,base_repair=repair,
        original_six_frame_projection_seams_composed_into_prefix_inverse=True,
        prefix_edits=prefix_changes,complete_old_combined_source_inverse=True,
        sidecar_source_and_bridge_byte_exact=True,sidecar_guarded_output=sidecar,
        base_ABI=2,base_bytes=4096,sidecar_ABI=2,sidecar_bytes=2048,
        legacy_signatures=legacy_signatures,new_persistent_roots=[],
        one_new_combined_pair_required=True,old_combined_object_must_not_be_linked=True,
        reuse_old_Win32_and_renderer_objects=True,
        physical_inverse_requires_mapped_same_section_REL32_targets=True,
        physical_rule='Map old/new function symbols and local offsets for direct internal branches; compare all remaining bytes, named relocations and unwind. Do not mask arbitrary immediates.',
        machine_verified=False,native_verified=False,full_game_ready=False)


def artifact(path):
    path=Path(path).resolve(strict=True)
    with path.open('rb') as stream: sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def _module(path):
    spec=importlib.util.spec_from_file_location('frozen_Vulkan_frame_source',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base-kernel',type=Path,default=ROOT/'native/providers/vulkan_render_owner.asm.inc')
    parser.add_argument('--frame-kernel',type=Path,default=ROOT/'native/providers/vulkan_frame_owner_v2.asm.inc')
    parser.add_argument('--frame-source-api',type=Path,default=ROOT/'scripts/vulkan-frame-owner-source.py')
    parser.add_argument('--variant',choices=('frame-v2','base-v1'),default='frame-v2')
    parser.add_argument('--legacy-signatures',action='store_true')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(argv)
    output=args.output.resolve()
    require(any(output.is_relative_to(ROOT/name) for name in ('.boom','dist','target')) and not output.exists(),
            'Fresh project-isolated generated output directory required')
    paths=[Path(__file__),args.base_kernel]
    original=args.base_kernel.read_bytes().decode('utf8')
    if args.variant=='frame-v2':
        paths += [args.frame_kernel,args.frame_source_api]
        inputs=[artifact(path) for path in paths]
        text,proof=assembly(original,args.frame_kernel.read_bytes().decode('utf8'),
            inherited_renderer=_module(args.frame_source_api),legacy_signatures=args.legacy_signatures)
    else:
        require(not args.legacy_signatures,'ABI1 already has original six signatures')
        inputs=[artifact(path) for path in paths]
        text,proof=repair_base(original)
    require(all(artifact(ref['path'])==ref for ref in inputs),'Input source changed during rendering')
    output.mkdir(parents=True)
    def save(name,value):
        path=output/name
        with path.open('x',encoding='utf8',newline='\n') as stream:
            stream.write(value if isinstance(value,str) else json.dumps(value,indent=2)+'\n')
        return artifact(path)
    asm=save('actual.asm',text)
    model=save('source-model.json',proof)
    require(all(artifact(ref['path'])==ref for ref in inputs),'Input source changed during output')
    result=save('verification.json',dict(verified=True,source_only=True,variant=args.variant,
        assembly=asm,source_model=model,inputs=inputs,inputs_before_after_equal=True,
        ML_LINK_Native_Guest_Git=False,machine_verified=False,native_verified=False))
    print(json.dumps(result))


if __name__=='__main__':
    main()
