"""Pure Source producer for immutable program1 UBO144 native resource owner."""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import re
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
ROOT=next(p for p in(HERE,*HERE.parents)if(p/'native/providers/vulkan_ui_uniform_snapshot_v1.asm').exists())
PACKAGE=HERE.parent
TEMPLATE=PACKAGE/'native/providers/vulkan_ui_uniform_upload_v1.asm.inc'
DOCUMENT=PACKAGE/'docs/VULKAN_UI_UNIFORM_UPLOAD.md'
OLD=ROOT/'native/providers/vulkan_blit_screen.asm.inc'
PREFIX='boom_ui_uniform_upload_'
EXPORTS={PREFIX+n+'_v1'for n in('init','open','view_acquire','view_release','close','status')}
IMPORTS={'GetCurrentThreadId','boom_vulkan_frame_owner_child_acquire','boom_vulkan_frame_owner_child_release',
         'boom_vulkan_frame_owner_status','boom_ui_uniform_snapshot_acquire_v1'}
ABI=dict(version=1,owner_bytes=2048,snapshot_bytes=768,lower_status_bytes=128,view_bytes=128,status_bytes=128,
    program=1,program_name='rendertype_gui',Ready_snapshot_bytes=176,CPU_payload_offset=32,UBO_bytes=144,
    UBO_offset=0,UBO_usage=0x11,memory_property_flags=6,descriptor_type_for_later_consumer=6,
    layout_tag=0xEEC1EA81A28DDAF0,maxUniformBufferRange_offset_in_VkPhysicalDeviceProperties=320,
    fields=dict(header=[0,48],sidecar=56,opaque_base=64,child=72,session=80,base_generation=88,device=96,
        buffer=104,memory=112,mapped=120,allocation_bytes=128,next_resource=136,resource_generation=144,
        next_view=152,active_view=160,memory_type=184,maxUniformBufferRange=188,layout_tag=208,
        dispatch=256,public_snapshot=512,public_status=1280,canonical_view=1408,captured_payload=1536),
    states=dict(initialized=1,ready=2,partial_open=3,closed=4),
    view=dict(header=[0,16],owner=16,token=24,sidecar=32,child=40,device=48,session=56,base_generation=64,
        buffer=72,offset=80,range=88,resource_generation=96,layout_tag=104,program=112,usage=116,
        descriptor_type=120,reserved=124),
    public_lower_status=dict(lost=36,children_count=40,phase=44,session=64,current_child=72,
        current_frame=80,base_generation=112,flags=124),
    no_descriptor_pipeline_command_queue_or_Java=True)


def need(ok,why):
    if not ok:raise ValueError(why)


def artifact(path):
    p=Path(path).resolve(strict=True)
    with p.open('rb')as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    return dict(path=str(p),digest=dict(size=p.stat().st_size,sha256=sha))


def checked(row):
    now=artifact(row['path'])
    need(now['path']==row['path']and all(now['digest'][k]==row['digest'][k]for k in('size','sha256')),'Changed direct Source input: '+row['path'])
    return Path(row['path'])


def read(row):return json.loads(checked(row).read_bytes())


def save(path,value):
    with Path(path).open('x',encoding='utf-8',newline='\n')as f:
        f.write(value if isinstance(value,str)else json.dumps(value,indent=2)+'\n')
    return artifact(path)


def module(name,path):
    spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);return m


def fresh(path):
    path=Path(path).resolve()
    need(any(path.is_relative_to(ROOT/n)for n in('.boom','target','dist'))and not path.exists(),'Fresh project ignored output')
    path.mkdir(parents=True)
    return path


def original_functions(text):
    memory=re.search(r'^bs_memory PROC PRIVATE\n.*?^bs_memory ENDP$',text,re.M|re.S)
    buffer=re.search(r'^BS_FRAME bs_buffer,240\n.*?^ BS_RETURN bs_buffer,240$',text,re.M|re.S)
    need(memory and buffer,'Both complete original647 helpers')
    return memory[0]+'\n',buffer[0]+'\n'


def render(template,original):
    need('\r'not in template and '\r'not in original,'LF Source domain')
    memory,buffer=original_functions(original)
    changes_memory=[('bs_memory','uu_memory'),('[rcx+1152]','[rcx+640]'),('[rcx+rax*8+1156]','[rcx+rax*8+644]')]
    changes_buffer=[('BS_FRAME','UU_FRAME'),('BS_RETURN','UU_RETURN'),('BS_ZERO','UU_ZERO'),
        ('bs_buffer','uu_buffer'),('bs_memory','uu_memory'),('BF_','UF_')]
    # Distinct new-owner metadata,with all handle stores still after VkSuccess.
    seam=' call QWORD PTR [rbx+UF_GetBufferMemoryRequirements]\n'
    extra=(' cmp QWORD PTR [rsp+160],144\n jb uu_buffer_unsupported\n'
           ' mov rax,[rsp+168]\n test rax,rax\n jz uu_buffer_unsupported\n'
           ' lea rcx,[rax-1]\n test rax,rcx\n jnz uu_buffer_unsupported\n'
           ' mov rax,[rsp+160]\n mov [rbx+128],rax\n')
    changes_buffer += [(seam,seam+extra),(' mov esi,eax\n',' mov esi,eax\n mov [rbx+184],eax\n')]
    def apply(text,edits):
        for a,b in edits:
            need(a in text,'Exact helper Source seam: '+a);text=text.replace(a,b)
        inverse=text
        for a,b in reversed(edits):inverse=inverse.replace(b,a)
        return text,inverse
    mem,mi=apply(memory,changes_memory);buf,bi=apply(buffer,changes_buffer)
    need(mi==memory and bi==buffer,'Whole original647 helper inverse')
    need(template.count('; @MEMORY_HELPER@')==template.count('; @BUFFER_HELPER@')==1,'Exact producer placeholders')
    produced=template.replace('; @MEMORY_HELPER@',mem.rstrip()).replace('; @BUFFER_HELPER@',buf.rstrip())
    inverse=produced.replace(mem.rstrip(),'; @MEMORY_HELPER@').replace(buf.rstrip(),'; @BUFFER_HELPER@')
    need(inverse==template,'Complete template insertion inverse')
    proof=dict(original_647=artifact(OLD),original_helpers=[dict(name='bs_memory',original=memory,
        projected=mem,edits=changes_memory,complete_original_inverse=True),dict(name='bs_buffer',original=buffer,
        projected=buf,edits=changes_buffer,complete_original_inverse=True)],complete_template_inverse=True,
        old_private_symbols_imported=False,new_owner_private_layout_only=True)
    audit(produced)
    return produced,proof


def procedures(text):
    result={}
    for match in re.finditer(r'^UU_FRAME (\w+),(\d+)(?:,(?:PUBLIC|PRIVATE))?\n.*?^ UU_RETURN \1,\2$',text,re.M|re.S):
        need(match[1]not in result,'Unique procedure');result[match[1]]=match[0]
        need(int(match[2])>=32 and int(match[2])%16==0,'Seven-push Win64 stack/shadow/alignment')
    for match in re.finditer(r'^(\w+) PROC PRIVATE\n.*?^\1 ENDP$',text,re.M|re.S):
        need(match[1]not in result,'Unique leaf');result[match[1]]=match[0]
    return result


def audit(text):
    need(text.count('UI_UPLOAD_TAG EQU 0EEC1EA81A28DDAF0h')==1,'Exact667 layout tag')
    exports=set(re.findall(r'^PUBLIC (\w+)$',text,re.M));need(exports==EXPORTS,'Exact six public operations')
    imports=set(re.findall(r'^EXTERN (\w+):PROC$',text,re.M));need(imports==IMPORTS,'Only public inherited operations')
    fs=procedures(text)
    calls=set(re.findall(r'^ call (\w+)$',text,re.M));need(calls<=set(fs)|IMPORTS|{'r14'},'Complete named calls')
    labels=set(re.findall(r'^(\w+):$',text,re.M));branches=set(re.findall(r'^ j\w+ (\w+)$',text,re.M))
    need(branches<=labels,'All named branches resolved')
    need(not re.search(r'^\.(?:data|data\?|bss)\b',text,re.M|re.I),'No mutable global resource state')
    need(not re.search(r'^\w+ BYTE \'vk(?:Queue|Cmd|CreateDescriptor|CreatePipeline|CreateImage)',text,re.M),
         'UBO provider records no commands or graphics')
    need('QWORD PTR [rbx+UU_STATUS+72],0'in fs['uu_settled']and
         'QWORD PTR [rbx+UU_STATUS+80],0'in fs['uu_settled']and
         '[rbx+UU_STATUS+112]'in fs['uu_current'],'Actual public Status offsets,not child count')
    need('mov [rbx+96],rax'in fs[PREFIX+'open_v1']and
         'mov rax,[rbx+UU_SNAPSHOT+48]'in fs[PREFIX+'open_v1'],'Device from public snapshot')
    open_=fs[PREFIX+'open_v1']
    need(open_.index('call boom_ui_uniform_snapshot_acquire_v1')<open_.index('call boom_vulkan_frame_owner_child_acquire')<
         open_.index('call uu_buffer'),'Complete667 input capture precedes allocation')
    need('mov r8d,011h'in open_ and 'mov edx,144'in open_ and
         'mov eax,[rsp+544]'in open_ and 'cmp eax,144'in open_,'Pinned144/usage17/actual UBO limit')
    mapgate='call QWORD PTR [rbx+UF_MapMemory]\n test eax,eax\n jnz uu_open_vk\n mov rax,[rsp+48]\n mov [rbx+120],rax'
    need(mapgate in open_,'Map output success gate')
    need('call QWORD PTR [rbx+UF_CreateBuffer]\n test eax,eax\n jnz uu_buffer_done\n mov rax,[rsp+224]\n mov [r14],rax'in fs['uu_buffer'],'Create output success gate')
    need('call QWORD PTR [rbx+UF_AllocateMemory]\n test eax,eax\n jnz uu_buffer_done\n mov rax,[rsp+224]\n mov [r14+8],rax'in fs['uu_buffer'],'Allocation output success gate')
    close=fs[PREFIX+'close_v1']
    need(close.index('cmp QWORD PTR [rbx+160],0')<close.index('call uu_settled')<close.index('call QWORD PTR [rbx+UF_DestroyBuffer]')<
         close.index('call QWORD PTR [rbx+UF_FreeMemory]')<close.index('call boom_vulkan_frame_owner_child_release'),'Lease/epoch/settle guard before destruction,child released last')
    release=fs[PREFIX+'view_release_v1']
    need(release.index('repe cmpsq')<release.index('call uu_settled')<release.index('mov QWORD PTR [rbx+160],0'),
         'Exact packet+same epoch+settled before consuming lease')
    # Base/Sidecar are only address values for public calls and exclusions.
    need(not re.search(r'\[(?:r12|r13)\+',fs[PREFIX+'init_v1']), 'Init never inspects opaque lower')
    return dict(verified=True,procedures=len(fs),exports=sorted(exports),imports=sorted(imports),
        complete_calls_and_branches=True,uniform_provider_records_or_submits_commands=False,
        complete_ready_before_resources=True,all_create_allocate_map_outputs_success_gated=True,
        close_lease_epoch_and_public_settled_before_destroy=True)


def prepare(args):
    out=fresh(args.output)
    cpu_ref=artifact(args.uniform_source);cpu=read(cpu_ref);contract=read(cpu['contract'])
    p=contract['programs'][0]
    need(cpu['verified']and cpu['source_only']and cpu['inputs_before_after_equal']and
         (p['id'],p['name'],p['snapshot_bytes'],p['std140_bytes'])==(1,'rendertype_gui',176,144)and
         int(contract['layout_tag'])==ABI['layout_tag'],'Actual formal667 program1/tag contract')
    need(artifact(ROOT/'native/providers/vulkan_ui_uniform_snapshot_v1.asm')['digest']==cpu['assembly']['digest'],
         'Actual existing667 writer Source identity')
    template=TEMPLATE.read_text();old=OLD.read_text();produced,inverse=render(template,old)
    a=save(out/'vulkan_ui_uniform_upload_v1.asm',produced)
    canon=save(out/'canonical.asm',produced)
    i=save(out/'helper-Source-inverse.json',inverse)
    c=save(out/'contract.json',dict(schema='program1_immutable_UBO144_resource_Source_v1',abi=ABI,
        uniform_Source=cpu_ref,uniform_contract=cpu['contract'],uniform_program=p,
        public_memory_ownership='One owner/read-only buffer generation+single exact View128 lease;close requires return and same-epoch lower idle or explicit lost terminal.',
        opaque_Base_or_Sidecar_offsets_accessed=False,own_private_fields=[dict(name=k,offset=v)for k,v in ABI['fields'].items()if isinstance(v,int)],
        coherent_CPU_copy_does_not_prove_shader_fetch=True,descriptor_pipeline_GUI_Java=False,full_game_ready=False))
    refs=[artifact(x)for x in(__file__,TEMPLATE,OLD,ROOT/'native/providers/vulkan_ui_uniform_snapshot_v1.asm',
        ROOT/'native/providers/vulkan_frame_owner_v2.asm.inc',ROOT/'native/providers/vulkan_record_guard.asm.inc',
        DOCUMENT)]+[cpu_ref,cpu['contract']]
    for row in refs:checked(row)
    return save(out/'verification.json',dict(verified=True,source_only=True,abi=ABI,assembly=a,canonical_assembly=canon,
        helper_Source_inverse=i,contract=c,Source_audit=audit(produced),inputs=refs,inputs_before_after_equal=True,
        assembler_LINK_Native_GPU_Guest_executed=False,original_Java_adapter=False,GUI_pipeline=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--uniform-source',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();print(json.dumps(prepare(a)),flush=True)
