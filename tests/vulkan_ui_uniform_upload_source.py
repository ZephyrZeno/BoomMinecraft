"""Finite Source/provenance/rejection tests only; never loads a native DLL."""
from pathlib import Path
import argparse
import ast
import difflib
import importlib.util
import json
import struct
import sys

sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
SOURCE_TOOL=HERE.parent/'scripts/vulkan-ui-uniform-upload-source.py'
BUILD_TOOL=HERE.parent/'scripts/vulkan-ui-uniform-upload-build.py'
NATIVE_RUNNER=HERE/'vulkan_ui_uniform_upload_native.py'
FIXTURE_TEMPLATE=HERE/'fixtures/vulkan_ui_uniform_upload.asm'
spec=importlib.util.spec_from_file_location('ubo687_test_SourceB',SOURCE_TOOL);S=importlib.util.module_from_spec(spec);spec.loader.exec_module(S)
B=S.module('ubo687_test_build',BUILD_TOOL)


def main(args):
    proof_ref=S.artifact(args.source_verification);proof=S.read(proof_ref)
    S.need(proof['verified']and proof['abi']==S.ABI,'Current production SourceB ABI')
    asm=S.checked(proof['assembly']).read_text();template=S.TEMPLATE.read_text();old=S.OLD.read_text()
    rendered,inverse=S.render(template,old)
    S.need(rendered==asm==S.checked(proof['canonical_assembly']).read_text(),'Deterministic complete Source+canonical bytes')
    inv=S.read(proof['helper_Source_inverse'])
    S.need(json.loads(json.dumps(inverse))==inv,'Complete647 helper projection/inverse replay')
    groups=[dict(name='full-Source-and-two-original647-helper-inverses',passed=True)]
    contract=S.read(proof['contract']);cpu=S.read(contract['uniform_contract']);p=cpu['programs'][0]
    S.need((p['id'],p['name'],p['input_bytes'],p['snapshot_bytes'],p['std140_bytes'],p['present_mask'])==
           (1,'rendertype_gui',160,176,144,7),'Actual667 complete program1 descriptor')
    values=[float(i-17)/64 for i in range(36)]
    raw=struct.pack('<4I36f',0x31554942,1,1,7,*values)
    expected=b''.join(raw[span['input_offset']:span['input_offset']+span['bytes']]for span in p['copy_spans'])
    S.need(expected==raw[16:]==struct.pack('<36f',*values)and len(expected)==144,'Actual contract spans preserve complete column-order payload')
    S.need(p['uniform_block']['set']==p['uniform_block']['binding']==0 and
        [r['offset']for r in p['uniform_block']['members']]==[0,64,128],'No descriptor/image or matrix reinterpretation')
    groups.append(dict(name='real667-tag-program-layout-and-nonsymmetric-byte-reference',passed=True))
    intervals=[('header',0,256),('dispatch',256,320),('publicSnapshot',512,1280),
               ('publicStatus',1280,1408),('canonicalView',1408,1536),('capturedPayload',1536,1680)]
    S.need(all(0<=a<b<=2048 for _,a,b in intervals)and
           all(b<=c or d<=a for i,(_,a,b)in enumerate(intervals)for _,c,d in intervals[i+1:]),'Complete bounded disjoint Owner2048 private regions')
    S.need(S.ABI['public_lower_status']['current_child']==72 and S.ABI['public_lower_status']['current_frame']==80 and
           S.ABI['public_lower_status']['children_count']==40 and S.ABI['public_lower_status']['base_generation']==112,
           'Actual public status semantics;live registered resource child count not conflated with frame child')
    groups.append(dict(name='new-owner-regions-and-public-lower-status-layout',passed=True))
    mutations=[
        ('wrong667tag',asm.replace('UI_UPLOAD_TAG EQU 0EEC1EA81A28DDAF0h','UI_UPLOAD_TAG EQU 1')),
        ('update-export',asm.replace('.code\n','.code\nPUBLIC boom_ui_uniform_upload_update_v1\n',1)),
        ('opaque-lower-import',asm.replace('EXTERN GetCurrentThreadId:PROC','EXTERN GetCurrentThreadId:PROC\nEXTERN vf_enter:PROC')),
        ('childcount-instead-of-currentchild',asm.replace('QWORD PTR [rbx+UU_STATUS+72],0','QWORD PTR [rbx+UU_STATUS+40],0')),
        ('noncopy-usage',asm.replace(' mov r8d,011h\n',' mov r8d,010h\n')),
        ('map-error-authority',asm.replace(' test eax,eax\n jnz uu_open_vk\n mov rax,[rsp+48]',
                                        ' nop\n nop\n mov rax,[rsp+48]')),
        ('create-error-authority',asm.replace(' test eax,eax\n jnz uu_buffer_done\n mov rax,[rsp+224]',
                                            ' nop\n nop\n mov rax,[rsp+224]')),
        ('foreign-branch',asm.replace(' jz uu_header_done',' jz nonexistent687',1)),
        ('skip667-acquire',asm.replace(' call boom_ui_uniform_snapshot_acquire_v1',' xor eax,eax')),
    ]
    rejected=[]
    for name,bad in mutations:
        S.need(bad!=asm,'Actual negative Source mutation')
        try:S.audit(bad)
        except(ValueError,KeyError):rejected.append(name)
        else:raise AssertionError('Negative accepted: '+name)
    groups.append(dict(name='actual-Source-authority-and-lifecycle-mutation-refusals',passed=True,cases=rejected))
    helper,helper_inverse=B.fixture_source(asm);fault,fault_inverse=B.fault_source(asm)
    restored=fault
    for a,b in reversed(fault_inverse['changes']):restored=restored.replace(b,a)
    S.need(restored==asm and helper_inverse['complete_template_inverse'],'Test-only fault complete Source inverse;real GPU fixture separate')
    S.need('vkCmdCopyBuffer'in helper and 'mov DWORD PTR [rsp+116],0800h'in helper and
           'mov DWORD PTR [rsp+116],02000h'in helper and 'vkQueueSubmit'not in helper,
           'Actual fixture records buffer copy,visibility and delegates all submission')
    for path in(NATIVE_RUNNER,BUILD_TOOL,SOURCE_TOOL):
        ast.parse(path.read_text())
    S.need("need(args.execute_root_native"in(NATIVE_RUNNER).read_text()and
           'if not args.execute_root:return'in(BUILD_TOOL).read_text(),'Explicit Root execution boundary')
    groups.append(dict(name='Root-fixture-copy-dependencies-and-instrumented-Source-boundary',passed=True))
    original=(args.source_a_template).read_text()
    expected=original.replace(' cmp QWORD PTR [rbx+UU_SNAPSHOT+64],0\n je uu_open_data\n',
        ' cmp QWORD PTR [rbx+UU_SNAPSHOT+64],0\n je uu_open_data\n ; D44 classifies this newly validated borrowed session,not ever-lost history.\n mov DWORD PTR [rbx+44],0\n mov DWORD PTR [rbx+32],0\n')
    expected=expected.replace(' call uu_buffer\n test eax,eax\n jnz uu_open_vk\n',
        ' call uu_buffer\n test eax,eax\n jz uu_open_buffer_ready\n cmp eax,-8\n je uu_open_unsupported\n jmp uu_open_vk\nuu_open_buffer_ready:\n')
    S.need(expected==template,'Exactly two current-session/unsupported SourceB fixes')
    groups.append(dict(name='SourceA-preserved-and-two-explicit-SourceB-fixes',passed=True))
    refs=[proof_ref,*proof['inputs'],proof['assembly'],proof['canonical_assembly'],proof['contract'],proof['helper_Source_inverse']]
    refs += [S.artifact(p)for p in(__file__,BUILD_TOOL,NATIVE_RUNNER,FIXTURE_TEMPLATE,args.source_a_template)]
    unique={}
    for r in refs:
        key=r['path'].casefold();S.need(key not in unique or unique[key]==r,'No conflicting test input');unique[key]=r
        S.checked(r)
    result=dict(verified=True,Source_only=True,source_verification=proof_ref,groups=groups,negative_cases=len(rejected),
        inputs=list(unique.values()),inputs_before_after_equal=True,assembler_LINK_Native_GPU_Guest=False,full_game_ready=False)
    print(json.dumps(S.save(args.receipt,result)),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    p.add_argument('--source-a-template',type=Path,required=True,help='Explicit immutable historical SourceA template for complete two-seam SourceB inverse; no cache path is assumed')
    main(p.parse_args())
