"""ColorModulator original-client Source checks, no assembler/native/GPU."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('color_Source_tests',ROOT/'scripts/vulkan_java_color_source.py')
S=importlib.util.module_from_spec(spec);sys.modules[spec.name]=S;spec.loader.exec_module(S)


def run(source_file,receipt):
    original=S.artifact(source_file);proof,contract=S.validate(original)
    text=S.checked(proof['assembly']).read_text(encoding='utf8')
    groups=['22-client-inputs-retained-byte-map-and-complete-Class-replay','getShaderColor-assert-real-static-array-and-gfn-PC80-PC83',
        'original-clinit-actually-allocates-float4-and-four-lanes','client-60282-F123642-TYPE-RTYP-full-closure',
        'whole-actual-canonical-ASM-context-and-private-publication']
    S.need(contract['original_getter']['Code_hex']=='b800dfb201c6b0' and contract['original_array_creation']['length']==4 and
        contract['runtime_row']['primitive_tag']==262 and contract['output_lane_order']==[0,1,2,3], 'Exact original operation and four-lane Source domain')
    for guard in ('cmp rdi,QWORD PTR [r12+56]','cmp rdi,QWORD PTR [r12+72]','cmp rdi,rax','cmp rax,4'):
        S.need(text.index(guard)<text.index(' mov QWORD PTR [rdi],rax'),'Entire Context/metadata/heap/array checks precede caller output')
    rejected=[]
    for name,before,after in (
        ('half-pending-after-load','call boom_array_load\n cmp DWORD PTR [rbx],0\n jne vjc_done\n cmp QWORD PTR [rbx+16],0','call boom_array_load\n cmp DWORD PTR [rbx],0\n jne vjc_done\n cmp DWORD PTR [rbx+16],0'),
        ('wrong-array-kind','mov r8d,6\n mov r9,rbx','mov r8d,10\n mov r9,rbx'),
        ('length-not-exact','cmp rax,4\n jne vjc_bad','cmp rax,3\n jne vjc_bad'),
        ('partial-capture','cmp r14d,4\n jb vjc_lane','cmp r14d,3\n jb vjc_lane'),
        ('FP-canonicalization','mov DWORD PTR [rsp+r14*4+32],eax','movss xmm0,DWORD PTR [rsi]'),
        ('extra-import','EXTERN boom_array_length:PROC','EXTERN fake_color:PROC\nEXTERN boom_array_length:PROC'),
        ('static-getter-claim','PUBLIC boom_vulkan_java_color_read_v1','PUBLIC boom_m232376\nPUBLIC boom_vulkan_java_color_read_v1')):
        mutant=text.replace(before,after,1);S.need(mutant!=text,'Actual Source mutation site')
        try:S.audit(mutant)
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted Source mutation '+name)
    facts,inputs,resolved=S.M.source_inputs(S.checked(proof['facts']),S.checked(proof['retained_inputs']))
    wrong=copy.deepcopy(facts);wrong['namespace']['input_fingerprint']='0'*64
    try:S.project(wrong,resolved)
    except ValueError:rejected.append('foreign-or-server-namespace')
    else:raise AssertionError('Foreign namespace accepted')
    groups.append('eight-concrete-Source-negative-mutations')
    refs=[original,S.artifact(__file__),proof['contract'],proof['assembly'],proof['canonical_assembly'],*proof['inputs']]
    for value in refs:S.checked(value)
    return S.save(receipt,dict(schema='vulkan_java_color_Source_tests_v1',verified=True,source_verification=original,
        groups=groups,group_count=len(groups),rejected_Source_mutations=rejected,inputs=refs,inputs_before_after_equal=True,
        ASM_managed_heap_or_Native_executed=False,getter_or_render_thread_or_root_span_admitted=False,full_game_ready=False))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source-verification',type=Path,required=True);parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(run(args.source_verification,args.receipt)),flush=True)
