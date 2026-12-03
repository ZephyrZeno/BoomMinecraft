"""Original client thread identity Code and complete ASM Source checks."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('render_thread_Source_tests',ROOT/'scripts/vulkan_java_render_thread_source.py')
S=importlib.util.module_from_spec(sp);sys.modules[sp.name]=S;sp.loader.exec_module(S)


def run(source_file,receipt):
    source=S.artifact(source_file);proof,contract=S.validate(source)
    text=S.checked(proof['assembly']).read_text(encoding='utf8')
    S.need([(name,row['UID']) for name,row in contract['methods'].items()]==[(name,value[0]) for name,value in S.METHODS.items()], 'All five complete original declared methods, not a synthetic always-true query')
    methods=contract['methods'];query=methods['isOnRenderThread']['instructions'];init=methods['initRenderThread']['instructions']
    S.need([op['opcode'] for op in query]==[184,178,166,4,167,3,172] and
           init[-3]['member']['name']=='currentThread' and init[-2]['member']['name']=='renderThread', 'Actual Java reference equality and original initializer source')
    S.need(contract['original_static']['root_index']==62484 and contract['original_static']['root_bank_cells']==120673
           and contract['original_static']['instance_FMAP'] is False and contract['original_static']['production_root_span_admitted'] is False,
           'Original full static bank identity, without production-root admission')
    S.need((contract['layouts'][4708]['payload_bytes'],contract['layouts'][4708]['reference_prefix'])==(145,14), 'Full original Thread instance layout')
    rejected=[]
    for name,before,after in (
        ('half-pending','call boom_threads_current\n cmp DWORD PTR [rbx],0\n jne vrt_done\n cmp QWORD PTR [rbx+16],0','call boom_threads_current\n cmp DWORD PTR [rbx],0\n jne vrt_done\n cmp DWORD PTR [rbx+16],0'),
        ('OS-ID-substitution','call boom_threads_current','call GetCurrentThreadId'),
        ('always-true-result','cmp rdi,rsi\n sete al','cmp rdi,rsi\n mov al,1'),
        ('registry-heap-join-removed','cmp QWORD PTR [rsi+8],r13','cmp r13,r13'),
        ('load-static-before-current','call boom_threads_current','mov rsi,QWORD PTR [r14]\n call boom_threads_current'),
        ('extra-import','EXTERN boom_threads_current:PROC','EXTERN fake_thread:PROC\nEXTERN boom_threads_current:PROC')):
        mutant=text.replace(before,after,1);S.need(mutant!=text,'Concrete mutation '+name)
        try:S.audit(mutant)
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted '+name)
    inputs=[source,S.artifact(__file__),proof['contract'],proof['assembly'],proof['canonical_assembly'],*proof['inputs']]
    for ref in inputs:S.checked(ref)
    return S.save(receipt,dict(schema='vulkan_java_render_thread_Source_tests_v1',verified=True,source_verification=source,
        groups=['complete-original-five-method-Code-and-native-currentThread-identity','original-static-bank-reference-not-instance-FMAP',
                'complete145B-ref14-Thread-TYPE-RTYP-and-whole-TU','six-concrete-invalid-identity-Source-mutations'],
        group_count=4,rejected_Source_mutations=rejected,inputs=inputs,inputs_before_after_equal=True,
        ML_LINK_Native_JVM_GPU_executed=False,production_client_binding_admitted=False,full_game_ready=False))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--source-verification',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True)
    a=p.parse_args();print(json.dumps(run(a.source_verification,a.receipt)),flush=True)
