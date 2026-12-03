"""Original client required-uniform presence Source checks only."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys

sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sp=importlib.util.spec_from_file_location('uniform_presence_Source_tests',ROOT/'scripts/vulkan_java_uniform_presence_source.py')
S=importlib.util.module_from_spec(sp);sys.modules[sp.name]=S;sp.loader.exec_module(S)


def run(source_file,receipt):
    source_ref=S.artifact(source_file);proof,contract=S.validate(source_ref);text=S.checked(proof['assembly']).read_text(encoding='utf8')
    S.need((contract['layouts'][36567]['payload_bytes'],contract['layouts'][36567]['reference_prefix'],len(contract['layouts'][36567]['fields']))==(205,25,27) and
        (contract['layouts'][35094]['payload_bytes'],contract['layouts'][35094]['reference_prefix'],len(contract['layouts'][35094]['fields']))==(45,4,8),'Complete original gfn and faz layouts including every field')
    S.need([row['id'] for row in contract['field_maps']]==[152427,152428,152431] and contract['required_mask']==7 and
        [row['rows'] for row in contract['field_maps']]==[[dict(receiver_class=36567,offset=value)] for value in (80,88,112)],'Exact original client field identities and receiver rows')
    types={row['id']:row for row in contract['TYPEs']}
    for name,cid,parent in (('gfn',36567,4591),('faz',35094,35084),('far',35084,4591)):
        S.need(types[cid]['name']==name and types[cid]['parent_component']==parent and
            types[cid]['source_sha256']==contract['original_Classes'][name]['sha256'],'Raw original superclass/Class identity joins every selected TYPE')
    S.need(types[4591]['source_sha256']==contract['original_Object_prefix']['origin']['sha256'],'Exact original bootstrap Object dependency')
    groups=['22-frozen-client-inputs-and-complete-whole-TU-replay','original-UID298413-b-c-f-IFNULL-and-second-read-setter-provenance',
        'complete205B-ref25-gfn-and45B-ref4-faz-not-selected-offset-layouts','full-TYPE-hierarchy-RTYP-and-original-three-reference-FMAPPROCs',
        'first-Context-full-pending-and-no-partial-mask-on-invalid-uniform-value']
    rejected=[]
    for name,before,after in (
        ('half-pending-after-type','call boom_runtime_type\n cmp DWORD PTR [rbx],0\n jne vup_done\n cmp QWORD PTR [rbx+16],0','call boom_runtime_type\n cmp DWORD PTR [rbx],0\n jne vup_done\n cmp DWORD PTR [rbx+16],0'),
        ('reference-map-becomes-scalar',' DWORD 0464D4150h,1,1,8,1,0',' DWORD 0464D4150h,1,1,8,0,0'),
        ('foreign-receiver',' DWORD 36567,80',' DWORD 36566,80'),
        ('wrong-client-offset',' DWORD 36567,112',' DWORD 36567,104'),
        ('partial-result','cmp r14d,3\n jb vup_field','cmp r14d,1\n jb vup_field'),
        ('wrong-uniform-layout','mov rdx,QWORD PTR [r12+72]','mov rdx,QWORD PTR [r12+64]'),
        ('private-procedure-default-public','PROC PRIVATE\n lea r8','PROC\n lea r8'),
        ('extra-foreign-import','EXTERN boom_heap_contains:PROC','EXTERN fake_presence:PROC\nEXTERN boom_heap_contains:PROC')):
        mutant=text.replace(before,after,1);S.need(mutant!=text,'Concrete Source mutation '+name)
        try:
            S.audit(mutant);S.need(mutant==text,'Whole original-Class renderer identity differs')
        except ValueError:rejected.append(name)
        else:raise AssertionError('Accepted mutant '+name)
    facts,_,resolved=S.M.source_inputs(S.checked(proof['facts']),S.checked(proof['retained_inputs']));wrong=copy.deepcopy(facts);wrong['namespace']['input_fingerprint']='0'*64
    try:S.project(wrong,resolved)
    except ValueError:rejected.append('server-or-foreign-domain')
    else:raise AssertionError('Foreign Source domain accepted')
    groups.append('nine-concrete-negative-Source-mutations')
    inputs=[source_ref,S.artifact(__file__),proof['contract'],proof['assembly'],proof['canonical_assembly'],*proof['inputs']]
    for item in inputs:S.checked(item)
    return S.save(receipt,dict(schema='vulkan_java_uniform_presence_Source_tests_v1',verified=True,source_verification=source_ref,groups=groups,
        group_count=len(groups),rejected_Source_mutations=rejected,inputs=inputs,inputs_before_after_equal=True,
        ML_LINK_Native_JVM_GPU_executed=False,original_constructor_or_registry_thread_roots_admitted=False,full_game_ready=False))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--source-verification',type=Path,required=True);parser.add_argument('--receipt',type=Path,required=True)
    args=parser.parse_args();print(json.dumps(run(args.source_verification,args.receipt)),flush=True)
