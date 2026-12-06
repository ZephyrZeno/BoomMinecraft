"""Execute every actual predicate object with explicit controlled ASM peers.

The maintained static-cohort harness supplies lifecycle and Context injections.
This projection checks low32 integer argv, lowbit boolean results, scalar field
widths, nullable reference captures and cleanup failures for the actual50 records.
Original Java targets, heap/type and trace services remain controlled peers.
"""
from pathlib import Path
import argparse
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value

BASE=load('int_predicate_native_preserved_harness',ROOT/'tests/normal_lambda_static_cohort_native.py')
F=load('int_predicate_native_contract',ROOT/'scripts/normal-lambda-int-predicate-cohort-source.py')

selected="selected=records if include_all else[g for g in records if g['contract']['rule']in(F.SHARED_RULE,F.E.RULE)]"
selected_new="assert include_all and all(F.domain(g['contract'])for g in records);selected=records"
target_check="            good('target_arguments_'+hex(bits),result==globals_['result'].value and list(target_argv)[:n+len(dynamic)]==expected+dynamic and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)"
target_new="""            good('target_arguments_'+hex(bits),result==(globals_['result'].value&1)and list(target_argv)[:n+len(dynamic)]==expected+[v&0xFFFFFFFF for v in dynamic]and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)
            for integer in(0,1,47,48,57,58,0x7FFFFFFF,0x80000000,0xFFFFFFFF):
                reset();ctx=context();globals_['result'].value=1
                result=invoke(sam,ctx,(U64*2)(closure,0xBADF00D000000000|integer))
                good('int_argv_'+str((bits,integer)),result==1 and target_argv[n]==integer and list(target_argv)[:n]==expected and ctx.kind==ctx.pending==0 and ctx.depth==3)
            for peer_result in(0,1,2,3,0xFFFFFFFFFFFFFFFF,0x8000000000000000,0x8000000000000001):
                reset();ctx=context();globals_['result'].value=peer_result
                result=invoke(sam,ctx,(U64*2)(closure,0xFFFFFFFF80000000))
                good('boolean_lowbit_'+str((bits,peer_result)),result==(peer_result&1)and ctx.kind==ctx.pending==0 and ctx.depth==3)"""
boundary="        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):"
boundary_new="""        for role,uid,args_ in(('factory',factory,argv),('SAM',sam,sam_args)):
            reset();ctx=context();globals_['cleanup_failure'].value=1;result=invoke(uid,ctx,args_)
            good('clean_trace_leave_failure_'+role,result==0 and(ctx.kind!=0 or ctx.pending!=0)and ctx.depth==3 and sum(e[0]==I.HELPERS['trace_leave']for e in events())>=1)
        if any(F.C.reference(t)for t in p['captures']):
            null_capture=[0 if F.C.reference(t)else value for t,value in zip(p['captures'],captured)]
            reset();ctx=context();nullable=invoke(factory,ctx,(U64*n)(*null_capture));assert nullable and ctx.kind==ctx.pending==0
            reset();ctx=context();globals_['result'].value=1;result=invoke(sam,ctx,(U64*2)(nullable,7))
            good('nullable_reference_captures',result==1 and list(target_argv)[:n]==[v&0xFFFFFFFF if t=='I'else v for t,v in zip(p['captures'],null_capture)]and target_argv[n]==7 and ctx.kind==ctx.pending==0)
        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):"""

run,RUN_INVERSE=F.H.project(BASE.run,[
    (selected,selected_new),
    ("(__file__,N.__file__,I.__file__","(__file__,BASE_SOURCE,N.__file__,I.__file__"),
    ("dynamic=[ctypes.addressof(v)for v in dynamic_objects]","dynamic=[0xDEADBEEF80000000]"),
    (target_check,target_new),
    ("good('nullable_reference_SAM',result==globals_['result'].value","good('integer_zero_SAM',result==(globals_['result'].value&1)"),
    (boundary,boundary_new),
    ("fixture_source_inverse=inverse,","fixture_source_inverse=inverse,run_source_inverse=RUN_INVERSE,")],
    dict(F=F,BASE_SOURCE=Path(BASE.__file__),__file__=__file__))
run=F.clone(run,RUN_INVERSE=RUN_INVERSE)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.set_defaults(all_sites=True)
    run(parser.parse_args())
