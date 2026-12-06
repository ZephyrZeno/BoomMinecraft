"""Execute actual reference-predicate objects with explicit controlled ASM peers."""
from pathlib import Path
import argparse
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
BASE=load('reference_predicate_preserved_native_harness',ROOT/'tests/normal_lambda_static_cohort_native.py')
F=load('reference_predicate_native_contract',ROOT/'scripts/normal-lambda-reference-predicate-source.py')
selected="selected=records if include_all else[g for g in records if g['contract']['rule']in(F.SHARED_RULE,F.E.RULE)]"
boolean_cases="""            good('target_arguments_'+hex(bits),result==(globals_['result'].value&1)and list(target_argv)[:n+len(dynamic)]==expected+dynamic and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)
            for peer_result in(0,1,2,3,0xFFFFFFFFFFFFFFFF,0x8000000000000000,0x8000000000000001):
                reset();ctx=context();globals_['result'].value=peer_result
                result=invoke(sam,ctx,sam_args)
                good('boolean_lowbit_'+hex(peer_result),result==(peer_result&1)and list(target_argv)[:n+len(dynamic)]==expected+dynamic and ctx.kind==ctx.pending==0 and ctx.depth==3)"""
boundaries="""        if n:
            reset();ctx=context();nullable=invoke(factory,ctx,(U64*n)(*([0]*n)))
            assert nullable and ctx.kind==ctx.pending==0
            reset();ctx=context();globals_['result'].value=1
            result=invoke(sam,ctx,(U64*(1+len(dynamic)))(nullable,*dynamic))
            good('nullable_reference_captures',result==1 and list(target_argv)[:n+len(dynamic)]==[0]*n+dynamic and ctx.kind==ctx.pending==0)
        for role,uid,args_ in(('factory',factory,argv),('SAM',sam,sam_args)):
            reset();ctx=context();globals_['cleanup_failure'].value=1
            result=invoke(uid,ctx,args_)
            good('clean_trace_leave_failure_'+role,result==0 and(ctx.kind!=0 or ctx.pending!=0)and ctx.depth==3)
        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):"""
run,RUN_INVERSE=F.H.project(BASE.run,[
    (selected,"assert include_all and all(F.domain(g['contract'])for g in records);selected=records"),
    ("(__file__,N.__file__,I.__file__","(__file__,BASE_SOURCE,N.__file__,I.__file__"),
    ("patterns=float_bits if 'F'in p['captures']else(0,0xFFFFFFFF,0x7FFFFFFF,0x80000000,1,0x12345678)","patterns=(0,)"),
    ("            good('target_arguments_'+hex(bits),result==globals_['result'].value and list(target_argv)[:n+len(dynamic)]==expected+dynamic and sum(e[0]==target for e in sam_events)==1 and ctx.kind==ctx.pending==0 and ctx.depth==3)",boolean_cases),
    ("good('nullable_reference_SAM',result==globals_['result'].value","good('nullable_reference_SAM',result==(globals_['result'].value&1)"),
    ("        for role,uid,args_,sample in(('factory',factory,argv,factory_events),('SAM',sam,sam_args,sam_events)):",boundaries),
    ("fixture_source_inverse=inverse,","fixture_source_inverse=inverse,run_source_inverse=RUN_INVERSE,")],dict(F=F,BASE_SOURCE=Path(BASE.__file__),__file__=__file__))
run=F.clone(run,RUN_INVERSE=RUN_INVERSE)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('source','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.set_defaults(all_sites=True)
    run(parser.parse_args())
