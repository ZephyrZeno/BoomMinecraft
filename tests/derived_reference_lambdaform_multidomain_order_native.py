"""Derive a two-domain reference execution oracle from complete source flow.

No PC table chooses parameter placement. Both intermediate-result positions
and arbitrary distinct declared input locals are checked with real emitted
ASM and controlled peers, not original MethodHandles, a managed heap or GC.
"""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
M=load('order_native_peers',ROOT/'tests/derived_reference_lambdaform_multidomain_native.py');F=M.F;C=M.C
def placement(shape,fields):
    result=shape['result_expression'];calls=shape['invoke_sites'];need=F.require
    need(len(calls)==2 and len(shape['invoke_PCs'])==2 and [F.object_parameters(s['invocation_descriptor'])for s in calls]==[1,2],'One original unary call followed by one binary call required by this fixture')
    first_cp,second_cp=[s['constant']for s in calls];need(result.get('invoke_constant')==second_cp and len(result['arguments'])==2,'Original terminal binary reference call required')
    positions=[i for i,a in enumerate(result['arguments'])if a.get('invoke_constant')==first_cp];need(len(positions)==1,'One retained unary intermediate reference required');mid,=positions;first=result['arguments'][mid];other=result['arguments'][1-mid]
    need(len(first['arguments'])==1 and set(first['arguments'][0])==set(other)=={'parameter'},'Two explicit original input locals required')
    one=first['arguments'][0]['parameter'];two=other['parameter'];count=shape['parameter_count'];need(0<one<count and 0<two<count and one!=two and shape['used_parameter_locals']==sorted([0,one,two]),'Independent declared inputs and original receiver required')
    def field(call):
        receiver=call['receiver'];need(receiver.get('cast')=='java/lang/invoke/MethodHandle','Original handle cast required');value=receiver['value'];cp=value['field_constant'];rows=[r for r in fields if r['constant']==cp];need(len(rows)==1,'One exact original field mapping required');row,=rows
        need(row['reference']and row['storage_bytes']==8 and row['offset']%8==0 and row['offset']<64 and value['receiver']==dict(cast=shape['holder'],value=dict(parameter=0)),'Fixture field must be the original bounded receiver reference');return row
    a,b=field(first),field(result);need(a['holder']==b['holder']and a['offset']!=b['offset'],'Two distinct source-qualified receiver fields required')
    return dict(parameters=count,first_parameter=one,other_parameter=two,intermediate_position=mid,first_field=a['offset']//8,second_field=b['offset']//8,holder=a['holder'],first_field_PC=next(p['pc']for p in shape['program']if p['opcode']==180))
def arguments(p,receiver,first,other,poison):
    out=[poison]*p['parameters'];out[0]=receiver;out[p['first_parameter']]=first;out[p['other_parameter']]=other;return out
def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);p=placement(proof['entry_shape'],proof['field_bindings']);mid='mid'if p['intermediate_position']==0 else'extra';other='extra'if p['intermediate_position']==0 else'mid'
    run_,inverse=F.H.project(C.run,[
        ('argv=(U64*2)(T.addressof(receiver),argument)',"argv=make_argv(T.addressof(receiver),argument,data,0xDEADBEEFDEADBEEF)"),
        ('receiver[4]=second;receiver[5]=first',f"receiver[{p['second_field']}]=second;receiver[{p['first_field']}]=first"),
        ('for mid,final in((intermediate,result),(0,result),(intermediate,0),(argument,argument)):', 'for passed,mid,final,extra,dropped in((argument,intermediate,result,data,0xDEADBEEFDEADBEEF),(argument,0,result,data,0),(argument,intermediate,0,data,argument),(argument,argument,argument,data,0xDEADBEEFDEADBEEF),(0,intermediate,result,data,0),(argument,intermediate,result,0,0),(data,intermediate,result,argument,0),(0,0,0,0,0)):'),
        ('actual=call(name,ctx)\n                good','actual=call(name,ctx,make_argv(T.addressof(receiver),passed,extra,dropped))\n                good'),
        ("('poly_count','receiver1','argument1','receiver2','argument2','mode','argc','return_type','caller')]==[2,first,argument,second,mid,2,1,4591,cid]", "('poly_count','receiver1','argument1','receiver2','argument2','argument3','mode1','argc1','caller1','mode2','argc2','caller2','return_type')]==[2,first,passed,second,"+mid+','+other+',2,1,cid,2,2,cid,4591]'),
        ('(U64*2)(0,argument)','make_argv(0,argument,data,0xDEADBEEFDEADBEEF)'),
        ("g['bad_cast_type'].value=4876",f"g['bad_cast_type'].value={p['holder']}"),
        ("(7,6,slot['methods'][0]['id'],3)",f"(7,{p['first_field_PC']},slot['methods'][0]['id'],3)")],dict(peers=M.peers,make_argv=lambda r,a,b,d:(C.U64*p['parameters'])(*arguments(p,r,a,b,d)),__file__=__file__))
    run_(args);path=args.output/'verification.json';value=json.loads(path.read_bytes());value.update(source_derived_argument_placement=p,fixture_source_inverse=inverse,both_signature_domains_checked=True,unused_parameters_poisoned=True)
    value['inputs'] += [F.A.artifact(M.__file__),F.A.artifact(F.__file__),ns['definition_source']]
    for ref in value['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):p.add_argument('--'+name,type=Path,required=True)
    run(p.parse_args())
