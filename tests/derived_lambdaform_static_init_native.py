"""Execute actual static-init Code with controlled ASM peers and kind2 keys."""
import argparse
import importlib.util
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_init_native_original_tests',ROOT/'tests/derived_lambdaform_virtual_native.py')
F=load('static_init_native_original_Code',ROOT/'scripts/derived-lambdaform-static-init-source.py')
H=V.H
def _arguments(source,raw,values,integer,ffi):
    parameters=source.entry_parameters(raw.methods[0]['descriptor'])
    return(integer*len(parameters))(*(ffi.addressof(values[index])if kind=='Ljava/lang/Object;'else 0xffffffff80000001 if index%2 else 0xfedcba987fffffff for index,kind in enumerate(parameters)))
def _expected_arguments(source,raw,arguments):
    return[int(value)&0xffffffff if kind in('I','F')else value for kind,value in zip(source.entry_parameters(raw.methods[0]['descriptor'])[1:],list(arguments)[1:])]
base_peers,PEER_DOMAIN_SOURCE_INVERSE=H.project(V.peers,[],dict(F=F))
def peers(imports,slots):
    oldimports=[name.replace('boom_m45856','boom_m45855')for name in imports]
    text,ids,names,proof=base_peers(oldimports,slots);original=text;count=text.count('boom_m45855');assert count>0
    text=text.replace('boom_m45855','boom_m45856');assert text.count('boom_m45856')==count and text.replace('boom_m45856','boom_m45855')==original
    ids['boom_m45856']=ids.pop('boom_m45855')
    return text,ids,names,dict(original_peer=proof,helper_label_renamed_only=True,whole_previous_Source_inverse=True,occurrences=count,domain=PEER_DOMAIN_SOURCE_INVERSE)
run,RUN_SOURCE_INVERSE=H.project(V.run,[
    ("ids['boom_m45855']","ids['boom_m45856']"),
    ("for helper in('boom_trace_enter','boom_m45855'","for helper in('boom_trace_enter','boom_m45856'"),
    ("g['key_kind'].value==1","g['key_kind'].value==2"),
    ('H.__file__,F.__file__,TOOL','H.__file__,F.__file__,F.U.__file__,TOOL'),
    ('argv=(U64*count)(*(T.addressof(v)for v in values[:count]))','argv=_arguments(F,raw,values,U64,T)'),
    ('==list(argv)[1:]+[T.addressof(member)]','==_expected_arguments(F,raw,argv)+[T.addressof(member)]'),
    ("            for field,value in(('kind',23),('pending',0x123456789ABC)):","""            parameters=F.entry_parameters(raw.methods[0]['descriptor']);integer_slots=[index for index,kind in enumerate(parameters)if kind!='Ljava/lang/Object;']
            if integer_slots:
                pairs=((0,0x80000000),(0x7f800000,0xff800000),(0x7fc00001,0xffc12345),(0x7f800001,0xff800001),(1,0x007fffff),(0x3f800000,0xbf800000),(0x1234567880000000,0xfedcba987fc54321))if'F'in parameters else((0,0x8000000000000000),(0x7ff0000000000000,0xfff0000000000000),(0x7ff8000000000001,0xfff8123456789abc),(0x7ff0000000000001,0xfff0000000000001),(1,0x000fffffffffffff),(0x3ff0000000000000,0xbff0000000000000))if'D'in parameters else((0,0),(1,0xffffffffffffffff),(0x8000000000000000,0x7fffffffffffffff),(0x100000000,0xfedcba9880000001),(0x7fffffffffffffff,0x8000000000000000),(0xffffffffffffffff,0xffffffff00000000))if'J'in parameters else((0,0),(0xffffffff,1),(0x80000000,0x7fffffff),(0x100000000,0xfedcba9880000001),(0x7fffffff,0x80000000),(0xffffffffffffffff,0xffffffff00000000))
                for pair in pairs:
                    arguments=(U64*count)(*argv)
                    for index,position in enumerate(integer_slots):arguments[position]=pair[index%2]
                    reset();context=ctx();g['virtual_result'].value=0x80000001;result=call(name,context,arguments)
                    good(name,'typed_scalar_arguments_'+str(pair),result==0x80000001 and context.kind==context.pending==0 and context.depth==3 and
                        [g['arg'+str(index)].value for index in range(count)]==_expected_arguments(F,raw,arguments)+[T.addressof(member)])
            for field,value in(('kind',23),('pending',0x123456789ABC)):""")],dict(F=F,peers=peers,_arguments=_arguments,_expected_arguments=_expected_arguments,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
