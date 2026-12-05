"""Execute actual noninitializing static Code with full-width scalar ASM peers."""
import argparse
import importlib.util
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module
V=load('static_key_native_retained_tests',ROOT/'tests/derived_lambdaform_virtual_native.py')
F=load('static_key_native_original_Code',ROOT/'scripts/derived-lambdaform-static-key-source.py')
H=V.H
def _arguments(source,raw,values,integer,ffi):
    return(integer*source.entry_arity(raw.methods[0]['descriptor']))(*(ffi.addressof(values[index])if kind=='Ljava/lang/Object;'else 0xffffffff80000001 if index%2 else 0xfedcba987fffffff for index,kind in enumerate(source.entry_parameters(raw.methods[0]['descriptor']))))
def _expected_arguments(source,raw,arguments):
    return[int(value)&0xffffffff if kind in('I','F')else value for kind,value in zip(source.entry_parameters(raw.methods[0]['descriptor'])[1:],list(arguments)[1:])]
peers,PEER_SOURCE_INVERSE=H.project(V.peers,[],dict(F=F))
run,RUN_SOURCE_INVERSE=H.project(V.run,[
    ("g['key_kind'].value==1","g['key_kind'].value==2"),('argv=(U64*count)(*(T.addressof(v)for v in values[:count]))','argv=_arguments(F,raw,values,U64,T)'),
    ('==list(argv)[1:]+[T.addressof(member)]','==_expected_arguments(F,raw,argv)+[T.addressof(member)]'),
    ("            for field,value in(('kind',23),('pending',0x123456789ABC)):","""            scalar_slots=[index for index,kind in enumerate(F.entry_parameters(raw.methods[0]['descriptor']))if kind!='Ljava/lang/Object;']
            if scalar_slots:
                parameters=F.entry_parameters(raw.methods[0]['descriptor'])
                pairs=((0,0x80000000),(0x7f800000,0xff800000),(0x7fc00001,0xffc12345),(0x7f800001,0xff800001),(1,0x007fffff),(0x3f800000,0xbf800000),(0x1234567880000000,0xfedcba987fc54321))if'F'in parameters else((0,0x8000000000000000),(0x7ff0000000000000,0xfff0000000000000),(0x7ff8000000000001,0xfff8123456789abc),(0x7ff0000000000001,0xfff0000000000001),(1,0x000fffffffffffff),(0x3ff0000000000000,0xbff0000000000000),(0x7fefffffffffffff,0x0010000000000000))if'D'in parameters else((0,0),(1,0xffffffffffffffff),(0x8000000000000000,0x7fffffffffffffff),(0x100000000,0xfedcba9880000001),(0x7fffffffffffffff,0x8000000000000000),(0xffffffffffffffff,0xffffffff00000000))
                if len(scalar_slots)==1:pairs=tuple(dict.fromkeys((value,)for pair in pairs for value in pair))
                for pair in pairs:
                    arguments=(U64*count)(*argv)
                    for index,position in enumerate(scalar_slots):arguments[position]=pair[index%2]
                    reset();context=ctx();g['virtual_result'].value=0x80000001;result=call(name,context,arguments)
                    good(name,'typed_scalar_arguments_'+str(pair),result==0x80000001 and context.kind==context.pending==0 and context.depth==3 and
                        [g['arg'+str(index)].value for index in range(count)]==_expected_arguments(F,raw,arguments)+[T.addressof(member)])
            for field,value in(('kind',23),('pending',0x123456789ABC)):""")],dict(F=F,peers=peers,_arguments=_arguments,_expected_arguments=_expected_arguments,__file__=__file__))
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
