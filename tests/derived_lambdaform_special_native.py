"""Execute emitted special entries with controlled ASM peers and exact 64-bit arguments."""
from pathlib import Path
import argparse,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


V=load('special_native_existing',ROOT/'tests/derived_lambdaform_virtual_native.py')
F=load('special_native_contract',ROOT/'scripts/derived-lambdaform-special-source.py')
H=V.H
peer_f=types.SimpleNamespace(**dict(F.__dict__,entry_arity=lambda descriptor:len(F.entry_parameters(descriptor, allow_long=True))))
peers,PEER_SOURCE_INVERSE=H.project(V.peers,[],dict(F=peer_f))


def arguments(source,raw,values,integer,ffi):
    types_=source.entry_parameters(raw.methods[0]['descriptor'], allow_long=True)
    return (integer*len(types_))(*(ffi.addressof(values[i]) if kind==source.OBJECT
                                   else 0xfedcba9880000001 if kind=='I' else 0xc004000000000000+i
                                   for i,kind in enumerate(types_)))


def expected_arguments(source,raw,argv):
    """Independent value replay discovers actual receiver/user forwarding order."""
    parameters=source.entry_parameters(raw.methods[0]['descriptor'], allow_long=True)
    locals_={};stack=[];member=object();slot=0
    for kind,value in zip(parameters,argv,strict=True):
        locals_[slot]=int(value)&0xffffffff if kind=='I' else value
        slot+=2 if kind in ('J','D') else 1
    for op in source.C.I.stream(raw.code(raw.methods[0])['bytes']):
        opcode=op['opcode']
        if opcode in(25,42,43,44,45,21,26,27,28,29,22,30,31,32,33,24,38,39,40,41):stack.append(locals_[op['operand']['Local']])
        elif opcode in(58,75,76,77,78,54,59,60,61,62,55,63,64,65,66,57,71,72,73,74):locals_[op['operand']['Local']]=stack.pop()
        elif opcode==1:stack.append(0)
        elif 2<=opcode<=8:stack.append((opcode-3)&0xffffffff)
        elif opcode==89:stack.append(stack[-1])
        elif opcode==192:pass
        elif opcode==184:
            call=raw.member(op['operand']['Constant']);types_,result=source.C.P.signature(call['descriptor']);args=[stack.pop()for _ in types_][::-1]
            if call['name']=='internalMemberName':stack.append(member)
            else:
                assert call['name']=='linkToSpecial'and args[-1]is member
                return args[:-1]
        else:raise AssertionError('Unsupported oracle instruction '+str(opcode))
    raise AssertionError('Original special call was not replayed')


SCALARS="""            integer_slots=[i for i,kind in enumerate(F.entry_parameters(raw.methods[0]['descriptor'], allow_long=True))if kind=='I']
            for position in integer_slots:
                for bits in(0,1,0xffffffff,0x7fffffff,0x80000000,0xffffffff00000000,0xfedcba9880000001):
                    changed=(U64*count)(*argv);changed[position]=bits
                    reset();context=ctx();g['virtual_result'].value=0xfeedbeef12345678;result=call(name,context,changed)
                    good(name,'exact_I_argument_'+str(position)+'_'+str(bits),result==0 and context.kind==context.pending==0 and context.depth==3 and
                        [g['arg'+str(i)].value for i in range(count)]==expected_arguments(F,raw,changed)+[T.addressof(member)])
            for field,value in(('kind',23),('pending',0x123456789ABC)):"""
WIDE_INPUTS="""            for position,kind in enumerate(shape['parameter_descriptors']):
                if kind not in ('J','D'):continue
                for bits in (LONG_BITS if kind=='J' else DOUBLE_BITS):
                    changed=(U64*count)(*argv);changed[position]=bits;before=bytes(changed)
                    expected=expected_arguments(F,raw,changed)+[T.addressof(member)]
                    reset();context=ctx();g['virtual_result'].value=0x4008000000000000
                    result=call(name,context,changed)
                    good(name,'exact_'+kind+'_argument_'+ str(position)+'_'+str(bits),
                         result==(0 if shape['entry_result_descriptor']=='V' else 0x4008000000000000) and
                         context.kind==context.pending==0 and context.depth==3 and bytes(changed)==before and
                         g['key_kind'].value==3 and g['key_return'].value==(109944 if shape['entry_result_descriptor']=='V' else 109943) and
                         [g['arg'+str(i)].value for i in range(count)]==expected)
"""
LONG_BITS = (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000, 0x7fffffffffffffff,
             0x8000000000000000, 0xffffffffffffffff, 0xfedcba9876543210, 0x0123456789abcdef)
# Check raw Java argument and result slots to preserve signed zero, subnormals and NaN payloads.
DOUBLE_BITS = (0, 1, 0x8000000000000000, 0x8000000000000001, 0x0010000000000000, 0x3ff0000000000000,
               0xc004000000000000, 0x7fefffffffffffff, 0x7ff0000000000000,
               0xfff0000000000000, 0x7ff8000012345678, 0xfff0000000000001)

COMMON = [
    ("shape=F.entry_shape(raw.methods[0]['descriptor'],list(F.C.I.stream(raw.code(raw.methods[0])['bytes'])))","shape=F.entry_shape(raw)"),
    ('argv=(U64*count)(*(T.addressof(v)for v in values[:count]))','argv=arguments(F,raw,values,U64,T)'),
    ('==list(argv)[1:]+[T.addressof(member)]','==expected_arguments(F,raw,argv)+[T.addressof(member)]'),
    ("g['key_kind'].value==1","g['key_kind'].value==3"),
]
ENV = dict(F=F, peers=peers, arguments=arguments, expected_arguments=expected_arguments,
           __file__=__file__, DOUBLE_BITS=DOUBLE_BITS, LONG_BITS=LONG_BITS)
_run,RUN_SOURCE_INVERSE=H.project(V.run,COMMON+[
    ("good(name,'int_bits_'+str(bits),result==bits&0xffffffff",
     "good(name,'void_ignores_result_bits_'+str(bits),result==0"),
    ("g['key_return'].value==109940","g['key_return'].value==109944"),
    ("            for field,value in(('kind',23),('pending',0x123456789ABC)):",WIDE_INPUTS+SCALARS),
    ("call(entry,context)==0x80000001","call(entry,context)==0"),
    ("'cold_ClassData_then_virtual'","'cold_ClassData_then_special_void'"),
],ENV)
_double_run,DOUBLE_SOURCE_INVERSE=H.project(V.run,COMMON+[
    ("for bits in(0,1,0xffffffff,0x7fffffff,0x80000000,0xfedcba9880000001):",
     "for bits in DOUBLE_BITS:"),
    ("good(name,'int_bits_'+str(bits),result==bits&0xffffffff",
     "good(name,'double_bits_'+str(bits),result==bits"),
    ("g['key_return'].value==109940","g['key_return'].value==109943"),
    ("g['virtual_result'].value=0x80000001","g['virtual_result'].value=0xc004000000000000"),
    ("call(entry,context)==0x80000001","call(entry,context)==0xc004000000000000"),
    ("'cold_ClassData_then_virtual'","'cold_ClassData_then_special_double'"),
    ("            for field,value in(('kind',23),('pending',0x123456789ABC)):",
     WIDE_INPUTS+"            for field,value in(('kind',23),('pending',0x123456789ABC)):"),
],ENV)


def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source'])
    result=proof['entry_result_descriptor']
    assert result in ('V','D') and proof['entry_shape']['entry_result_descriptor']==result
    shape=proof['entry_shape']
    assert len(shape['parameter_descriptors'])==shape['argument_count'], 'Peer capture requires matching arity'
    long_positions=[i for i,t in enumerate(shape['parameter_descriptors']) if t=='J']
    double_positions=[i for i,t in enumerate(shape['parameter_descriptors']) if t=='D']
    runner,inverse=(_double_run,DOUBLE_SOURCE_INVERSE) if result=='D' else (_run,RUN_SOURCE_INVERSE)
    runner(args)
    path=args.output/'verification.json';receipt=json.loads(path.read_bytes())
    if result=='D':
        receipt.update(double_bit_patterns=list(DOUBLE_BITS),exact_double_result_preserved=True)
    else:
        receipt.update(real_void_result=True)
        if 'I' in shape['parameter_descriptors']:receipt.update(exact_int_user_arguments_and_real_void_result=True)
    if long_positions:
        for position in long_positions:
            for bits in LONG_BITS:
                label='exact_J_argument_'+str(position)+'_'+str(bits)
                assert sum(case['case']==label for case in receipt['cases'])==2*len(ns['slots'])
        receipt.update(long_argument_positions=long_positions,long_bit_patterns=list(LONG_BITS),
                       exact_long_arguments_preserved=True)
    if double_positions:
        for position in double_positions:
            for bits in DOUBLE_BITS:
                label='exact_D_argument_'+str(position)+'_'+str(bits)
                assert sum(case['case']==label for case in receipt['cases'])==2*len(ns['slots'])
        receipt.update(double_argument_positions=double_positions,double_bit_patterns=list(DOUBLE_BITS),
                       exact_double_arguments_preserved=True)
    receipt.update(native_suite_Source_inverse=inverse,peer_domain_Source_inverse=PEER_SOURCE_INVERSE,
                   original_instruction_argument_replay=True,
                   original_MethodHandles_managed_heap_or_GC_executed=False)
    receipt['inputs'] += [F.A.artifact(V.__file__)]
    for ref in receipt['inputs']:F.A.checked(ref)
    path.write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,final_native_receipt=F.A.artifact(path))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
