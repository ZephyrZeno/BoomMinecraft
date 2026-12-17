"""Execute original BMH ASM with typed argv/signature capture and ASM peers.

Peers are controlled, not original MH objects, a managed heap, GC or the game.
An independent replay checks argument types, Java int truncation and raw 64-bit arguments and results.
"""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('bound_native_controlled_suite',ROOT/'tests/derived_reference_lambdaform_void_native.py')
F=load('bound_native_dataflow',ROOT/'scripts/derived-lambdaform-bound-typed-source.py')
S=load('bound_native_types',ROOT/'scripts/derived-lambdaform-bound-typed-support-source.py')
U64,MAX_RAW=BASE.U64,BASE.MAX_RAW


def expected_calls(shape,bindings,parameters,results,caller):
    locals_,stack,records={},[],[]
    index=0
    for descriptor,parameter in zip(shape['parameter_descriptors'],parameters,strict=True):
        locals_[index]=parameter
        index+=2 if descriptor in ('D','J') else 1
    fields={r['constant']:r for r in bindings};sites={r['constant']:r for r in shape['invoke_sites']}
    for op in shape['program']:
        opcode=op['opcode']
        if opcode in(25,42,43,44,45,21,26,27,28,29,24,38,39,40,41,22,30,31,32,33):
            value=locals_[op['operand']['Local']];stack.append(value&0xffffffff if opcode in(21,26,27,28,29)else value)
        elif opcode in(58,75,76,77,78,54,59,60,61,62,57,71,72,73,74,55,63,64,65,66):
            value=stack.pop();locals_[op['operand']['Local']]=value&0xffffffff if opcode in(54,59,60,61,62)else value
        elif opcode==1:stack.append(0)
        elif 2<=opcode<=8:stack.append((opcode-3)&0xffffffff)
        elif opcode in (9,10):stack.append(opcode-9)
        elif opcode==89:stack.append(stack[-1])
        elif opcode==192:pass
        elif opcode==180:
            field,receiver=fields[op['operand']['Constant']],stack.pop();assert receiver==parameters[0]
            stack.append(U64.from_address(receiver+field['offset']).value)
        elif opcode==182:
            cp=op['operand']['Constant'];descriptor=sites[cp]['invocation_descriptor']
            if 'J' in shape['parameter_descriptors']:
                types,result=F.LONG_FLOW.signature(descriptor,allow_zero_user=True)
            elif shape['entry_result_descriptor'] == 'J':
                types,result=F.long_signature(descriptor,allow_zero_user=True)
            else:
                types,result=F.signature(descriptor,allow_zero_user=True,allow_double=F.double_shape(shape))
            args=[stack.pop()for _ in types][::-1];receiver=stack.pop();ret=S.return_type_id(descriptor)
            records.append([receiver,len(types),ret,caller,cp,2,len(types)+1,0,receiver,*args])
            if result!='V':stack.append(results[len(records)-1]&0xffffffff if result=='I'else results[len(records)-1])
        elif opcode in (173, 175):
            assert opcode == {'J': 173, 'D': 175}[shape['entry_result_descriptor']]
            assert len(stack)==1 and stack.pop()==results[-1]
        elif opcode==177:assert not stack
        else:raise AssertionError('Separate native replay required for opcode '+str(opcode))
    return records


def peers(imports,slots):
    text,ids,names,inverse=BASE.peers(imports,slots)
    before='PUBLIC test_poly_results\n';after=f'PUBLIC test_poly_types\ntest_poly_types QWORD {BASE.MAX_CALLS*MAX_RAW} DUP(0)\n'+before
    assert text.count(before)==1;text=text.replace(before,after)
    before2='poly_select_failure:\n';after2=f'''poly_select_failure:
 mov r8,QWORD PTR [rsp+48]
 mov r10d,DWORD PTR [r8+16]
 mov rdx,QWORD PTR [r8+32]
 mov rax,QWORD PTR [test_poly_count]
 dec rax
 imul rax,rax,{MAX_RAW*8}
 lea r8,test_poly_types
 add r8,rax
 xor r9d,r9d
poly_copy_types:
 cmp r9,r10
 jae poly_choose_failure
 mov eax,DWORD PTR [rdx+r9*4]
 mov QWORD PTR [r8+r9*8],rax
 inc r9
 jmp poly_copy_types
poly_choose_failure:
'''
    assert text.count(before2)==1;text=text.replace(before2,after2)
    return text,ids,names+['poly_types'],dict(parent=inverse,typed_capture=[dict(before=before,after=after),dict(before=before2,after=after2)])


def types_match(g,shape):
    sites={site['constant']:site for site in shape['invoke_sites']}
    for i,pc in enumerate(shape['invoke_PCs']):
        cp=next(op['operand']['Constant']for op in shape['program']if op['pc']==pc);wanted=S.argument_types(sites[cp]['invocation_descriptor'],allow_zero_user=True)
        for j,value in enumerate(wanted):
            if U64.from_address(BASE.T.addressof(g['poly_types'])+8*(i*MAX_RAW+j)).value!=value:return False
    return True


DOUBLE_BITS = (0, 0x8000000000000000, 1, 0x8000000000000001, 0x0010000000000000,
               0x3ff0000000000000, 0xbff8000000000000, 0x7fefffffffffffff,
               0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000012345678, 0xfff80000abcdef01)


# Include sign changes, both sides of the 32-bit boundary and independent high/low words.
LONG_BITS = (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, 0x100000000,
             0x7fffffffffffffff, 0x8000000000000000, 0xffffffffffffffff,
             0x0123456789abcdef, 0xfedcba9876543210)


def expected_return(shape, values):
    result = shape['entry_result_descriptor']
    assert result in ('V', 'D', 'J')
    return 0 if result == 'V' else values[-1]


VARIATIONS="""variations=[(parameters,defaults)]
    if shape['entry_result_descriptor'] in ('D','J'):
        for value in (LONG_BITS if shape['entry_result_descriptor']=='J' else DOUBLE_BITS):
            variations.append((parameters, defaults[:-1]+[value]))
    for index,descriptor in enumerate(shape['parameter_descriptors']):
        if descriptor in ('I','D','J'):
            bits=LONG_BITS if descriptor=='J' else DOUBLE_BITS if descriptor=='D' else (0,1,-1,0x7fffffff,-0x80000000,0x12345678,0xfeedbeef80000001)
            for value in bits:
                changed=parameters[:];changed[index]=value&0xffffffffffffffff;variations.append((changed,defaults))"""
_run,SUITE_SOURCE_INVERSE=F.H.project(BASE.run,[
    ('variations=[(parameters,defaults)]',VARIATIONS),
    (";return fn(T.byref(ctx)if ctx is not None else None,argv)", """
        original = bytes(argv) if argv is not None else None
        result = fn(T.byref(ctx)if ctx is not None else None,argv)
        assert argv is None or bytes(argv) == original
        return result"""),
    ("call(name,ctx,params)==0", "call(name,ctx,params)==expected_return(shape,values)"),
    ("'cold_ClassData',call(entry,ctx)==0", "'cold_ClassData',call(entry,ctx)==expected_return(shape,defaults)"),
    ("return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))",
     "return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))and types_match(g,shape)")
],dict(F=F,expected_calls=expected_calls,peers=peers,types_match=types_match,__file__=__file__,
       DOUBLE_BITS=DOUBLE_BITS,LONG_BITS=LONG_BITS,expected_return=expected_return))


def run(args):
    _run(args);file=args.output/'verification.json';value=json.loads(file.read_bytes())
    definition=F.N.read(F.N.read(value['namespace'])['definition_source'])
    is_double=definition['entry_result_descriptor']=='D'
    shape=definition['entry_shape']
    for position,descriptor in enumerate(shape['parameter_descriptors']):
        if descriptor=='D':
            assert position in [arg.get('parameter') for call in shape['ordered_call_expressions']
                                for arg in call['arguments']], 'Double input was not forwarded'
    long_inputs=[i for i,d in enumerate(shape['parameter_descriptors']) if d=='J']
    for position in long_inputs:
        index=shape['parameter_local_slots'][position]
        assert any(arg.get('parameter')==index for call in shape['ordered_call_expressions']
                   for arg in call['arguments']), 'Long input was not forwarded'
    double_inputs=[i for i,d in enumerate(shape['parameter_descriptors']) if d=='D']
    value.update(exact_int_argument_bits_and_type_vectors_checked=True,original_Object_and_int_GC_maps_separately_checked=True,
                 double_argument_positions=double_inputs,argv_unchanged=True,
                 long_argument_positions=long_inputs,
                 long_argument_bits_checked=list(LONG_BITS) if long_inputs else [],
                 double_argument_bits_checked=list(DOUBLE_BITS) if double_inputs else [],
                 real_void_result_ignores_peer_RAX=definition['entry_result_descriptor']=='V',
                 long_result_bits_checked=list(LONG_BITS) if definition['entry_result_descriptor']=='J' else [],
                 double_result_bits_checked=list(DOUBLE_BITS) if is_double else [],native_suite_Source_inverse=SUITE_SOURCE_INVERSE)
    value['inputs'] += [F.A.artifact(BASE.__file__),F.A.artifact(S.__file__),F.A.artifact(F.__file__)]
    for ref in value['inputs']:F.A.checked(ref)
    file.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,native_proof=F.A.artifact(file))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
