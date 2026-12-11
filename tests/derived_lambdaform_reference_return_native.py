"""Execute reference-return MH compositions with controlled assembly peers.

Every original instruction is independently replayed for argument order and the
returned reference. The peers are fixtures, not original MethodHandles, a GC,
or a full Minecraft startup.
"""
from pathlib import Path
import argparse
import importlib.util
import json

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


BASE=load('reference_return_native_base',ROOT/'tests/derived_reference_lambdaform_void_native.py')
TYPED=load('reference_return_native_types',ROOT/'tests/derived_lambdaform_bound_typed_native.py')
F=load('reference_return_native_contract',ROOT/'scripts/derived-lambdaform-reference-typed-source.py')
U64=BASE.U64


def replay(shape,bindings,parameters,results,caller):
    locals_=dict(enumerate(parameters));stack=[];records=[]
    fields={row['constant']:row for row in bindings}
    sites={row['constant']:row for row in shape['invoke_sites']}
    for op in shape['program']:
        opcode=op['opcode']
        if opcode in (25,42,43,44,45):stack.append(locals_[op['operand']['Local']])
        elif opcode in (58,75,76,77,78):locals_[op['operand']['Local']]=stack.pop()
        elif opcode==1:stack.append(0)
        elif opcode==89:stack.append(stack[-1])
        elif opcode==192:pass
        elif opcode==180:
            field=fields[op['operand']['Constant']];receiver=stack.pop()
            assert receiver==parameters[0] and field['offset']%8==0
            stack.append(U64.from_address(receiver+field['offset']).value)
        elif opcode==182:
            cp=op['operand']['Constant'];descriptor=sites[cp]['invocation_descriptor']
            types,result=F.signature(descriptor,allow_zero_user=True)
            assert all(t==F.OBJECT for t in types) and result==F.OBJECT
            arguments=[stack.pop()for _ in types][::-1];receiver=stack.pop()
            records.append([receiver,len(types),4591,caller,cp,2,len(types)+1,0,receiver,*arguments])
            stack.append(results[len(records)-1])
        elif opcode==176:
            assert len(stack)==1 and op is shape['program'][-1]
            return records,stack.pop()
        else:raise AssertionError('Separate reference-return fixture required for opcode '+str(opcode))
    raise AssertionError('Missing original reference return')


def expected_calls(shape,bindings,parameters,results,caller):
    return replay(shape,bindings,parameters,results,caller)[0]


_run,SUITE_SOURCE_INVERSE=F.H.project(BASE.run,[
    ("call(name,ctx,params)==0 and ctx.kind==ctx.pending==0",
     "call(name,ctx,params)==replay(shape,fields,params,values,cid)[1] and ctx.kind==ctx.pending==0"),
    ("call(entry,ctx)==0 and root.value==data and ctx.kind==ctx.pending==0",
     "call(entry,ctx)==replay(shape,fields,parameters,defaults,cid)[1] and root.value==data and ctx.kind==ctx.pending==0"),
    ("return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))",
     "return g['poly_count'].value==len(expected)and all(list(records[i*RECORD_WORDS:i*RECORD_WORDS+len(row)])==row for i,row in enumerate(expected))and types_match(g,shape)"),
],dict(F=F,replay=replay,expected_calls=expected_calls,peers=TYPED.peers,
       types_match=TYPED.types_match,__file__=__file__))


def run(args):
    ns=F.N.read(F.A.artifact(args.namespace));proof=F.N.read(ns['definition_source']);shape=proof['entry_shape']
    assert shape['entry_result_descriptor']==F.OBJECT and all(t==F.OBJECT for t in shape['parameter_descriptors'])
    _run(args)
    target=args.output/'verification.json';value=json.loads(target.read_bytes())
    value.update(original_reference_return_value_checked=True,raw_type_vectors_checked=True,
                 intermediate_references_and_repeated_calls_checked=True,native_suite_Source_inverse=SUITE_SOURCE_INVERSE)
    value['inputs'] += [F.A.artifact(m.__file__)for m in (BASE,TYPED,F)]
    for reference in value['inputs']:F.A.checked(reference)
    target.write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,cases=value['case_count'],receipt=F.A.artifact(target))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('namespace','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
