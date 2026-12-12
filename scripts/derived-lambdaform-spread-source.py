"""Source-bind array-spread LambdaForms without executing or rewriting Code.

The retained typed dataflow is extended only for a source-declared Object[]
cast/load and the original ordinary checkSpreadArgument(Object,int) call.
The bytecode backend, not these build-time proofs, emits every instruction.
"""
from pathlib import Path
import importlib.util,json,types

ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

BASE=load('spread_existing_typed','derived-lambdaform-reference-typed-source.py')
ARRAYS=load('spread_retained_array_rules','generated-reference-arrays-source.py')
R,L,C,N,M,F,A,H,P=BASE.R,BASE.L,BASE.C,BASE.N,BASE.M,BASE.F,BASE.A,BASE.H,BASE.P
require,PROFILE,mixed_occupancy=BASE.require,BASE.PROFILE,BASE.mixed_occupancy
OBJECT,signature,object_parameters=BASE.OBJECT,BASE.signature,BASE.object_parameters
ARRAY='[Ljava/lang/Object;'
CHECK=dict(owner='java/lang/invoke/MethodHandleImpl',name='checkSpreadArgument',descriptor='(Ljava/lang/Object;I)V',interface=False)
SCHEMA='source_bound_MH_Object_array_spread_dataflow_v1'

# Start from the static, maintained source, not inspect() of generated code.
typed_changes=[(row['before'],row['after']) for row in BASE.BASE.DATAFLOW_SOURCE_INVERSE['edits']]
spread_changes=[
    ("fields, sites = {}, {}", "fields, sites, static_sites = {}, {}, {}\n    array_loads = []"),
    ("require(not name.startswith('['), 'Separate array-cast qualification required')",
     "require(not name.startswith('[') or name==ARRAY, 'Only the exact original Object[] array cast is qualified')"),
    ("elif opcode == 180:", """elif opcode == 50:
            index, array = pop('int'), pop('reference')
            require(array['type']==ARRAY, 'Original typed Object[] receiver required for aaload')
            expression=dict(array_load=array['expression'], index=index['expression'])
            array_loads.append(dict(PC=pc, array=array['expression'], index=index['expression']))
            stack.append(reference('java/lang/Object', expression))
        elif opcode == 180:"""),
    ("elif opcode == 182:", """elif opcode == 184:
            cp = constant(op, 10)
            member = raw.member(cp)
            require(member==CHECK, 'Separate ordinary static member qualification required')
            count, array = pop('int'), pop('reference')
            expression=dict(ordinary_static_constant=cp, arguments=[array['expression'],count['expression']])
            static_sites.setdefault(cp,dict(member=member,PCs=[]))['PCs'].append(pc)
            effects.append(expression)
        elif opcode == 182:"""),
    ("require(result is not None and fields and sites, 'Original field-backed int-result dataflow required')",
     "require(result is not None and fields and sites and static_sites and array_loads, 'Complete original field-backed spread dataflow required')\n    require(any(row['name']==ARRAY for row in casts), 'Original Object[] cast provenance required')"),
    ("parameter_count=parameter_count, expected_reference_maps=maps",
     "static_sites=[dict(constant=cp,member=row['member'],PCs=row['PCs'])for cp,row in static_sites.items()], array_loads=array_loads, array_casts=[row for row in casts if row['name']==ARRAY],\n                parameter_count=parameter_count, expected_reference_maps=maps"),
]
entry_shape,DATAFLOW_SOURCE_INVERSE=H.project(BASE.BASE.BASE.entry_shape,typed_changes+spread_changes,
    dict(signature=signature,OBJECT=OBJECT,N=N,ARRAY=ARRAY,CHECK=CHECK))
_qualify=types.FunctionType(R.qualify.__code__,dict(R.qualify.__globals__,entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__),R.qualify.__name__)

def qualify(sources,parent,capture):
    proof=_qualify(sources,parent,capture)
    raw=C.I.Source(N.checked(proof['class_file']).read_bytes())
    require(not raw.code(raw.methods[1])['handlers'],'Separate initializer handler qualification required')
    shape=proof['entry_shape'];target=sources.lookup('bootstrap',CHECK['owner'])
    require(target is not None and target['origin']['source_id']=='jdk:java.base' and not target['origin'].get('generated'),
            'Original bootstrap java.base static helper required')
    member=C.source_member(sources,target,CHECK['name'],CHECK['descriptor'])
    ordinal,= [i for i,m in enumerate(sources.raw(target).methods) if (m['name'],m['descriptor'])==(CHECK['name'],CHECK['descriptor'])]
    require(member['access']==8 and member['class_id']==4944 and member['method']==46816 and ordinal==10 and member['code_sha256'],
            'Exact original concrete static spread helper identity required')
    object_class=sources.lookup('bootstrap','java/lang/Object')
    array_ref=sources.summary['array_types'];rows=[]
    for line in A.checked(array_ref).open(encoding='utf8'):
        row=json.loads(line)
        if row.get('descriptor')==ARRAY:rows.append(row)
    array=ARRAYS.select(ARRAY,rows,object_class)
    runtime=sources.type_names.get(('bootstrap',ARRAY))
    require(runtime is not None and runtime['id']==array['runtime_type_id'], 'Array catalogue and original runtime metadata must agree')
    _,helper_inputs=A.original_class(sources.summary,target)
    _,object_inputs=A.original_class(sources.summary,object_class)
    proof.update(entry_result_descriptor=shape['entry_result_descriptor'],input_parameter_descriptors=shape['parameter_descriptors'],
        signature_domains=len(shape['invoke_sites']),synthetic_reference_result=False,ordered_call_expressions_preserved=True,
        static_call_members=[dict(constant=row['constant'],PCs=row['PCs'],member=member,declared_slot=ordinal) for row in shape['static_sites']],
        retained_array=array,array_catalogue=array_ref,original_array_catalogue_rows=rows,
        original_component_Class=object_class,original_static_holder=target,dataflow_Source_inverse=DATAFLOW_SOURCE_INVERSE,
        captured_oops_not_runtime_constants=True,original_MH_qualifier_code_unchanged=True)
    proof['inputs'] += [A.artifact(module.__file__) for module in (BASE,BASE.BASE,BASE.BASE.BASE,ARRAYS,H,P,P.MIX)]
    proof['inputs'] += [array_ref,*helper_inputs,*object_inputs]
    for ref in proof['inputs']:A.checked(ref)
    return proof

_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(BASE._reserve.__globals__,qualify=qualify))
reserve=types.FunctionType(BASE.reserve.__code__,dict(BASE.reserve.__globals__,_reserve=_reserve),BASE.reserve.__name__,BASE.reserve.__defaults__)
reserve.__kwdefaults__=BASE.reserve.__kwdefaults__
