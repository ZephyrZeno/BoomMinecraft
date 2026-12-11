"""Qualify complete field-backed BMH Object/int dataflow, not opcode templates.

Original final fields, casts, invokeBasic CPs and ClassData remain source-bound.
The existing bytecode backend owns Code emission. Captured oops are never Code.
"""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,file):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('bound_typed_flow','derived-reference-lambdaform-int-source.py')
R,L,C,N,M,F,A,H,P=BASE.R,BASE.L,BASE.C,BASE.N,BASE.M,BASE.F,BASE.A,BASE.H,BASE.P
require,PROFILE,mixed_occupancy=BASE.require,BASE.PROFILE,BASE.mixed_occupancy
SCHEMA='source_bound_BMH_exact_Object_int_dataflow_v1'
OBJECT='Ljava/lang/Object;'


def signature(descriptor,*,allow_zero_user=False):
    require(isinstance(descriptor,str),'Original typed descriptor required')
    parameters,result=C.P.signature(descriptor)
    require((parameters or allow_zero_user)and len(parameters)<=31 and all(p in(OBJECT,'I')for p in parameters)and
            result in(OBJECT,'I','V'),'Exact bounded Object/int parameters and Object/int/void result required')
    return parameters,result


def object_parameters(descriptor,*,allow_zero_user=False):
    """Compatibility count only; callers must not infer that each value is a ref."""
    return len(signature(descriptor,allow_zero_user=allow_zero_user)[0])


entry_shape,DATAFLOW_SOURCE_INVERSE=H.project(BASE.entry_shape,[
    ("parameter_count = object_parameters(method['descriptor'])","parameter_descriptors,result_descriptor=signature(method['descriptor']);parameter_count=len(parameter_descriptors)"),
    ("method['name'] == 'invoke' and method['descriptor'].endswith(')I')","N.static_entry_pair(raw.methods)==method and parameter_descriptors[0]==OBJECT"),
    ("locals_ = {i: reference('java/lang/Object', dict(parameter=i)) for i in range(parameter_count)}",
     "locals_={i:reference('java/lang/Object',dict(parameter=i))if p==OBJECT else dict(kind='int',type='I',expression=dict(parameter=i))for i,p in enumerate(parameter_descriptors)}"),
    ("elif opcode == 89:","elif 2<=opcode<=8:\n            stack.append(dict(kind='int',type='I',expression=dict(integer=opcode-3)))\n        elif opcode == 89:"),
    ("count = object_parameters(member['descriptor'], allow_zero_user=True)","argument_descriptors,call_result=signature(member['descriptor'],allow_zero_user=True);count=len(argument_descriptors)"),
    ("arguments = [pop('reference') for _ in range(count)][::-1]","arguments=[pop('reference'if p==OBJECT else'int')for p in argument_descriptors[::-1]][::-1]"),
    ("else:\n                stack.append(reference('java/lang/Object', expression))","elif call_result==OBJECT:\n                stack.append(reference('java/lang/Object', expression))"),
    ("elif opcode == 172:\n            result = pop('int')['expression']\n            require(not stack and position == len(program) - 1, 'One complete terminal ireturn required')",
     "elif opcode in(172,176,177):\n            require(opcode=={'I':172,OBJECT:176,'V':177}[result_descriptor],'Exact original terminal result type required')\n            result=dict(void_effects=effects)if opcode==177 else pop('int'if opcode==172 else'reference')['expression']\n            require(not stack and position==len(program)-1,'Complete original terminal return with no discarded operand required')"),
    ("entry_result_descriptor='I')","entry_result_descriptor=result_descriptor,parameter_descriptors=parameter_descriptors)")
],dict(signature=signature,OBJECT=OBJECT,N=N))

_qualify,QUALIFIER_SOURCE_INVERSE=H.project(R.qualify,[
    ("'java/lang/invoke/LambdaForm$MH'","'java/lang/invoke/LambdaForm$BMH'")
],dict(entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__))


def qualify(sources,parent,capture):
    proof=_qualify(sources,parent,capture);raw=C.I.Source(N.checked(proof['class_file']).read_bytes())
    require(not raw.code(raw.methods[1])['handlers'],'Separate ClassData initializer handler qualification required')
    proof.update(entry_result_descriptor=proof['entry_shape']['entry_result_descriptor'],
                 input_parameter_descriptors=proof['entry_shape']['parameter_descriptors'],
                 signature_domains=len(proof['entry_shape']['invoke_sites']),synthetic_reference_result=False,
                 ordered_call_expressions_preserved=True,dataflow_Source_inverse=DATAFLOW_SOURCE_INVERSE,
                 qualifier_Source_inverse=QUALIFIER_SOURCE_INVERSE)
    proof['inputs'] += [A.artifact(module.__file__)for module in(BASE,R,P,H,P.MIX)]
    for ref in proof['inputs']:A.checked(ref)
    return proof


_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(qualify=qualify,PROFILE=PROFILE,M=types.SimpleNamespace(occupancy=mixed_occupancy)))


def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['typed_bound_dataflow_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['typed_bound_dataflow_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Source-qualified typed bound LF after the complete retained ledger',named_additions=[],
                  new_named_classes=0,new_named_methods=0,new_named_fields=0,reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result['all_named_additions']==old['all_named_additions'],'All prior named identities must remain exact')
    mixed_occupancy(result);return result
