"""Source-qualified reference LambdaForms with independent invokeBasic CP domains.

Keep the established single-domain contract unchanged. This contract discovers
each CP/descriptor/PC group from the complete original reference dataflow; it
does not translate Code or install captured object addresses into a runtime.
"""
from pathlib import Path
import importlib.util,types
ROOT=Path(__file__).resolve().parents[1]
def load(name,file):
    s=importlib.util.spec_from_file_location(name,ROOT/'scripts'/file);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
BASE=load('reference_multidomain_existing','derived-reference-lambdaform-source.py')
R,L,C,N,M,F,A,H=BASE.R,BASE.L,BASE.C,BASE.N,BASE.M,BASE.F,BASE.A,BASE.H
P=BASE.P;require=BASE.require;PROFILE=BASE.PROFILE;SCHEMA='source_bound_reference_LambdaForm_multidomain_dataflow_v1'
object_parameters=BASE.object_parameters;mixed_occupancy=BASE.mixed_occupancy
entry_shape,DATAFLOW_SOURCE_INVERSE=H.project(BASE.entry_shape,[
    ("require(result is not None and fields and len(sites)==1,'Reference field-backed LF with one signature CP domain required')",
     "require(result is not None and fields and sites,'Reference field-backed LF and explicit signature CP domains required')"),
    ("handle_cast_constants=list(dict.fromkeys(handle_casts)),invoke_constant=constant,invocation_descriptor=site['member']['descriptor'],\n                invoke_PCs=site['PCs']",
     "handle_cast_constants=list(dict.fromkeys(handle_casts)),invoke_sites=[dict(constant=cp,invocation_descriptor=row['member']['descriptor'],invoke_PCs=row['PCs'])for cp,row in sites.items()],\n                invoke_PCs=[op['pc']for op in program if op['opcode']==182]")],{})

def qualify(sources,parent,capture):
    fn=types.FunctionType(R.qualify.__code__,dict(R.__dict__,entry_shape=entry_shape,SCHEMA=SCHEMA,__file__=__file__),R.qualify.__name__)
    proof=fn(sources,parent,capture)
    require(len(proof['entry_shape']['invoke_sites'])>1,'This contract requires multiple original signature CP domains')
    proof.update(signature_domains=len(proof['entry_shape']['invoke_sites']),dataflow_Source_inverse=DATAFLOW_SOURCE_INVERSE)
    proof['inputs'] += [A.artifact(BASE.__file__),A.artifact(R.__file__),A.artifact(P.__file__),A.artifact(H.__file__),A.artifact(P.MIX.__file__)]
    for ref in proof['inputs']:A.checked(ref)
    return proof

_reserve,RESERVATION_SOURCE_INVERSE=H.project(L.reserve,[],dict(qualify=qualify,PROFILE=PROFILE,M=types.SimpleNamespace(occupancy=mixed_occupancy)))
def reserve(sources,parent,previous,capture,definition_source,context,*,capacity=8):
    old=N.read(previous);result=_reserve(sources,parent,previous,capture,definition_source,context,capacity=capacity)
    for slot in result['slots']:slot['reference_dataflow_source']=slot.pop('leaf_integer_getter_source')
    result['templates'][-1]['reference_dataflow_source']=result['templates'][-1].pop('leaf_integer_getter_source')
    result.update(scope='Complete original reference LF with multiple explicit signature CP domains after the mixed ledger',named_additions=[],new_named_classes=0,new_named_methods=0,new_named_fields=0,reservation_Source_inverse=RESERVATION_SOURCE_INVERSE)
    require(result.get('all_named_additions',[])==old.get('all_named_additions',[]),'Every previous named Class must remain exact')
    mixed_occupancy(result);return result
