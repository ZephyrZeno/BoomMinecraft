"""Prepare a typed bound LF from the actual current immutable observation."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('bound_prepare_common',ROOT/'scripts/generated-reference-int-prepare.py')
F=load('bound_prepare_contract',ROOT/'scripts/derived-lambdaform-bound-typed-source.py')
S=load('bound_prepare_types',ROOT/'scripts/derived-lambdaform-bound-typed-support-source.py')
require,dimensions,planned_dimensions,owner_inventory,pe_admission,captured_request=(F.require,BASE.dimensions,BASE.planned_dimensions,BASE.owner_inventory,BASE.pe_admission,BASE.captured_request)
_prepare,PREPARATION_SOURCE_INVERSE=F.H.project(BASE.BASE.prepare,[
    ("previous=io.read(context['state']['next_definition_source']);request=io.read(previous['capture'])","frontier=io.read(context['state']['next_source']);request=captured_request(io,context,frontier)"),
    ("previous['class_file']==request['classfile']","frontier['requested_Classfile']==request['classfile']"),
    ("kind='current_authority_reference_void_intake'","kind='current_authority_typed_bound_intake'")
],dict(F=F,captured_request=captured_request,__file__=__file__))


def prepare(io,context,output,parent_prototype,provenance_prototype,capacity=8):
    unit=context['units']['mhn-intrinsic-basic-signature-pool'];canonical=S.check_current_types(io.checked(unit['assembly']).read_text('utf8'),context['namespace']['type_capacity'])
    ref=_prepare(io,context,output,parent_prototype,provenance_prototype,capacity);result=io.read(ref)
    result.update(current_canonical_types=canonical,current_BSPC_Source=unit['assembly'],preparation_Source_inverse=PREPARATION_SOURCE_INVERSE)
    result['inputs'] += [io.artifact(BASE.__file__),io.artifact(BASE.BASE.__file__),io.artifact(S.__file__),unit['assembly'],context['state']['next_source']]
    for pin in result['inputs']:io.checked(pin)
    return io.save(Path(output)/'bound-preparation-a.json',result)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('context-module','output','parent-prototype','provenance-prototype'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--capacity',type=int,default=8);args=parser.parse_args();io=load('bound_prepare_IO',args.context_module)
    print(json.dumps(dict(verified=True,preparation=prepare(io,io.context(),args.output,args.parent_prototype,args.provenance_prototype,args.capacity))),flush=True)
