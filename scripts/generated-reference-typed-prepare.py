"""Prepare original MH typed compositions from the current captured frontier."""
from pathlib import Path
import argparse,importlib.util,json,types
ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


BASE=load('reference_typed_prepare_common',ROOT/'scripts/generated-bound-typed-prepare.py')
F=load('reference_typed_prepare_contract',ROOT/'scripts/derived-lambdaform-reference-typed-source.py')
S=load('reference_typed_prepare_types',ROOT/'scripts/derived-lambdaform-reference-typed-support-source.py')
require,dimensions,planned_dimensions,owner_inventory,pe_admission,captured_request=(F.require,BASE.dimensions,BASE.planned_dimensions,BASE.owner_inventory,BASE.pe_admission,BASE.captured_request)
_prepare=types.FunctionType(BASE._prepare.__code__,dict(BASE._prepare.__globals__,F=F,__file__=__file__),BASE._prepare.__name__,BASE._prepare.__defaults__)


def prepare(io,context,output,parent_prototype,provenance_prototype,capacity=8):
    unit=context['units']['mhn-intrinsic-basic-signature-pool'];canonical=S.check_current_types(io.checked(unit['assembly']).read_text('utf8'),context['namespace']['type_capacity'])
    ref=_prepare(io,context,output,parent_prototype,provenance_prototype,capacity);result=io.read(ref)
    result.update(kind='current_authority_typed_MH_intake',current_canonical_types=canonical,current_BSPC_Source=unit['assembly'],shared_preparation_Source_inverse=BASE.PREPARATION_SOURCE_INVERSE)
    result['inputs'] += [io.artifact(BASE.__file__),io.artifact(BASE.BASE.__file__),io.artifact(BASE.BASE.BASE.__file__),io.artifact(S.__file__),unit['assembly'],context['state']['next_source']]
    for pin in result['inputs']:io.checked(pin)
    return io.save(Path(output)/'typed-reference-preparation-a.json',result)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('context-module','output','parent-prototype','provenance-prototype'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--capacity',type=int,default=8);args=parser.parse_args();io=load('reference_typed_prepare_IO',args.context_module)
    print(json.dumps(dict(verified=True,preparation=prepare(io,io.context(),args.output,args.parent_prototype,args.provenance_prototype,args.capacity))),flush=True)
