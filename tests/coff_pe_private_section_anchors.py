"""Read-only real-PE regression for a source-private eight-byte constant table."""
import argparse
import hashlib
import importlib.util
import json
import mmap
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value);return value


def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))


def main(args):
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    E=load('private_anchor_real_PE',ROOT/'.boom/post-hidden-normal-actual-graph-review-v663-a/pe-evidence-e.py')
    A=load('private_anchor_Source_projector',ROOT/'scripts/coff-pe-private-section-anchors.py')
    materialize,inverse=A.project(E.materialize);inputs=[artifact(__file__),artifact(E.__file__),artifact(A.__file__),artifact(args.image),artifact(args.object)]
    cases=[]
    with args.image.open('rb')as stream,mmap.mmap(stream.fileno(),0,access=mmap.ACCESS_READ)as raw:
        image=E.PE(raw)
        try:E.materialize(image,args.object,'old-private-anchor',{},[],{})
        except ValueError as error:assert 'Bounded informative full-byte placement pattern'in str(error)
        else:raise AssertionError('The original placement limitation must reproduce on these exact inputs')
        cases.append('old_8byte_private_section_limitation_reproduced')
        proof=materialize(image,args.object,'new-private-anchor',{},[],{})
        assert proof['all_source_bound_COFF_sections_bytes_relocations_initial_BSS_and_unwind_materialized']
        private=next(row for row in proof['sections']if row['section']=='.rdata')
        assert private['bytes']==8 and proof['runtime_function_count']==1
        cases.append('entire_private_const_and_code_and_unwind_verified_from_real_internal_relocation')
        changed=bytearray(raw);changed[image.offset(private['rva'])]^=1
    tampered=E.PE(changed)
    try:materialize(tampered,args.object,'tampered-private-constant',{},[],{})
    except ValueError:cases.append('single_private_constant_byte_mutation_rejected')
    else:raise AssertionError('A private constant mutation must not pass the full-byte materializer')
    try:A.project(lambda value:value)
    except ValueError:cases.append('unrecognized_materializer_source_boundary_rejected')
    else:raise AssertionError('Unsupported materializers must not receive a blind source rewrite')
    for ref in inputs:assert artifact(ref['path'])==ref
    result=dict(verified=True,cases=cases,case_count=len(cases),Source_inverse=inverse,
        materialization=proof,inputs=inputs,actual_image_and_object_unchanged=True,
        tampering_was_memory_only=True,Native_executed=False,full_game_ready=False)
    with(out/'verification.json').open('x',encoding='utf8')as stream:json.dump(result,stream,indent=2);stream.write('\n')
    print(json.dumps(dict(verified=True,verification=artifact(out/'verification.json'),cases=len(cases))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('image','object','output'):parser.add_argument('--'+name,type=Path,required=True)
    main(parser.parse_args())
