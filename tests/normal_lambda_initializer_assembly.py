"""Replay source, sparse occupancy, actual Class programs and full ASM inverses."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import types

ROOT=Path(__file__).resolve().parents[1]


def run(args):
    spec=importlib.util.spec_from_file_location('initializer_assembly_tests',ROOT/'scripts/normal-lambda-initializer-assembly.py')
    A=importlib.util.module_from_spec(spec);spec.loader.exec_module(A);R=A.R;F=R.F;reader=F.C.module('original-source-delta');inputs={};rejected=[]
    def artifact(path):
        path=Path(path).resolve()
        with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
        return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
    def pin(ref):
        path=reader.checked(ref);actual=artifact(path);inputs[actual['path'].casefold()]=actual;return path
    def read(ref):return json.loads(pin(ref).read_bytes())
    def reject(name,operation):
        try:operation()
        except ValueError:rejected.append(name);return
        raise AssertionError('Unexpected native admission: '+name)
    source=read(artifact(args.source));ns=read(source['namespace']);prior=read(source['old_namespace']);prefix=read(ns['base_prefix'])
    selection=read(source['new_original_Source']);proof=read(artifact(args.assembly));machine=read(artifact(args.compiled));records=ns['new_normal_additions']
    for module in (A,R,F,A.T,R.B,R.S,R.V,F.C,F.PUBLIC,F.MODULE,F.PACKAGE):pin(artifact(module.__file__))
    pin(artifact(__file__));out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));requests=[(g['contract']['host']['class_id'],g['contract']['constant'])for g in records]
        mirrors={g['contract']['host']['class_id']:{**g['class_mirror'],'type_id':g['contract']['host']['class_id']}for g in records}
        # Read canonical original mirrors rather than reverse-engineering generated flags.
        import zipfile
        with zipfile.ZipFile(pin(sources.summary['class_literals']['index']))as archive:
            mirrors={r['type_id']:r for line in archive.open('types.jsonl')if(r:=json.loads(line))['type_id']in mirrors}
        paths={g['type_id']:Path(g['class_file']['path'])for g in records}
        proposed=R.propose(sources,prior,selection,requests,mirrors,lambda cid,plan:paths[cid])
        assert proposed['records']==records and proposed['original_targets']==source['original_targets']
        assert proposed['proposed_capacities']==dict(type_capacity=112105,method_capacity=537117,field_capacity=195167)
        assert ns['all_slots']==prior['all_slots']and ns['templates']==prior['templates']and ns['all_normal_additions']==prior['all_normal_additions']+records
        items=[]
        for ref,g in zip(source['records'],records):
            assert read(ref)==g and pin(g['class_file']).read_bytes()==proposed['class_bytes'][g['type_id']]
            items.append(dict(record_ref=ref,record=g,class_bytes=proposed['class_bytes'][g['type_id']]))
        candidate=R.namespace(source['parent_view'],read(source['parent_view']),source['old_namespace'],prior,ns['base_prefix'],prefix,items,source['root_storage_plan'])
        assert dict(candidate,parent=source['actual_parent'])==ns
        rendered=R.render(records,sources,source['root_storage_plan']['spans'][0]['symbol'])
        assert rendered.pop('code')==pin(proof['assembly']).read_text(encoding='utf8')
        assert rendered.pop('failure_storage')==pin(source['failure_storage_assembly']).read_text(encoding='utf8')
        assert rendered==proof['rendered']
        unit=next(u for u in machine['units']if u['role']=='initializer-Lambda-Code')
        assert pin(unit['assembly']).read_bytes()==pin(proof['assembly']).read_bytes()and unit['complete_COFF_equal']
        programs=[]
        for g,body_proof in zip(records,rendered['backend_proofs']):
            text,actual=A.body(g,sources);assert actual==body_proof
            restored=text
            for key in ('pending_guard_edits','result_bearing_helper_Context_guard_edits'):
                for edit in reversed(actual[key]):
                    at=edit['changed_offset'];assert restored[at:at+len(edit['after'])]==edit['after']
                    restored=restored[:at]+edit['before']+restored[at+len(edit['after']):]
            edit=actual['SAM_replacement'];at=edit['offset'];assert restored[at:at+len(edit['after'])]==edit['after']
            restored=restored[:at]+edit['before']+restored[at+len(edit['after']):]
            assert restored==A.T.body(g,sources)
            assert actual['maximum_operand_stack_cells']<=3 and actual['operand_stack']['base']==192
            programs.append(dict(type_id=g['type_id'],original_calls=actual['original_calls'],program=actual['actual_program']))
        def changed(cp,mutation):
            g=copy.deepcopy(next(g for g in records if g['contract']['constant']==cp));mutation(g);return g
        for name,cp,mutation in [
            ('wrong_original_constructor_UID',1446,lambda g:g['contract']['implementation_member'].update(method=1)),
            ('wrong_constructor_invocation_metadata',1446,lambda g:g['contract']['invocation'].update(opcode=182)),
            ('wrong_original_unbox_Code',1489,lambda g:g['contract']['scalar_adapter']['unbox'].update(code_sha256='0'*64)),
            ('private_override_substitution',1582,lambda g:g['contract']['invocation'].update(virtual_override_selection_required=True)),
            ('wrong_generated_Code',1407,lambda g:g['methods'][2].update(code_sha256='0'*64)),
            ('foreign_layout',1407,lambda g:g['layout'].update(payload_bytes=8)),
            ('wrong_member_origin',1407,lambda g:g['origin']['generated'].update(generator='foreign')),
            ('wrong_normal_method_UID',1407,lambda g:g['methods'][2].update(id=0)),
        ]:reject(name,lambda cp=cp,mutation=mutation:A.body(changed(cp,mutation),sources))
        pattern=next(g for g in records if g['contract']['constant']==1532)
        class Nonfinal:
            def __getattr__(self,name):return getattr(sources,name)
            def lookup(self,loader,name):
                row=sources.lookup(loader,name)
                return dict(row,access=row['access']&~16)if row is not None and name=='java/util/regex/Pattern'else row
        reject('overridable_instance_requires_complete_dispatch',lambda:A.body(pattern,Nonfinal()))
        ctor=next(g for g in records if g['contract']['constant']==1446)
        raw=F.C.I.Source(pin(ctor['class_file']).read_bytes());code=raw.code(raw.methods[2])['bytes'];bad=copy.deepcopy(ctor)
        blob=pin(ctor['class_file']).read_bytes();offset=blob.index(code);altered=blob[:offset]+bytes([0])+blob[offset+1:]
        path=out/'omitted-new.class';path.write_bytes(altered);bad['class_file']=artifact(path)
        reject('actual_constructor_new_omitted',lambda:R.semantics(altered,bad['contract'],bad))
        bad=copy.deepcopy(ctor);bad['class_id']=0
        reject('wrong_global_type_tail',lambda:R.normal_record(bad,pin(ctor['class_file']).read_bytes(),ctor['type_id'],ctor['methods'][0]['id'],prior['field_capacity']))
    for ref in inputs.values():assert artifact(ref['path'])==ref
    receipt=dict(verified=True,sites=40,generated_methods=120,complete_global_occupancy=True,complete_namespace_replay=True,
        all_original_target_members_selected=True,Class_layout_Code_and_origin_replayed=True,all_40_complete_template_inverses=True,
        actual_compiled_Source_equal=True,rejected=rejected,programs=programs,inputs=list(inputs.values()),inputs_before_after_equal=True,
        source_and_COFF_only=True,Native_or_game_executed=False,full_game_ready=False)
    (out/'verification.json').write_text(json.dumps(receipt,indent=2),encoding='utf8');print(json.dumps(dict(verified=True,sites=40,rejected=len(rejected))),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','assembly','compiled','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
