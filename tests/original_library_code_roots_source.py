"""Check original library inventory, bridge roots and explicit unavailable Code."""
from pathlib import Path
import argparse,copy,importlib.util,json,zipfile

ROOT=Path(__file__).resolve().parents[1]


def run(args):
    spec=importlib.util.spec_from_file_location('library_Code_root_checks',ROOT/'scripts/original-library-code-roots-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);A=F.A
    dr=A.artifact(args.discovery);discovery=json.loads(A.checked(dr).read_bytes());current=json.loads(A.checked(discovery['previous_source']).read_bytes());ns=json.loads(A.checked(discovery['namespace']).read_bytes());prefix=json.loads(A.checked(ns['base_prefix']).read_bytes());inputs=[dr,discovery['previous_source'],discovery['namespace'],ns['base_prefix'],A.artifact(__file__),A.artifact(F.__file__),*discovery['inputs']];rejected=[]
    with F.C.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.C.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']));host=sources.classes[49520];blob,backing=A.original_class(sources.summary,host);inputs+=backing;cached=None
        for shard in sources.summary['shards']:
            with zipfile.ZipFile(shard['zip']['path'])as archive:
                name='classes/049520.json'
                if name in archive.namelist():A.checked(shard['zip']);inputs.append(shard['zip']);cached=json.loads(archive.read(name));break
        assert cached is not None;result=F.classify_class(host,blob,cached,current);bridge,=[r for r in result['original_method_roots']if r['UID']==489173];assert bridge['bridge']and bridge['synthetic']and bridge['has_Java_Code']and bridge in discovery['original_method_roots'];assert sum(len(v)for v in result.values())==len(host['method_ids'])
        def reject(name,edit):
            h=copy.deepcopy(host);cc=copy.deepcopy(cached);selection=dict(current);selection['selected_methods']=dict(current['selected_methods']);raw=bytearray(blob);edit(h,raw,cc,selection)
            try:F.classify_class(h,bytes(raw),cc,selection)
            except ValueError:rejected.append(name);return
            raise AssertionError('Unexpected acceptance: '+name)
        method_index=next(i for i,r in enumerate(cached['methods'])if r['id']==489173)
        reject('generated_Class',lambda h,b,c,s:h['origin'].update(generated=True))
        reject('changed_original_Class_bytes',lambda h,b,c,s:b.__setitem__(0,0))
        reject('changed_cached_Class',lambda h,b,c,s:c.update(source_sha256='0'*64))
        reject('duplicate_cached_UID',lambda h,b,c,s:c['methods'].append(copy.deepcopy(c['methods'][0])))
        reject('incomplete_cached_members',lambda h,b,c,s:c['methods'].pop(method_index))
        reject('changed_cached_Code',lambda h,b,c,s:c['methods'][method_index].update(code_sha256='0'*64))
        reject('changed_original_signature',lambda h,b,c,s:c['methods'][method_index].update(descriptor='()V'))
        reject('changed_selected_Code_identity',lambda h,b,c,s:s['selected_methods'].update({'489173':dict(class_id=49520,name='compare',descriptor=bridge['descriptor'],code_sha256='0'*64,source_sha256=bridge['Class_SHA256'])}))
        reject('missing_emitted_unit',lambda h,b,c,s:c['methods'][method_index].update(assembly_unit=None))
        cc=copy.deepcopy(cached);cc['methods'][method_index].update(assembly_emitted=False,diagnostic='explicit test unavailable backend');unavailable=F.classify_class(host,blob,cc,current);assert 489173 not in[r['UID']for r in unavailable['original_method_roots']]and 489173 in[r['UID']for r in unavailable['backend_work_required']]
        for name,ids in(('empty_Class_scope',[]),('duplicate_Class_scope',[49520,49520]),('boolean_Class_scope',[True])):
            try:F.discover(sources,current,ids)
            except ValueError:rejected.append(name)
            else:raise AssertionError('Unexpected acceptance: '+name)
    assert discovery['original_method_count']==sum(len(discovery[k])for k in('selected','original_method_roots','backend_work_required','abstract_or_native'))and len({r['UID']for k in('selected','original_method_roots','backend_work_required','abstract_or_native')for r in discovery[k]})==discovery['original_method_count']
    unique={r['path']:r for r in inputs}
    for r in unique.values():A.checked(r)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);receipt=dict(verified=True,discovery=dr,original_bridge_UID=489173,bridge_and_synthetic_preserved=True,unavailable_Code_not_admitted=True,rejected=rejected,inputs=list(unique.values()),inputs_before_after_equal=True,Java_implementations_supplied=0,Native_executed=False,full_game_ready=False);(out/'verification.json').write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,rejected=len(rejected),bridge=489173)),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--discovery',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
