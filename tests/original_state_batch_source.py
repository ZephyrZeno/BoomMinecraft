"""Check complete no-clinit cohort closure and independent real Class refusals."""
from pathlib import Path
import argparse,copy,importlib.util,json,zipfile
ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('original_state_batch_tests',ROOT/'scripts/original-state-batch-source.py')
F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F)
def run(args):
    A=F.A;ref=A.artifact(args.source);proof=json.loads(A.checked(ref).read_bytes())
    previous=json.loads(A.checked(proof['previous_source']).read_bytes())
    namespace=json.loads(A.checked(proof['namespace']).read_bytes());prefix=json.loads(A.checked(namespace['base_prefix']).read_bytes())
    assert proof['verified']and proof['original_Java_methods_selected']==proof['new_Java_IDs']==0 and not proof['initialized_state_seeded']
    with F.S.L.S.base_scope(Path(prefix['base']['batch']),Path(prefix['base']['plan'])):
        sources=F.Sources(Path(prefix['base']['batch']),Path(prefix['base']['plan']))
        index=sources.summary['class_state']['index']
        with zipfile.ZipFile(A.checked(index))as archive:states=[json.loads(line)for line in archive.open('classes.jsonl')]
        order=F.candidates(states,previous);rows={r['class_id']:r for r in proof['rows']}
        assert order==proof['dependency_order']and set(order)==set(rows)and len(rows)==33779 and 15387 in rows
        ready={r['class_id']for r in previous['selected_classes']if r['diagnostic']is None}
        for cid in order:
            row=rows[cid];assert row['source_state']==states[cid]and row['source_state']['initializer']is None
            assert set(row['source_state']['dependencies'])<=ready
            assert row['has_work']==bool(states[cid]['dependencies']or any(f['constant']is not None for f in states[cid]['fields']))
            ready.add(cid)
        assert proof['counts']==dict(classes=33779,reference_statics=5326,scalar_statics=12701,string_constants=5169,new_root_cells=39105)
        samples={15387,next(cid for cid in order if len(states[cid]['dependencies'])>=2)}
        for source_id in sorted({r['original_origin']['source_id']for r in rows.values()}):
            samples.add(next(cid for cid in order if rows[cid]['original_origin']['source_id']==source_id))
        comparisons=[]
        for cid in sorted(samples):
            cls=sources.classes[cid];raw,fields=F.S.original_state(sources,cls,states[cid])
            blob,backing=A.original_class(sources.summary,cls)
            other=F.S.L.I.Source(blob)
            assert(raw.name,raw.access,raw.parent,raw.interfaces,raw.fields)==(other.name,other.access,other.parent,other.interfaces,other.fields)
            comparisons.append(dict(class_id=cid,origin=cls['origin'],independent_archive_or_system_image_read_equal=True))
        rejected=[]
        def reject(label,call):
            try:call()
            except ValueError:rejected.append(label);return
            raise AssertionError('Accepted '+label)
        cid=15387;cls=sources.classes[cid]
        changes=[('erase original String constant',lambda r:r['fields'][0].update(constant=None)),
            ('change original scalar constant',lambda r:r['fields'][1].update(initial_bits=0)),
            ('omit original parent initialization',lambda r:r['dependencies'].clear()),
            ('invent Java clinit',lambda r:r.update(initializer=dict(method=0,code_sha256='0'*64,assembly_emitted=True))),
            ('change original Class identity',lambda r:r.update(source_sha256='0'*64)),
            ('change original state name',lambda r:r.update(name=r['name']+'Changed')),
            ('reinterpret reference field as scalar',lambda r:r['fields'][0].update(reference=False))]
        for label,mutate in changes:
            bad=copy.deepcopy(states[cid]);mutate(bad)
            reject(label,lambda:F.S.original_state(sources,cls,bad))
        bad=copy.deepcopy(states);bad[0]['class_id']+=1
        reject('incomplete original state identity ledger',lambda:F.candidates(bad,previous))
        changed=dict(previous['selected_classes'][0],name=previous['selected_classes'][0]['name']+'Changed')
        bad=dict(previous,selected_classes=[changed]+previous['selected_classes'][1:])
        reject('change previous selected state',lambda:F.candidates(states,bad))
        inputs=sources.finish()+[ref,proof['previous_source'],proof['namespace'],namespace['base_prefix'],index,
            A.artifact(__file__),A.artifact(F.__file__),A.artifact(F.S.__file__)]
        for value in inputs:A.checked(value)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,source=ref,classes=len(rows),
        original_dependency_closed_order_replayed=True,independent_archive_comparisons=comparisons,rejected=rejected,
        static_fields=18027,no_Java_method_or_native_implementation_added=True,inputs=inputs,inputs_before_after_equal=True,
        Native_or_JVM_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,classes=len(rows),independent_archives=len(comparisons),refusals=len(rejected),receipt=A.artifact(path))),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
