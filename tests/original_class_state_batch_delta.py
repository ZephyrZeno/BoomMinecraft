"""Compare batched state metadata with the frozen per-Class implementation."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
F=load('state_batch_delta_test_API',ROOT/'scripts/original-class-state-batch-delta.py')
LEGACY=load('state_batch_delta_frozen',ROOT/'.boom/certificate-extension-metadata-v553-a/class-state-delta.py')
J=load('state_batch_delta_frozen_data',ROOT/'.boom/certificate-extension-metadata-v553-a/incremental-data-source.py')
def run(args):
    A=F.A;ref=A.artifact(args.source);source=json.loads(A.checked(ref).read_bytes())
    previous=json.loads(A.checked(source['previous_source']).read_bytes())
    context=json.loads(A.checked(A.artifact(args.context)).read_bytes())
    metadata=json.loads(A.checked(context['metadata']).read_bytes());owner=next(u for u in metadata['units']if u['role']=='selected-dispatch')
    text=A.checked(owner['assembly']).read_text(encoding='utf8')
    summary_ref=A.artifact(args.summary);summary=json.loads(A.checked(summary_ref).read_bytes())
    states=source['source_delta']['new_Class_states'];assert states
    wanted={states[0]['class_id'],states[-1]['class_id']}
    for predicate in (lambda r:any(f['reference']for f in r['fields']),lambda r:any(not f['reference']for f in r['fields'])):
        representative=next((r for r in states if predicate(r)),None)
        if representative is not None:wanted.add(representative['class_id'])
    all_classes=getattr(args,'all_classes',False)
    if all_classes:wanted={r['class_id']for r in states}
    small=[r for r in states if r['class_id']in wanted]
    current=dict(previous,selected_classes=previous['selected_classes']+small)
    pins={}
    def pin(value):
        key=json.dumps(value,sort_keys=True)
        if key not in pins:pins[key]=(value,A.checked(value))
        return pins[key][1]
    cached,receipt=F.cached_declarations(small,summary,pin)
    legacy_cached,legacy_receipt=J.cached_classes(small,summary,pin,F.B.Sources())
    defined=J.inventory(text)['defined']
    actual,proof=F.class_state_delta(text,previous,current,cached,root_count=args.roots,defined=defined)
    expected,oldproof=LEGACY.class_state_delta(text,previous,current,legacy_cached,root_count=args.roots,defined=defined)
    assert actual==expected and all(proof[k]==value for k,value in oldproof.items()if k!='edits')
    assert F.restore(actual,proof['edits'])==text and len(proof['edits'])==3
    rejected=[]
    def reject(label,call):
        try:call()
        except ValueError:rejected.append(label);return
        raise AssertionError('Accepted '+label)
    def project(declarations=cached,physical=text,selection=current):
        return F.class_state_delta(physical,previous,selection,declarations,root_count=args.roots,defined=defined)
    first=small[0]['class_id'];descriptor=next(m[0].decode()for m in F.B.CLASS_DATA.finditer(cached.encode())if int(m[1])==first)
    reject('duplicate original descriptor',lambda:project(cached+descriptor))
    root='boom_batch_class_failure_root'+str(first)+' QWORD ?\n'
    reject('missing source failure root',lambda:project(cached.replace(root,'',1)))
    reject('duplicate source failure root',lambda:project(cached+root))
    before=' QWORD 0,OFFSET boom_batch_initialize_'+str(first)+'\n'
    anchor='boom_java_class_initialization_map LABEL QWORD\n';at=text.index(anchor)+len(anchor)
    match=F.re.match(r'(?: QWORD [^\n]+\n)+',text[at:]);rows=match[0].splitlines(keepends=True)
    assert rows[first]==before
    offset=at+sum(map(len,rows[:first]));altered=text[:offset]+' QWORD OFFSET boom_class'+str(first)+',0\n'+text[offset+len(before):]
    reject('already selected map row',lambda:project(physical=altered))
    work=next(r for r in small if r['dependencies']or any(f['constant']is not None for f in r['fields']))
    cid=work['class_id'];entry='boom_class'+str(cid)+' DWORD 0434C4153h,2,0,0\n QWORD OFFSET boom_batch_initialize_'+str(cid)+'\n'
    assert cached.count(entry)==1
    reject('original initialization work erased',lambda:project(cached.replace(entry,entry.split('\n')[0]+'\n QWORD 0\n',1)))
    reject('incorrect physical root counter',lambda:F.class_state_delta(text,previous,current,cached,root_count=args.roots+1,defined=defined))
    bad=dict(current,selected_classes=current['selected_classes']+small[:1])
    reject('duplicate selected Class',lambda:project(selection=bad))
    changed=dict(previous['selected_classes'][0],name=previous['selected_classes'][0]['name']+'Changed')
    bad=dict(current,selected_classes=[changed]+current['selected_classes'][1:])
    reject('old original state changed',lambda:project(selection=bad))
    for value,path in pins.values():A.checked(value)
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    proof_ref=out/'verification.json';proof_ref.write_text(json.dumps(dict(verified=True,source=ref,context=A.artifact(args.context),
        summary=summary_ref,previous_owner=owner,comparison_Class_ids=sorted(wanted),frozen_output_byte_equal=True,
        cohort_has_reference_statics=any(f['reference']for r in states for f in r['fields']),
        cohort_has_scalar_statics=any(not f['reference']for r in states for f in r['fields']),
        comparison_scope='all_added_Class_states'if all_classes else'representative_added_Class_states',
        complete_old_source_inverse=True,old_map_rows_and_root_prefix_exact=True,rejected=rejected,
        inputs=[ref,A.artifact(args.context),summary_ref,owner['assembly'],source['previous_source'],*[v for v,p in pins.values()],
            A.artifact(__file__),A.artifact(F.__file__),A.artifact(LEGACY.__file__),A.artifact(J.__file__)],
        Native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(verified=True,compared=len(wanted),refusals=len(rejected),receipt=A.artifact(proof_ref))),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','context','summary','output'):parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--roots',type=int,required=True)
    parser.add_argument('--all-classes',action='store_true',help='Compare every added Class against the frozen implementation')
    run(parser.parse_args())
