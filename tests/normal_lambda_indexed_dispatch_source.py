"""Compare indexed and original complete receiver projections and refusals."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,re

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('indexed_dispatch_test',ROOT/'scripts/normal-lambda-indexed-dispatch-source.py');M=importlib.util.module_from_spec(spec);spec.loader.exec_module(M)

class Edit:
    def __init__(self,text):self.text=text;self.edits=[];self.imports=set()
    def replace(self,before,after,label):
        assert self.text.count(before)==1
        self.text=self.text.replace(before,after,1);self.edits.append((before,after,label))
    def externs(self,names):self.imports.update(names)

def table(ident,receivers=(2,3)):
    return f'boom_batch_vtable{ident} DWORD 056445350h,1,{len(receivers)},0\n QWORD OFFSET boom_batch_vrows{ident},0\n DWORD 1,0\nboom_batch_vrows{ident} LABEL BYTE\n'+''.join(f' DWORD {cid},0\n QWORD OFFSET boom_m200\n'for cid in receivers)

def run(args):
    records=[dict(type_id=cid,type=dict(ancestors=[0,1]),object_constructor=dict(class_id=0),contract=dict(interface=dict(class_id=1)),methods=[{}, {},dict(name='apply',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',id=100+cid)])for cid in(10,11)]
    declarations={20:dict(holder=1,name='apply',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;',access=0x401,UID=20),21:dict(holder=0,name='toString',descriptor='()Ljava/lang/String;',access=1,UID=21),22:dict(holder=4,name='unused',descriptor='()V',access=1,UID=22)}
    tables=[dict(id=3,resolved_method=20),dict(id=4,resolved_method=21),dict(id=5,resolved_method=22),dict(id=6,resolved_method=999)]
    base='option casemap:none\n.const\n'+table(3)+table(4)+table(5)+table(6)+'END\n';passed=[];refusals=[]
    def compare(name,text,rows,decl=declarations,expected_failure=False):
        observations=[]
        for backend in(M.B.append_dispatch_rows,M.append_dispatch_rows):
            edit=Edit(text)
            try:result=backend(edit,copy.deepcopy(records),copy.deepcopy(decl),copy.deepcopy(rows),{})
            except(ValueError,AssertionError):observations.append('refused')
            else:observations.append((edit.text,edit.edits,sorted(edit.imports),result))
        assert observations[0]==observations[1],name
        assert(observations[0]=='refused')==expected_failure,name
        (refusals if expected_failure else passed).append(name)
        return observations[0]
    result=compare('all_rows_targets_imports_and_edits_equal',base,tables)
    assert ' DWORD 10,0\n QWORD OFFSET boom_m110\n'in result[0]and ' DWORD 11,0\n QWORD OFFSET boom_m111\n'in result[0]
    compare('table_iteration_order_equal',base,list(reversed(tables)))
    compare('nonmatching_header_not_selected',base.replace('boom_batch_vtable5 DWORD','boom_batch_vtable500 DWORD'),tables)
    compare('missing_SAM_table',base.replace(table(3),''),tables,expected_failure=True)
    compare('unordered_original_receivers',base.replace(table(3),table(3,(3,2))),tables,expected_failure=True)
    compare('receiver_overlaps_new_namespace',base.replace(table(3),table(3,(10,))),tables,expected_failure=True)
    compare('malformed_original_row',base.replace(' DWORD 2,0\n QWORD OFFSET boom_m200\n',' DWORD 2,0\n QWORD 1\n',1),tables,expected_failure=True)
    compare('unrelated_declaration_stays_unmodified',base,tables,declarations|{21:dict(declarations[21],holder=9)})
    inherited=copy.deepcopy(records)
    for row in records:row['type']['ancestors'].append(9)
    compare('unsupported_inherited_default',base,tables,declarations|{21:dict(declarations[21],holder=9)},expected_failure=True)
    records=inherited
    try:M.header_index(table(3)+table(3))
    except ValueError:refusals.append('duplicate_header')
    else:raise AssertionError('Duplicate immutable table accepted')
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True)
    def ref(path):
        path=Path(path).resolve();blob=path.read_bytes();return dict(path=str(path),digest=dict(size=len(blob),sha256=hashlib.sha256(blob).hexdigest()))
    proof=dict(verified=True,passed=passed,rejected=refusals,whole_original_projection_and_checks_compared=True,source_inverse=M.SOURCE_INVERSE,inputs=[ref(path)for path in(__file__,M.__file__,M.B.__file__,M.H.__file__)],Source_only=True,Native_executed=False,full_game_ready=False)
    path=out/'verification.json';path.write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,groups=len(passed),refusals=len(refusals),receipt=ref(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path,required=True);run(parser.parse_args())
