"""Pure multi-template dimension/root coverage fixtures, not game evidence."""
from pathlib import Path
import copy
import importlib.util
import json
ROOT=Path(__file__).resolve().parents[1]
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
M=load('batch_image_test_API',ROOT/'scripts/generated-hidden-batch-integration-source.py')
T=load('batch_image_fixtures',ROOT/'tests/generated_hidden_batch_source.py')

def run(output):
 base,locals_=T.fixtures()
 for local in locals_:
  for slot in local['slots']:
   for i,method in enumerate(slot['methods']):method.update(name='invoke'if i==0 else'<clinit>',descriptor='(Ljava/lang/Object;)Ljava/lang/Object;'if i==0 else'()V',access=8)
   slot['static_field'].update(name='_D_0',descriptor='Ljava/lang/invoke/LambdaForm;',access=24)
 ns,_=T.M.combine(base,locals_);ns['batch_groups']=[dict(index=i)for i in range(2)]
 root=dict(total_spans=10,selected_spans=7,selected_cells=20,ordinary_static_cells=3,Class_module_loader_cells=30)
 def plan(value=ns,scope=root):return M.plan(base,value,scope,name_capacity=40,STE_rows=500,actual_objects=60)
 answer=plan();cases=[]
 assert answer['hidden_classes']==3 and answer['hidden_methods']==6 and answer['new_templates']==2 and answer['STE_rows']==506;cases.append('all declaration counts derived')
 assert answer['root_scope']==dict(total_spans=12,selected_spans=9,selected_cells=26,ordinary_static_cells=3,Class_module_loader_cells=33,new_ClassData_failure_cells=6);cases.append('all roots counted once across both spans')
 assert answer['template_indices']==[1,2] and answer['static_entry_rows']==3;cases.append('all template and static entry domains retained')
 for label,mutate in [
  ('wrong method owner',lambda n:n['slots'][0]['methods'][0].update(class_id=8)),
  ('wrong method tail',lambda n:n['slots'][-1]['methods'][-1].update(id=900)),
  ('foreign template',lambda n:n['slots'][0].update(template_index=0)),
  ('wrong original Classfile',lambda n:n['slots'][0].update(class_file=base['templates'][0]['class_file'])),
  ('missing span',lambda n:n['new_failure_root_spans'].pop()),
  ('extra root cell',lambda n:n['new_failure_root_spans'][0].update(count=5)),
  ('root span alias',lambda n:n['new_failure_root_spans'][1].update(symbol=n['new_failure_root_spans'][0]['symbol'])),
  ('ordinary static field substituted',lambda n:n['slots'][0]['static_field'].update(name='other')),
  ('old named record changed',lambda n:n.update(all_named_additions=[])),
  ('empty batch marker',lambda n:n.update(batch_only=False)),
 ]:
  bad=copy.deepcopy(ns);mutate(bad)
  try:plan(bad)
  except ValueError:cases.append(label+' rejected')
  else:raise AssertionError('Accepted '+label)
 bad=copy.deepcopy(root);bad['selected_cells']=True
 try:plan(scope=bad)
 except ValueError:cases.append('boolean root count rejected')
 else:raise AssertionError('Accepted boolean root count')
 output=Path(output);output.mkdir();inputs=[T.M.F.A.artifact(p)for p in [__file__,M.__file__,T.__file__]]
 for ref in inputs:T.M.F.A.checked(ref)
 target=output/'verification.json';target.write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,pure_structure_only=True,inputs=inputs),indent=2)+'\n',encoding='utf8')
 print(json.dumps(dict(verified=True,cases=len(cases),receipt=T.M.F.A.artifact(target))),flush=True)
