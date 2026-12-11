"""Reject invalid projected counts without executing a game or native kernel."""
from pathlib import Path
import argparse,copy,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('proxy_projection_tests',ROOT/'scripts/named-proxy-projection-source.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
def run(output):
 cases=[]
 def expect(name,condition):assert condition,name;cases.append(dict(case=name,verified=True))
 def reject(name,body):
  try:body()
  except (ValueError,KeyError):cases.append(dict(case=name,rejected=True));return
  raise AssertionError(name)
 def fixture(extra):
  methods=[dict(name='<init>',descriptor='(Ljava/lang/reflect/InvocationHandler;)V',access=1),dict(name='<clinit>',descriptor='()V',access=8),dict(name='lookup',descriptor='()V',access=10)]+[dict(name='m'+str(i),descriptor='()Ljava/lang/Object;',access=17)for i in range(3+extra)]
  fields=[dict(name='f'+str(i),descriptor='Ljava/lang/reflect/Method;',access=26)for i in range(3+extra)]
  return methods,fields,[6]*len(methods),[0]*len(methods)
 for extra in [0,1,2,7]:
  args=fixture(extra);r=M.shape(*args);expect('different_shape_'+str(extra),r['methods']==6+extra and r['fields']==3+extra and r['normal_methods']==4+extra and r['direct_virtual_methods']==3+extra and r['ordinary_static_root_delta']==4+extra)
 args=fixture(1);shape=M.shape(*args);base=dict(total_spans=120,selected_spans=110,selected_cells=55199,ordinary_static_cells=73142,Class_module_loader_cells=116326)
 for cells in [0,2,6]:
  r=M.roots(base,shape,cells);expect('root_delta_'+str(cells),r==dict(total_spans=120+bool(cells),selected_spans=110+bool(cells),selected_cells=55199+cells,ordinary_static_cells=73147,Class_module_loader_cells=116327,new_String_literal_root_cells=cells))
 for cells in [-2,1,True,1.5]:reject('invalid_literal_cells_'+str(cells),lambda cells=cells:M.roots(base,shape,cells))
 for key in base:
  bad=dict(base,**{key:True});reject('invalid_root_'+key,lambda bad=bad:M.roots(bad,shape,2))
 mutations=[lambda a:a[0].append(a[0][-1].copy()),lambda a:a[0].pop(0),lambda a:a[0][1].update(access=0),lambda a:a[0][1].update(descriptor='(I)V'),lambda a:a[1][0].update(access=1),lambda a:a[1][0].update(descriptor='Ljava/lang/String;'),lambda a:a[0][2].update(access=True),lambda a:a[2].__setitem__(0,0),lambda a:a[3].__setitem__(0,-1)]
 for i,change in enumerate(mutations):
  bad=copy.deepcopy(args);change(bad);reject('invalid_declaration_'+str(i),lambda bad=bad:M.shape(*bad))
 output=output.resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir();A=__import__('hashlib')
 def artifact(path):
  p=Path(path).resolve();data=p.read_bytes();return dict(path=str(p),digest=dict(size=len(data),sha256=A.sha256(data).hexdigest()))
 (output/'verification.json').write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,pure_structural_fixtures=True,Native_or_game_execution_not_claimed=True,inputs=[artifact(__file__),artifact(M.__file__)]),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases))),flush=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);run(p.parse_args().output)
