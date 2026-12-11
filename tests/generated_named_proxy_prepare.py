"""Pure current-tail planning fixtures; native requests use the existing domain suite."""
from pathlib import Path
import argparse,importlib.util,json
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('named_proxy_prepare_test',ROOT/'scripts/generated-named-proxy-prepare.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)
def run(output):
 ns=dict(type_capacity=40,method_capacity=100,field_capacity=200,runtime_rows=30);cases=[]
 for methods,fields in [(8,5),(9,6),(2,0),(17,13)]:
  assert M.dimensions(ns,methods,fields)==dict(type_capacity=41,method_capacity=100+methods,field_capacity=200+fields,runtime_rows=31);cases.append(dict(methods=methods,fields=fields,derived=True))
 def reject(name,n,m,f):
  try:M.dimensions(n,m,f)
  except (ValueError,KeyError):cases.append(dict(case=name,rejected=True));return
  raise AssertionError(name)
 for methods,fields in [(0,1),(-1,1),(True,1),(1,-1),(1,False),(1,1.5)]:reject('invalid_count_'+str((methods,fields)),ns,methods,fields)
 for key in ns:
  for value in [0,True,2**32-1]:reject('invalid_'+key+'_'+str(value),dict(ns,**{key:value}),8,5)
 assert ns==dict(type_capacity=40,method_capacity=100,field_capacity=200,runtime_rows=30)
 output=output.resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir();proof=dict(verified=True,case_count=len(cases),cases=cases,pure_structural_fixtures=True,Native_or_game_execution_not_claimed=True,inputs=[M.S.N.A.artifact(__file__),M.S.N.A.artifact(M.__file__)])
 (output/'verification.json').write_text(json.dumps(proof,indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases))),flush=True)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--output',type=Path,required=True);run(p.parse_args().output)
