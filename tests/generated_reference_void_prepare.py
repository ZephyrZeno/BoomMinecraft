"""Pure intake planning/admission rejection fixtures; no game execution."""
from pathlib import Path
import copy,importlib.util,json,argparse
ROOT=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location('reference_void_prepare_test',ROOT/'scripts/generated-reference-void-prepare.py');M=importlib.util.module_from_spec(s);s.loader.exec_module(M)

def run(output):
 base=dict(type_capacity=100,method_capacity=1000,field_capacity=600,runtime_rows=80,templates=[{},{}],all_slots=[{}for _ in range(16)],name_capacity=53601);cases=[]
 def good(name,condition):
  assert condition,name;cases.append(dict(case=name,verified=True))
 def reject(name,body):
  try:body()
  except (ValueError,KeyError):cases.append(dict(case=name,rejected=True));return
  raise AssertionError(name)
 for capacity in [1,8,13]:
  plan=M.planned_dimensions(base,capacity);good('derived_'+str(capacity),plan==dict(type_capacity=100+capacity,method_capacity=1000+2*capacity,field_capacity=600+capacity,runtime_rows=80+capacity,templates=3,slots=16+capacity,name_capacity=53601))
 for capacity in [0,-1,True,1.5,4097]:reject('invalid_capacity_'+str(capacity),lambda capacity=capacity:M.planned_dimensions(base,capacity))
 full=copy.deepcopy(base);full['templates']=[{}for _ in range(64)];reject('declared_template_limit',lambda:M.planned_dimensions(full,8))
 full=copy.deepcopy(base);full['all_slots']=[{}for _ in range(4090)];reject('declared_slot_limit',lambda:M.planned_dimensions(full,8))
 for key in ['type_capacity','method_capacity','field_capacity','runtime_rows']:
  full=copy.deepcopy(base);full[key]=2**32-1;reject('overflow_'+key,lambda full=full:M.planned_dimensions(full,8))
 a=dict(path='fixture-A',digest=dict(size=1,sha256='a'*64));b=dict(path='fixture-B',digest=dict(size=1,sha256='b'*64));source=dict(path='fixture-ASM',digest=dict(size=1,sha256='c'*64));parent=dict(path='fixture-build',digest=dict(size=1,sha256='d'*64));peref=dict(path='fixture-PE',digest=dict(size=1,sha256='e'*64));exe=dict(path='fixture-EXE',digest=dict(size=1,sha256='f'*64))
 c=dict(build=dict(objects=[a,b],EXE=exe),actual_parent_ref=parent,current_PE=peref,units={'runtime-globals':dict(role='runtime-globals',assembly=source,object=a,exports=['large metadata not copied']),'Unsafe-field-pool':dict(role='Unsafe-field-pool',assembly=source,object=b)})
 rows=M.owner_inventory(c);good('compact_complete_owner_inventory',len(rows)==2 and all(set(r)=={'role','assembly','object'}for r in rows))
 data=copy.deepcopy(c);data['build']['objects'].append(source);data['units']['readonly-ROM']=dict(role='readonly-ROM',object=source,source_recipe=peref);rows=M.owner_inventory(data);good('readonly_ROM_has_no_invented_MASM',rows[-1]==dict(role='readonly-ROM',object=source,source_recipe=peref))
 bad=copy.deepcopy(c);bad['build']['objects'].append(a);reject('duplicate_actual_object',lambda:M.owner_inventory(bad))
 bad=copy.deepcopy(c);bad['units']['runtime-globals']['object']=source;reject('owner_not_selected',lambda:M.owner_inventory(bad))
 pe=dict(verified=True,EXE=exe,actual_build=parent,complete_named_relocation_closure=True);view=M.pe_admission(c,pe);good('count_derived_for_byte_identity_PE_view',view['linked_object_count']==2 and view['not_a_fresh_materialization_claim'])
 bad=dict(pe,linked_object_count=3);reject('explicit_PE_count_mismatch',lambda:M.pe_admission(c,bad))
 bad=dict(pe,actual_build=peref);reject('foreign_PE_build',lambda:M.pe_admission(c,bad))
 bad=dict(pe,complete_named_relocation_closure=False);reject('unreviewed_named_closure',lambda:M.pe_admission(c,bad))
 good('name_capacity_prefix_not_rewritten',M.planned_dimensions(base,8)['name_capacity']==53601 and base['type_capacity']==100)
 output=output.resolve();assert output.is_relative_to(ROOT/'.boom')and not output.exists();output.mkdir();ref=M.F.A.artifact
 (output/'verification.json').write_text(json.dumps(dict(verified=True,case_count=len(cases),cases=cases,structure_only_fixtures=True,original_Source_or_game_execution_not_claimed=True,inputs=[ref(__file__),ref(M.__file__)]),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=len(cases),proof=ref(output/'verification.json'))),flush=True)

if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);run(p.parse_args().output)
