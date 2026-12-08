"""Register an explicitly qualified physical strong-oop bank, not String metadata."""
from pathlib import Path
import importlib.util
def load(name):
    s=importlib.util.spec_from_file_location('strong_root_'+name,Path(__file__).with_name(name+'.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
R=load('generated-literal-root-source');H=load('normal-lambda-initializer-source');N=load('provider-native-roots');need=R.need

def qualify(unit,root_symbol,cell_symbols):
    need(isinstance(cell_symbols,list)and cell_symbols and len(set(cell_symbols))==len(cell_symbols),'Distinct actual strong-root cell symbols required')
    raw,sections,symbols=N.coff(Path(unit['object']['path']));by_name={s['name']:s for s in symbols};base=by_name[root_symbol];section=sections[base['section']];flags=section['flags'];start=base['value'];end=start+8*len(cell_symbols)
    need(flags&0x80000000 and flags&0x40000000 and flags&0x80 and not flags&(0x20000000|0x20|0x40|0x800|0x1000)and section['position']==0 and end<=section['size']and start%8==0,'Actual writable non-executable zeroed BSS bank required')
    source=Path(unit['assembly']['path']).read_text(encoding='utf8');declarations='';cells=[]
    for i,name in enumerate(cell_symbols):
        symbol=by_name[name];need((symbol['section'],symbol['value'],symbol['storage'],symbol['type'],symbol['auxiliary'])==(base['section'],start+8*i,2,0,0),'Exact PUBLIC physical root cell required')
        declarations+='PUBLIC '+name+'\n'+name+' QWORD ?\n';cells.append(dict(symbol=name,offset_cells=i,kind='strong_oop'))
    need(source.count('PUBLIC '+root_symbol+'\n'+root_symbol+' LABEL QWORD\n'+declarations)==1,'Complete physical source root order required')
    allowed={root_symbol,*cell_symbols}
    need(all(s['name']in allowed or not(start<=s['value']<end)or s['name']==section['name']and s['auxiliary']for s in symbols if s['section']==base['section']),'No foreign root-range symbols permitted')
    need(not any(off<end and start<off+width for off,width,_ in section['relocations']if width),'No relocation over an oop root cell permitted')
    return dict(schema='qualified_native_strong_oop_bank_v1',root_symbol=root_symbol,root_cells=len(cells),cells=cells,bytes=8*len(cells),initial_zero=True,physical_QWORD_span_verified=True,root_registration_required=True,roots_registered=False,object=unit['object'],assembly=unit['assembly'],section=section['name'],offset=start)

_before="""    need(model['schema']=='generated_original_String_literals_v1'and model['roots_registered']is False and
         model['root_registration_required']is True and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',symbol)and
         type(cells)is int and cells==2*len(model['unique_values'])and cells>0,
         'Exact unresolved generated String root-bank model required')"""
_after="""    need(model['schema']=='qualified_native_strong_oop_bank_v1'and model['roots_registered']is False and
         model['root_registration_required']is True and model['physical_QWORD_span_verified']is True and model['initial_zero']is True and
         re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*',symbol)and type(cells)is int and cells==len(model['cells'])and 0<cells<=1048576 and model['bytes']==8*cells and
         [r['offset_cells']for r in model['cells']]==list(range(cells))and all(r['kind']=='strong_oop'for r in model['cells']),
         'Exact unresolved qualified physical strong-oop bank required')"""
project,SOURCE_INVERSE=H.project(R.project,[(_before,_after)],{})
restore=R.restore
