"""Append source-qualified original constructor callbacks, never Java Code."""
from pathlib import Path
import importlib.util,re
spec=importlib.util.spec_from_file_location('constructor_pending_append_base',Path(__file__).with_name('original-constructor-pending-source.py'))
BASE=importlib.util.module_from_spec(spec);spec.loader.exec_module(BASE)
A,HELPER=BASE.A,BASE.HELPER


def _canonical_pending(rows):
    parts=['option casemap:none\n',HELPER.read_text(encoding='utf8'),'\n']
    seen=set()
    for row in rows:
        uid=row['UID'];name=row['symbol']
        A.require(type(uid)is int and 0<=uid<=0xffffffff and name=='boom_m'+str(uid)
            and name not in seen and row['Java_implementation_supplied']is False,
            'Unique original diagnostic-only constructor identity required')
        A.require(all(type(row[k])is int and 0<=row[k]<=0xffffffff for k in('Class','slot'))
            and all(isinstance(row[k],str)and re.fullmatch('[0-9a-f]{64}',row[k])for k in('original_Class_SHA256','original_Code_SHA256')),
            'Original constructor Class/Code provenance required')
        seen.add(name)
        parts.append(f'PUBLIC {name}\n{name} PROC\n mov edx,{uid}\n jmp boom_unselected_original_constructor_stop\n{name} ENDP\n')
    return ''.join(parts+['END\n'])


def append(previous, model, addition, qualification):
    """Append qualified missing callbacks while preserving the complete old bank.

    ``addition`` and ``qualification`` come from project with a freshly checked
    actual/candidate COFF inventory. This function grants no constructor Code,
    does not select a Class, and emits no new shared runtime helper.
    """
    A.require(model['verified']and model['diagnostic_only']and model['provided_Java_methods']==0
        and qualification['verified']and qualification['diagnostic_only']and qualification['provided_Java_methods']==0,
        'Qualified existing and additional original pending models required')
    old=model['rows'];new=qualification['rows']
    A.require(new and previous==_canonical_pending(old)and addition==_canonical_pending(new),
        'Whole current and freshly qualified constructor Source must replay')
    A.require(not {row['symbol']for row in old}&{row['symbol']for row in new},
        'An existing constructor callback cannot be redefined')
    current=dict(model,rows=old+new,remaining_original_constructor_stops=len(old)+len(new))
    candidate=_canonical_pending(current['rows'])
    header='option casemap:none\n'+HELPER.read_text(encoding='utf8')+'\n'
    tail=addition[len(header):].removesuffix('END\n')
    A.require(candidate==previous.removesuffix('END\n')+tail+'END\n',
        'Only the exact qualified constructor tail may be appended')
    proof=dict(verified=True,Source_only=True,previous_rows=len(old),new_rows=len(old)+len(new),
        appended_UIDs=[row['UID']for row in new],appended_Source=tail,
        whole_Source_inverse=True,all_old_Source_bytes_preserved=True,shared_helper_unchanged=True,
        diagnostic_only=True,provided_Java_methods=0,new_native_implementations=0,
        actual_graph_installed=False,full_game_ready=False)
    return candidate,current,proof
