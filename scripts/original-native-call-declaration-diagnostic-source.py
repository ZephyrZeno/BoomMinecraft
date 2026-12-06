"""Qualify unresolved original static or virtual native calls as explicit stops.

The static rule remains unchanged. The virtual branch checks an actual original
class native declaration, its nonstatic access and original invokevirtual PC/CP.
No Java body, native implementation, success value or catchable exception is supplied.
"""
from pathlib import Path
import importlib.util
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('native_call_declaration_preserved_source',ROOT/'scripts/original-native-declaration-diagnostic-source.py')
BASE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(BASE)
A,C,D,F,H = BASE.A,BASE.C,BASE.D,BASE.F,BASE.H
require = A.require


_virtual_qualify,SOURCE_INVERSE = H.project(BASE.qualify,[
    ("binding['opcode']==184 and binding['implemented']is False", "binding['opcode']==182 and binding['implemented']is False"),
    ('Exact original static native frontier identity required', 'Exact original virtual native frontier identity required'),
    ("method['access']&0x100 and method['access']&8 and not method['access']&0x400 and raw.code(method)is None",
     "method['access']&0x100 and not method['access']&(8|0x400) and not raw.access&0x200 and raw.code(method)is None"),
    ('Actual static native declaration with no Java Code required', 'Actual class instance native declaration with no Java Code required'),
    ("pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==184 and op['operand']['Constant']==binding['constant']]",
     "require(member['interface']is False,'Original native class Methodref required')\n        pcs=[op['pc']for op in C.I.stream(code['bytes'])if op['opcode']==182 and op['operand']['Constant']==binding['constant']]"),
    ('Actual original invokestatic instruction required', 'Actual original invokevirtual instruction required'),
],{})


def qualify(sources,current,delta,frontiers):
    require(frontiers,'Nonempty original native call frontier required')
    static = [row for row in frontiers if row['binding']['opcode'] == 184]
    virtual = [row for row in frontiers if row['binding']['opcode'] == 182]
    require(len(static)+len(virtual) == len(frontiers) and len({row['symbol'] for row in frontiers}) == len(frontiers),
            'Unique original static or virtual native call frontiers required')
    # Keep each unchanged static input on its published source path.
    parts = ([BASE.qualify(sources,current,delta,static)] if static else [])
    if virtual:
        parts.append(_virtual_qualify(sources,current,delta,virtual))
    rows = D.rows(frontiers)
    facts = {fact['symbol']:fact for part in parts for fact in part['original_sites']}
    require(set(facts) == {row['symbol'] for row in rows},'Complete native call source accounting required')
    inputs = [ref for part in parts for ref in part['inputs']] + [A.artifact(BASE.__file__),A.artifact(__file__)]
    return dict(verified=True,rows=rows,original_sites=[facts[row['symbol']] for row in rows],inputs=inputs,
                diagnostic_only=True,provided_methods_added=0,native_implementations_added=0,
                catchable_Java_exception_added=False,virtual_call_Source_inverse=SOURCE_INVERSE,full_game_ready=False)


append = BASE.append
APPEND_INVERSE = BASE.APPEND_INVERSE
