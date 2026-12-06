"""Index immutable table headers before the complete ordinary receiver projection.

This changes build-time lookup only. The original receiver parsing, eligibility,
target resolution, whole-fragment replacement and SAM coverage checks remain.
"""
from pathlib import Path
import importlib.util

ROOT=Path(__file__).resolve().parents[1]
def load(name,filename):
    spec=importlib.util.spec_from_file_location(name,ROOT/'scripts'/filename)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module

B=load('indexed_dispatch_original','post-hidden-normal-batch-runtime-source.py')
H=load('indexed_dispatch_inverse','normal-lambda-initializer-source.py')


def header_index(text):
    rows={}
    for match in B.re.finditer(r'(?m)^boom_batch_vtable(\d+) DWORD ',text):
        ident=int(match[1]);B.require(ident not in rows,'Duplicate complete table header')
        rows[ident]=match.start()
    return rows


_old_match="""match=re.search(r'(?m)^'+label+r' DWORD 056445350h,1,(\\d+),0\\n QWORD OFFSET boom_batch_vrows'+str(tid)+r',([^\\n]+)\\n DWORD (\\d+),0\\nboom_batch_vrows'+str(tid)+r' LABEL BYTE\\n',edit.text)"""
_new_match="""pattern=re.compile(r'(?m)^'+label+r' DWORD 056445350h,1,(\\d+),0\\n QWORD OFFSET boom_batch_vrows'+str(tid)+r',([^\\n]+)\\n DWORD (\\d+),0\\nboom_batch_vrows'+str(tid)+r' LABEL BYTE\\n')
        match=pattern.match(original_text,positions[tid])if tid in positions else None"""
append_dispatch_rows,SOURCE_INVERSE=H.project(B.append_dispatch_rows,[
    ("    for table in tables:\n", "    original_text=edit.text;positions=header_index(original_text)\n    for table in tables:\n"),
    (_old_match,_new_match),
    ('row=row_pattern.match(edit.text,at)','row=row_pattern.match(original_text,at)'),
    ('before=edit.text[match.start():at]','before=original_text[match.start():at]'),
    ("'Every new SAM needs an actual exact dispatch table'","'Every new SAM needs an actual exact dispatch table; missing type IDs: '+str(sorted({g['type_id']for g in records}-seen_sams))"),
],dict(header_index=header_index))
