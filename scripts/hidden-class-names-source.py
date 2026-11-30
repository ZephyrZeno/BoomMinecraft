"""Pure ABI3 exact-Classfile/per-template-name hidden-bank source renderer."""
import importlib.util
from pathlib import Path
import re
import sys


def _load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec);sys.modules[name]=value;spec.loader.exec_module(value);return value


LEGACY=_load('hidden_names_original_renderer',Path(__file__).with_name('hidden-class-source.py'))
ORIGINAL=_load('hidden_names_original_Class_reader',Path(__file__).with_name('verify-translation-ir.py'))


def template_names(classfiles):
    if not isinstance(classfiles,(list,tuple))or not 1<=len(classfiles)<=64:
        raise ValueError('One to64 complete source Classfiles required')
    names=[]
    for blob in classfiles:
        if not isinstance(blob,bytes)or not 0<len(blob)<=1048576 or blob[:8]!=bytes.fromhex('cafebabe00000041'):
            raise ValueError('Bounded original Java21 Classfile required')
        name=ORIGINAL.Source(blob).name
        units=name.encode('utf-16-le')
        if not 1<=len(units)//2<=65535 or any(char in name for char in ('.',';','[','\0')):
            raise ValueError('Original nominal internal Class name required')
        names.append(name)
    return names


def data_assembly_v3(model,slots,classfiles,*,symbols=None):
    """Render HDCP256/3 and TemplateRow32 names without changing definition IDs.

    Every template name is parsed from its complete original bytes. Callers
    separately prove compilation, lookup/loader/module/ClassData and root scope.
    The legacy ABI1/2 renderers and their native files remain unchanged.
    """
    names=template_names(classfiles)
    if model.get('template_internal_names')!=names or model.get('nominal_internal_name')!=names[0]:
        raise ValueError('Explicit template names must match the original Classfiles')
    text=LEGACY.data_assembly_v2(model,slots,classfiles,symbols=symbols)
    before='boom_hidden_class_pool DWORD 050434448h,2,256,'
    if text.count(before)!=1:raise ValueError('Exact original ABI2 pool required')
    text=text.replace(before,'boom_hidden_class_pool DWORD 050434448h,3,256,')
    counts=[sum(slot['template_index']==index for slot in slots)for index in range(len(classfiles))]
    declarations=[];word_labels={names[0]:'hcd_expected_name'}
    for index,(blob,name,count)in enumerate(zip(classfiles,names,counts)):
        label='hcd_template_bytes'if index==0 else'hcd_template_bytes_'+str(index)
        before=f' QWORD OFFSET {label},{len(blob)}\n DWORD {index},{count}\n QWORD 0\n'
        if text.count(before)!=1:raise ValueError('Exact source template directory row required')
        text=text.replace(before,f' QWORD OFFSET {label},{len(blob)}\n DWORD {index},{count}\n QWORD OFFSET hcd_template_name_{index}\n')
        encoded=name.encode('utf-16-le');units=[int.from_bytes(encoded[i:i+2],'little')for i in range(0,len(encoded),2)]
        new_words=name not in word_labels
        if new_words:word_labels[name]='hcd_template_name_units_'+str(index)
        words=word_labels[name]
        declarations+=['ALIGN 8',f'hcd_template_name_{index} QWORD OFFSET {words}',f' DWORD {len(units)},0']
        if new_words:
            declarations.append(words+' LABEL WORD')
            for start in range(0,len(units),24):declarations.append(' WORD '+','.join(map(str,units[start:start+24])))
    if text.count('.data?\n')!=1:raise ValueError('Exact native bank allocation anchor required')
    return text.replace('.data?\n','\n'.join(declarations)+'\n.data?\n')


def assembly(kernel):
    return LEGACY.assembly(kernel)
