"""Original ClassLoader instance facade and scalar-query Source checks only.

Fixtures and receipts are supplied explicitly on CLI. This suite does not
assemble, load a DLL, execute a JVM, or treat a kind20 stop as game progress.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def artifact(path):
    path = Path(path).resolve(strict=True)
    with path.open('rb') as stream:
        sha = hashlib.file_digest(stream, 'sha256').hexdigest()
    return dict(path=str(path), digest=dict(size=path.stat().st_size, sha256=sha))


def require(value, message):
    if not value:
        raise ValueError(message)


def source_properties(kernel, API):
    text = API.validate_kernel(kernel)
    start = kernel.index('boom_class_loader_find_loaded PROC FRAME')
    body = kernel[start:]
    prefix = body[:body.index('call clfl_pool_valid')]
    require('cmp DWORD PTR [rbx],0' in prefix and 'cmp QWORD PTR [rbx+16],0' in prefix,
            'Both original Context status channels guard every call')
    require('mov r14,QWORD PTR [r12+8]\n test r14,r14\n jz clfl_zero\n call clfl_pool_valid' in prefix + 'call clfl_pool_valid',
            'Real name slot1 and JNI null-name short circuit before metadata access')
    require('cmp QWORD PTR [r12],0\n je clfl_null_receiver' in prefix, 'Instance receiver slot0 is distinct')
    require('cmp eax,91\n je clfl_gap' in body, 'Direct-native arrays explicitly unsupported')
    require('cmp DWORD PTR [r11+8],eax' in body and 'cmp DWORD PTR [r11+4],r15d' in body and
            'cmp WORD PTR [rcx+rdx*2],r8w' in body, 'Hash, length AND every UTF16 unit decide identity')
    require('cmp r10d,46\n jne clfl_hash_normalized\n mov r10d,47' in body and
            'cmp r8d,46\n jne clfl_name_normalized\n mov r8d,47' in body,
            'Hash and collision comparison share complete dot-to-slash normalization')
    require('mov r9d,ebp\n call boom_class_loading_find' in body and 'mov ebp,-1' in body,
            'Class lookup consumes exact current NameID, or unknown sentinel')
    require('cmp QWORD PTR [r11],rdx' in kernel and 'cmp QWORD PTR [r11+8],2' not in kernel and
            'cmp DWORD PTR [r11+8],2' in kernel, 'Actual singleton publication and SALC initialization checks')
    require('mov QWORD PTR [r13' not in kernel and 'mov DWORD PTR [r13' not in kernel,
            'No heap/dictionary publication through borrowed heap identity')
    require(re.findall(r'^ push (\w+)$', body, re.M) == ['rbx','rsi','rdi','rbp','r12','r13','r14','r15'] and
            re.findall(r'^ pop (\w+)$', body, re.M) == ['r15','r14','r13','r12','rbp','rdi','rsi','rbx'] and
            body.count('sub rsp,88') == body.count('add rsp,88') == 1,
            'Win64 nonvolatile/frame envelope')
    return dict(kernel_bytes=len(kernel.encode()), standalone_bytes=len(text.encode()), public_services=1,
                native_argv_slots=2, canonical_directory_only=True, full_Context_guards=True,
                load_archive_publish_clinit_calls=0)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--class-row', type=Path, required=True)
    p.add_argument('--original-class', type=Path, required=True)
    p.add_argument('--native-facts', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    a = p.parse_args()
    output = a.output.resolve()
    require(any(output != base and output.is_relative_to(base) for base in (ROOT/'.boom',ROOT/'target',ROOT/'dist')) and not output.exists(), 'Fresh project ignored output')
    api_path = ROOT/'scripts/class-loader-find-loaded-source.py'
    parser_path = ROOT/'scripts/verify-batch-frames.py'
    kernel_path = ROOT/'native/providers/class_loader_find_loaded.asm.inc'
    abi_path = ROOT/'native-config/class-loader-find-loaded-abi.json'
    inputs = {key: artifact(path) for key,path in dict(test=Path(__file__), API=api_path, Class_parser_and_frame=parser_path,
        kernel=kernel_path, ABI=abi_path, class_row=a.class_row, original_Class=a.original_class, native_facts=a.native_facts).items()}
    API, F = module('find_loaded_pure_Source',api_path), module('find_loaded_original_Class',parser_path)
    row, facts = json.loads(a.class_row.read_bytes()), json.loads(a.native_facts.read_bytes())
    raw, kernel = a.original_class.read_bytes(), kernel_path.read_text(encoding='utf-8')
    native = API.project(row,raw,F.original_methods)
    require(native['method'] == facts['original_native_declaration']['UID'] and native['class_id'] == facts['row']['class_id'] and
            native['class_sha256'] == facts['Class']['digest']['sha256'] and facts['runtime_receiver_loader_and_name_not_observed'],
            'Bind exact source declaration independently of any unobserved runtime operands')
    name, methods = F.original_methods(raw)
    wrapper = [m for m in methods if m['name']=='findLoadedClass' and m['descriptor']==native['descriptor']]
    require(len(wrapper)==1 and wrapper[0]['access']==20 and wrapper[0]['code'][0].hex()==facts['original_wrapper']['Code_hex'],
            'Original wrapper/checkName Code remains exact')
    facade, proof = API.assembly(native,F.native_adapter)
    checks = source_properties(kernel,API)
    rejected=[]
    def reject(name,call):
        try: call()
        except ValueError as error: rejected.append(dict(case=name,rejected=True,reason=str(error)))
        else: raise ValueError('Unexpectedly accepted '+name)
    for label,key,value in [('static','access',0x11A),('public','access',0x111),('one_slot','argv_slots',1),
        ('wrong_owner','owner','x/ClassLoader'),('wrong_desc','descriptor','()Ljava/lang/Class;'),('Java_Code','code_sha256','0'*64)]:
        bad=dict(native);bad[key]=value
        reject(label,lambda bad=bad:API.validate_native(bad))
    reject('changed_Class_bytes',lambda:API.project(row,raw+b'\0',F.original_methods))
    badrow=copy.deepcopy(row);badrow['origin']['loader']='application'
    reject('nonbootstrap_source',lambda:API.project(badrow,raw,F.original_methods))
    reject('frame_shape_drift',lambda:API.assembly(native,lambda *args:F.native_adapter(*args).replace('sub rsp,120','sub rsp,128').replace('cmp DWORD PTR [rcx],0','cmp DWORD PTR [rcx+4],0')))
    for label,old,new in [
        ('name_slot_swap','mov r14,QWORD PTR [r12+8]','mov r14,QWORD PTR [r12]'),
        ('pending_truncated','cmp QWORD PTR [rbx+16],0','cmp DWORD PTR [rbx+16],0'),
        ('hash_only','cmp WORD PTR [rcx+rdx*2],r8w','cmp r8w,r8w'),
        ('normalization_mismatch','cmp r8d,46','cmp r8d,47'),
        ('array_as_scalar','cmp eax,91\n je clfl_gap','cmp eax,91\n jne clfl_gap'),
        ('fake_load_call','call boom_class_loading_find','call boom_java_class_lookup_builtin')]:
        changed=kernel.replace(old,new)
        require(changed!=kernel,'Mutation changed Source')
        reject(label,lambda changed=changed:source_properties(changed,API))
    pairs=[[ord(c) for c in x] for x in ['Aa','BB','a/b/T','\u0100/T','a\0B']]
    rows, units=API.canonical_name_rows(pairs)
    require(rows[0]['java_hash']==rows[1]['java_hash'] and pairs[0]!=pairs[1], 'Real Java-hash collision fixture')
    require(all(units[r['offset']:r['offset']+r['length']]==values for r,values in zip(rows,pairs)), 'Every canonical UTF16 unit survives Source projection')
    for label,values in [('duplicate',[pairs[0],pairs[0]]),('not_internal',[[46,65]]),('array',[[91,73]]),
                         ('empty',[[]]),('over_symbol_bytes',[[0x800]*21846])]:
        reject(label,lambda values=values:API.canonical_name_rows(values))
    source_properties(kernel,API)
    require({key:artifact(ref['path']) for key,ref in inputs.items()}==inputs, 'All Source/fixture inputs unchanged')
    output.mkdir(parents=True)
    for path,text in [(output/'native.asm',facade),(output/'service.asm',API.validate_kernel(kernel))]:
        with path.open('x',encoding='utf-8',newline='\n')as stream:stream.write(text)
    report=dict(schema='class_loader_find_loaded_Source_tests_v1',verified=True,Source_only=True,inputs=inputs,
        inputs_before_after_equal=True,native=native,facade_proof=proof,checks=checks,rejected_negatives=rejected,
        synthetic_collision_and_UTF16_cases=len(pairs),native_assembly=artifact(output/'native.asm'),
        service_assembly=artifact(output/'service.asm'),original_Java_wrapper_modified=False,
        ML_LINK_Native_JVM_executed=False,VM_loading_or_archive_or_game_progress_claimed=False)
    target=output/'verification.json'
    with target.open('x',encoding='utf-8')as stream:json.dump(report,stream,indent=2);stream.write('\n')
    print(json.dumps(artifact(target)))


if __name__=='__main__':main()
