"""Development-JDK reference for exact unary or binary long static-entry bytes."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
ROOT=Path(__file__).resolve().parents[1]
JAVA=r'''
import java.lang.invoke.*;
import java.lang.reflect.*;
import java.nio.file.*;
import java.security.*;
import java.util.*;
public class StaticReference {
  static int initialized,entered;static long first,second;static final long THROW=12345678987654321L;
  static void check(boolean value){if(!value)throw new AssertionError();}
  static String hash(byte[] bytes)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));}
  static class Ready {
    static {initialized++;}
    static int apply(long a,long b){entered++;first=a;second=b;if(b==THROW)throw new IllegalStateException("original target");return (int)(Long.rotateLeft(a,13)^(b*0x9e3779b97f4a7c15L));}
    static int apply(long a){entered++;first=a;second=0x1122334455667788L;if(a==THROW)throw new IllegalStateException("original target");return (int)(a^(a>>>32));}
  }
  public static void main(String[] args)throws Throwable {
    boolean unary=args[1].equals("1");check(unary||args[1].equals("2"));
    byte[] bytes=Files.readAllBytes(Path.of(args[0]));Class<?> lf=Class.forName("java.lang.invoke.LambdaForm"),dmh=Class.forName("java.lang.invoke.DirectMethodHandle");
    for(Class<?> c:new Class<?>[]{lf,dmh,MethodHandle.class,MethodHandles.class})try(var in=c.getResourceAsStream("/"+c.getName().replace('.','/')+".class")){System.out.println("CLASS "+c.getName().replace('.','/')+" "+hash(in.readAllBytes()));}
    Field impl=MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");impl.setAccessible(true);MethodHandles.Lookup trusted=(MethodHandles.Lookup)impl.get(null);
    MethodHandles.lookup().ensureInitialized(Ready.class);check(initialized==1);
    MethodType targetType=unary?MethodType.methodType(int.class,long.class):MethodType.methodType(int.class,long.class,long.class);
    MethodHandle target=trusted.findStatic(Ready.class,"apply",targetType);Field form=MethodHandle.class.getDeclaredField("form");form.setAccessible(true);Object data=form.get(target);
    long[][] pairs={{0,0},{1,-1},{Long.MIN_VALUE,Long.MAX_VALUE},{0x100000000L,0xfedcba9880000001L},{Long.MAX_VALUE,Long.MIN_VALUE},{-1,0xffffffff00000000L},{0x123456789abcdef0L,0x8765432101234567L},{-1,-1}};
    long[] singles={0,1,-1,Long.MIN_VALUE,Long.MAX_VALUE,0x100000000L,0xfedcba9880000001L,0xffffffff00000000L,0x123456789abcdef0L,0x8765432101234567L};
    Set<Class<?>> identities=Collections.newSetFromMap(new IdentityHashMap<>());int cases=0;
    for(int copy=0;copy<2;copy++) {
      MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,data,true);Class<?> cls=hidden.lookupClass();check(cls.isHidden()&&identities.add(cls));cases++;
      check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==data&&initialized==1);cases++;
      MethodType entryType=unary?MethodType.methodType(int.class,Object.class,long.class):MethodType.methodType(int.class,Object.class,long.class,long.class);
      MethodHandle entry=hidden.findStatic(cls,"invokeStatic",entryType);
      if(unary){for(long a:singles){int value=(int)entry.invokeExact((Object)target,a);check(first==a&&second==0x1122334455667788L&&value==(int)(a^(a>>>32))&&initialized==1);cases++;}}
      else{for(long[] pair:pairs){long a=pair[0],b=pair[1];int value=(int)entry.invokeExact((Object)target,a,b);check(first==a&&second==b&&value==(int)(Long.rotateLeft(a,13)^(b*0x9e3779b97f4a7c15L))&&initialized==1);cases++;}}
      int previous=entered;
      try{int value=unary?(int)entry.invokeExact((Object)null,1L):(int)entry.invokeExact((Object)null,1L,2L);throw new AssertionError(value);}catch(NullPointerException expected){check(entered==previous);cases++;}
      try{int value=unary?(int)entry.invokeExact((Object)Integer.valueOf(4),1L):(int)entry.invokeExact((Object)Integer.valueOf(4),1L,2L);throw new AssertionError(value);}catch(ClassCastException expected){check(entered==previous);cases++;}
      try{int value=unary?(int)entry.invokeExact((Object)target,THROW):(int)entry.invokeExact((Object)target,1L,THROW);throw new AssertionError(value);}catch(IllegalStateException expected){check(expected.getMessage().equals("original target")&&entered==previous+1);cases++;}
    }
    check(initialized==1&&entered==2*((unary?singles.length:pairs.length)+1));System.out.println("CASES "+cases);System.out.println("SCALARS "+(unary?1:2));
  }
}
'''
def artifact(path):
    path=Path(path).resolve()
    with path.open('rb')as stream:sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(path=str(path),digest=dict(size=path.stat().st_size,sha256=sha))
def run(args):
    inputs=[]
    def read(ref):
        assert artifact(ref['path'])==ref
        if ref not in inputs:inputs.append(ref)
        return json.loads(Path(ref['path']).read_bytes())
    source_ref=artifact(args.definition_source);source=read(source_ref);bindings_ref=artifact(args.original_bindings);bindings=read(bindings_ref);blob=source['class_file'];assert artifact(blob['path'])==blob;inputs.append(blob)
    spec=importlib.util.spec_from_file_location('static_key_JDK_parameter_source',ROOT/'scripts/derived-lambdaform-static-key-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);inputs.append(artifact(F.__file__));raw=F.C.I.Source(Path(blob['path']).read_bytes());parameters=F.entry_parameters(raw.methods[0]['descriptor']);assert raw.methods[0]['name']=='invokeStatic'and parameters in(['Ljava/lang/Object;','J'],['Ljava/lang/Object;','J','J']);scalar_count=len(parameters)-1
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);jdk=args.jdk.resolve();java,javac=jdk/'bin/java.exe',jdk/'bin/javac.exe';inputs +=[artifact(__file__),artifact(java),artifact(javac),artifact(jdk/'release')];file=out/'StaticReference.java';file.write_text(JAVA,encoding='utf8');commands=[]
    for label,argv in [('compile',[str(javac),'-encoding','UTF-8','-d',str(out),str(file)]),('run',[str(java),'-Xint','--add-opens=java.base/java.lang.invoke=ALL-UNNAMED','-cp',str(out),'StaticReference',blob['path'],str(scalar_count)])]:
        with(out/(label+'.log')).open('xb')as log:result=subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,log=artifact(out/(label+'.log'))))
    lines=(out/'run.log').read_text().splitlines();actual={v[1]:v[2]for line in lines if line.startswith('CLASS ')and(v:=line.split())};expected={row['name']:row['class_file']['digest']['sha256']for row in bindings['types'].values()if row['name']in actual};assert len(actual)==4 and actual==expected;count=int(next(line.split()[1]for line in lines if line.startswith('CASES ')));assert count==(30 if scalar_count==1 else 26)and int(next(line.split()[1]for line in lines if line.startswith('SCALARS ')))==scalar_count
    for ref in inputs:assert artifact(ref['path'])==ref
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,definition_source=source_ref,original_bindings=bindings_ref,case_count=count,scalar_parameter_count=scalar_count,original_descriptor=raw.methods[0]['descriptor'],loaded_original_Class_SHA256=actual,commands=commands,inputs=inputs,development_JDK_reference_only=True,delivery_JVM_fallback=False,already_initialized_target_and_full_J_values_checked=True,null_and_nonhandle_inputs_do_not_enter_target=True,unary_full_width_values_checked=scalar_count==1,original_game_or_native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=count,verification=artifact(path))),flush=True)
if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('definition-source','original-bindings','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
