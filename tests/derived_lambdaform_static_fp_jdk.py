"""Development-JDK reference for exact noninitializing floating static Code."""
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
public class StaticFpReference {
  static int initialized,entered;static long first,second;
  static final int F_THROW=0x4f123456;static final long D_THROW=0x4123456789abcdefL;
  static void check(boolean value){if(!value)throw new AssertionError();}
  static String hash(byte[] bytes)throws Exception{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));}
  static long bits(float value){return Integer.toUnsignedLong(Float.floatToRawIntBits(value));}
  static int expected(long a,long b,boolean single){return single?Integer.rotateLeft((int)a,7)^(int)b:(int)(Long.rotateLeft(a,13)^(b*0x9e3779b97f4a7c15L));}
  static int expectedUnary(long a,boolean single){return single?(int)a:(int)(a^(a>>>32));}
  static class Ready {
    static {initialized++;}
    static int apply(float a,float b){entered++;first=bits(a);second=bits(b);if((int)second==F_THROW)throw new IllegalStateException("original target");return expected(first,second,true);}
    static int apply(double a,double b){entered++;first=Double.doubleToRawLongBits(a);second=Double.doubleToRawLongBits(b);if(second==D_THROW)throw new IllegalStateException("original target");return expected(first,second,false);}
    static int apply(float a){entered++;first=bits(a);second=0x1122334455667788L;if((int)first==F_THROW)throw new IllegalStateException("original target");return expectedUnary(first,true);}
    static int apply(double a){entered++;first=Double.doubleToRawLongBits(a);second=0x1122334455667788L;if(first==D_THROW)throw new IllegalStateException("original target");return expectedUnary(first,false);}
  }
  static int call(MethodHandle entry,Object target,long a,long b,boolean single,boolean unary)throws Throwable {
    if(unary)return single?(int)entry.invokeExact(target,Float.intBitsToFloat((int)a)):(int)entry.invokeExact(target,Double.longBitsToDouble(a));
    return single?(int)entry.invokeExact(target,Float.intBitsToFloat((int)a),Float.intBitsToFloat((int)b)):(int)entry.invokeExact(target,Double.longBitsToDouble(a),Double.longBitsToDouble(b));
  }
  public static void main(String[] args)throws Throwable {
    byte[] bytes=Files.readAllBytes(Path.of(args[0]));boolean single=args[1].equals("F"),unary=args[2].equals("1");check(single||args[1].equals("D"));check(unary||args[2].equals("2"));Class<?> parameter=single?float.class:double.class;
    Class<?> lf=Class.forName("java.lang.invoke.LambdaForm"),dmh=Class.forName("java.lang.invoke.DirectMethodHandle");
    for(Class<?> c:new Class<?>[]{lf,dmh,MethodHandle.class,MethodHandles.class})try(var in=c.getResourceAsStream("/"+c.getName().replace('.','/')+".class")){System.out.println("CLASS "+c.getName().replace('.','/')+" "+hash(in.readAllBytes()));}
    Field impl=MethodHandles.Lookup.class.getDeclaredField("IMPL_LOOKUP");impl.setAccessible(true);MethodHandles.Lookup trusted=(MethodHandles.Lookup)impl.get(null);
    MethodHandles.lookup().ensureInitialized(Ready.class);check(initialized==1);
    MethodType targetType=unary?MethodType.methodType(int.class,parameter):MethodType.methodType(int.class,parameter,parameter);
    MethodHandle target=trusted.findStatic(Ready.class,"apply",targetType);Field form=MethodHandle.class.getDeclaredField("form");form.setAccessible(true);Object data=form.get(target);
    long[][] pairs=single?new long[][]{{0,0x80000000L},{0x7f800000L,0xff800000L},{0x7fc00001L,0xffc12345L},{1,0x007fffffL},{0x3f800000L,0xbf800000L},{0x7f7fffffL,0x00800000L},{0x80000001L,0x12345678L},{0x80000000L,0}}:new long[][]{{0,0x8000000000000000L},{0x7ff0000000000000L,0xfff0000000000000L},{0x7ff8000000000001L,0xfff8123456789abcL},{1,0x000fffffffffffffL},{0x3ff0000000000000L,0xbff0000000000000L},{0x7fefffffffffffffL,0x0010000000000000L},{0x8000000000000001L,0x123456789abcdef0L},{0x8000000000000000L,0}};
    LinkedHashSet<Long> values=new LinkedHashSet<>();for(long[] pair:pairs)for(long value:pair)values.add(value);
    Set<Class<?>> identities=Collections.newSetFromMap(new IdentityHashMap<>());int cases=0;
    for(int copy=0;copy<2;copy++) {
      MethodHandles.Lookup hidden=trusted.in(lf).defineHiddenClassWithClassData(bytes,data,true);Class<?> cls=hidden.lookupClass();check(cls.isHidden()&&identities.add(cls));cases++;
      check(hidden.findStaticGetter(cls,"_D_0",lf).invoke()==data&&initialized==1);cases++;
      MethodType entryType=unary?MethodType.methodType(int.class,Object.class,parameter):MethodType.methodType(int.class,Object.class,parameter,parameter);
      MethodHandle entry=hidden.findStatic(cls,"invokeStatic",entryType);
      if(unary){for(long a:values){int value=call(entry,target,a,0,single,true);check(first==a&&second==0x1122334455667788L&&value==expectedUnary(a,single)&&initialized==1);cases++;}}
      else{for(long[] pair:pairs){long a=pair[0],b=pair[1];int value=call(entry,target,a,b,single,false);check(first==a&&second==b&&value==expected(a,b,single)&&initialized==1);cases++;}}
      int previous=entered;
      try{int value=call(entry,null,0,0,single,unary);throw new AssertionError(value);}catch(NullPointerException expected){check(entered==previous);cases++;}
      try{int value=call(entry,Integer.valueOf(4),0,0,single,unary);throw new AssertionError(value);}catch(ClassCastException expected){check(entered==previous);cases++;}
      long throwing=single?Integer.toUnsignedLong(F_THROW):D_THROW;
      try{int value=call(entry,target,unary?throwing:0,unary?0:throwing,single,unary);throw new AssertionError(value);}catch(IllegalStateException expected){check(expected.getMessage().equals("original target")&&entered==previous+1);cases++;}
    }
    check(initialized==1&&entered==2*((unary?values.size():pairs.length)+1));System.out.println("CASES "+cases);System.out.println("SCALARS "+(unary?1:2));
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
    spec=importlib.util.spec_from_file_location('static_fp_JDK_source',ROOT/'scripts/derived-lambdaform-static-key-source.py');F=importlib.util.module_from_spec(spec);spec.loader.exec_module(F);inputs.append(artifact(F.__file__));raw=F.C.I.Source(Path(blob['path']).read_bytes());parameters=F.entry_parameters(raw.methods[0]['descriptor']);assert raw.methods[0]['name']=='invokeStatic'and parameters in(['Ljava/lang/Object;','F'],['Ljava/lang/Object;','D'],['Ljava/lang/Object;','F','F'],['Ljava/lang/Object;','D','D']);scalar_count=len(parameters)-1
    out=args.output.resolve();assert out.is_relative_to(ROOT/'.boom')and not out.exists();out.mkdir(parents=True);jdk=args.jdk.resolve();java,javac=jdk/'bin/java.exe',jdk/'bin/javac.exe';inputs +=[artifact(__file__),artifact(java),artifact(javac),artifact(jdk/'release')];file=out/'StaticFpReference.java';file.write_text(JAVA,encoding='utf8');commands=[]
    for label,argv in [('compile',[str(javac),'-encoding','UTF-8','-d',str(out),str(file)]),('run',[str(java),'-Xint','--add-opens=java.base/java.lang.invoke=ALL-UNNAMED','-cp',str(out),'StaticFpReference',blob['path'],parameters[1],str(scalar_count)])]:
        with(out/(label+'.log')).open('xb')as log:result=subprocess.run(argv,cwd=out,stdout=log,stderr=subprocess.STDOUT,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
        assert result.returncode==0,(label,(out/(label+'.log')).read_text(errors='replace'));commands.append(dict(argv=argv,exit_code=0,log=artifact(out/(label+'.log'))))
    lines=(out/'run.log').read_text().splitlines();actual={parts[1]:parts[2]for line in lines if line.startswith('CLASS ')and(parts:=line.split())};expected={row['name']:row['class_file']['digest']['sha256']for row in bindings['types'].values()if row['name']in actual};assert len(actual)==4 and actual==expected;count=int(next(line.split()[1]for line in lines if line.startswith('CASES ')));assert count==(38 if scalar_count==1 else 26)and int(next(line.split()[1]for line in lines if line.startswith('SCALARS ')))==scalar_count
    for ref in inputs:assert artifact(ref['path'])==ref
    path=out/'verification.json';path.write_text(json.dumps(dict(verified=True,definition_source=source_ref,original_bindings=bindings_ref,case_count=count,parameter_profile=parameters[1],scalar_parameter_count=scalar_count,original_descriptor=raw.methods[0]['descriptor'],loaded_original_Class_SHA256=actual,commands=commands,inputs=inputs,development_JDK_reference_only=True,delivery_JVM_fallback=False,already_initialized_target_and_raw_floating_arguments_checked=True,quiet_NaN_payloads_signed_zero_infinities_and_subnormals_checked=True,unary_raw_floating_values_checked=scalar_count==1,null_and_nonhandle_inputs_do_not_enter_target=True,signaling_NaN_reference_claimed=False,original_game_or_native_executed=False,full_game_ready=False),indent=2)+'\n',encoding='utf8');print(json.dumps(dict(verified=True,cases=count,verification=artifact(path))),flush=True)

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in('definition-source','original-bindings','jdk','output'):parser.add_argument('--'+name,type=Path,required=True)
    run(parser.parse_args())
