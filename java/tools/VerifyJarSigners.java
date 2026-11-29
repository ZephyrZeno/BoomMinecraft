import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.*;
import java.util.jar.*;

/** Offline build-input verification only. No certificate trust or network checks. */
public final class VerifyJarSigners {
    private static Path output;
    private static final Map<String,Object> signers = new TreeMap<>();
    private static final Map<String,Object> certificates = new TreeMap<>();
    private static final List<Object> entries = new ArrayList<>();
    private static String activeEntry;

    private static Map<String,Object> obj(Object... values) {
        Map<String,Object> result = new LinkedHashMap<>();
        for (int i=0;i<values.length;i+=2) result.put((String)values[i], values[i+1]);
        return result;
    }
    private static String hex(byte[] value) { return HexFormat.of().formatHex(value); }
    private static String hash(byte[] value) throws Exception {
        return hex(MessageDigest.getInstance("SHA-256").digest(value));
    }
    private static Map<String,Object> artifact(Path path, byte[] bytes) throws Exception {
        return obj("path", path.toAbsolutePath().normalize().toString(),
                   "digest",obj("size",bytes.length,"sha256",hash(bytes)));
    }
    private static List<Object> chain(java.security.cert.CertPath path) throws Exception {
        List<Object> result = new ArrayList<>();
        for (Certificate certificate : path.getCertificates()) {
            byte[] der = certificate.getEncoded();
            String id = hash(der);
            Path target = output.resolve("certificates").resolve(id+".der");
            if (!Files.exists(target)) Files.write(target,der,StandardOpenOption.CREATE_NEW);
            else if (!Arrays.equals(Files.readAllBytes(target),der))
                throw new IOException("Certificate filename collision");
            Map<String,Object> reference = artifact(target,der);
            result.add(reference);
            Map<String,Object> fact = obj("der",reference,"certificate_type",certificate.getType());
            if (certificate instanceof X509Certificate x) {
                fact.put("subject",x.getSubjectX500Principal().getName());
                fact.put("issuer",x.getIssuerX500Principal().getName());
                fact.put("serial_number_hex",x.getSerialNumber().toString(16));
                fact.put("not_before",x.getNotBefore().toInstant().toString());
                fact.put("not_after",x.getNotAfter().toInstant().toString());
                fact.put("signature_algorithm",x.getSigAlgName());
                fact.put("signature_algorithm_oid",x.getSigAlgOID());
                fact.put("public_key_algorithm",x.getPublicKey().getAlgorithm());
                fact.put("basic_constraints",x.getBasicConstraints());
            }
            Object previous=certificates.putIfAbsent(id,fact);
            if (previous!=null && !previous.equals(fact))
                throw new IOException("Conflicting certificate facts");
        }
        return result;
    }
    private static String signer(CodeSigner signer) throws Exception {
        List<Object> certs=chain(signer.getSignerCertPath());
        Map<String,Object> timestamp=null;
        Timestamp ts=signer.getTimestamp();
        if (ts!=null) timestamp=obj("instant",ts.getTimestamp().toInstant().toString(),
            "certificate_path_type",ts.getSignerCertPath().getType(),
            "certificate_chain",chain(ts.getSignerCertPath()));
        Map<String,Object> fact=obj("certificate_path_type",signer.getSignerCertPath().getType(),
            "certificate_chain",certs,"timestamp",timestamp);
        // Path-independent identity for the exact CodeSigner chain and timestamp.
        List<String> chainIds=new ArrayList<>();
        for (Object x:certs) chainIds.add((String)((Map<?,?>)((Map<?,?>)x).get("digest")).get("sha256"));
        List<String> tsaIds=new ArrayList<>();
        if (timestamp!=null) for (Object x:(List<?>)timestamp.get("certificate_chain"))
            tsaIds.add((String)((Map<?,?>)((Map<?,?>)x).get("digest")).get("sha256"));
        Map<String,Object> identity=obj("schema","java-CodeSigner-DER-and-timestamp-v1",
            "certificate_path_type",signer.getSignerCertPath().getType(),"chain_sha256",chainIds,
            "timestamp",timestamp==null?null:obj("instant",timestamp.get("instant"),
                "certificate_path_type",timestamp.get("certificate_path_type"),"chain_sha256",tsaIds));
        String id="codesigner-sha256:"+hash(json(identity).getBytes(StandardCharsets.UTF_8));
        fact.put("identity",identity);
        Object previous=signers.putIfAbsent(id,fact);
        if (previous!=null && !previous.equals(fact)) throw new IOException("Conflicting signer identity");
        return id;
    }
    private static String quote(String value) {
        StringBuilder b=new StringBuilder("\"");
        for(int i=0;i<value.length();i++) {
            char c=value.charAt(i);
            switch(c) {
                case '"' -> b.append("\\\""); case '\\' -> b.append("\\\\");
                case '\b' -> b.append("\\b"); case '\f' -> b.append("\\f");
                case '\n' -> b.append("\\n"); case '\r' -> b.append("\\r");
                case '\t' -> b.append("\\t");
                default -> { if(c<32) b.append(String.format("\\u%04x",(int)c)); else b.append(c); }
            }
        }
        return b.append('"').toString();
    }
    private static String json(Object value) {
        if(value==null) return "null";
        if(value instanceof String s) return quote(s);
        if(value instanceof Number || value instanceof Boolean) return value.toString();
        if(value instanceof Map<?,?> map) {
            StringJoiner j=new StringJoiner(",","{","}");
            for(var e:map.entrySet()) j.add(quote((String)e.getKey())+":"+json(e.getValue()));
            return j.toString();
        }
        if(value instanceof Iterable<?> list) {
            StringJoiner j=new StringJoiner(",","[","]");
            for(Object item:list) j.add(json(item));
            return j.toString();
        }
        throw new IllegalArgumentException("Unsupported JSON type "+value.getClass());
    }
    private static void write(String name,Object value) throws IOException {
        Files.writeString(output.resolve(name),json(value)+"\n",StandardCharsets.UTF_8,
            StandardOpenOption.CREATE_NEW);
    }
    public static void main(String[] args) throws Exception {
        if(args.length!=2) throw new IllegalArgumentException("archive output-new-directory");
        Path archive=Path.of(args[0]).toAbsolutePath().normalize();
        output=Path.of(args[1]).toAbsolutePath().normalize();
        Files.createDirectory(output);
        Files.createDirectory(output.resolve("certificates"));
        long started=System.nanoTime();
        List<String> signatureMaterial=new ArrayList<>();
        int signed=0, signedClasses=0, classes=0, unsigned=0;
        long totalBytes=0;
        Set<String> seen=new HashSet<>();
        try (JarFile jar=new JarFile(archive.toFile(),true)) {
            Enumeration<JarEntry> enumeration=jar.entries();
            byte[] buffer=new byte[65536];
            while(enumeration.hasMoreElements()) {
                JarEntry entry=enumeration.nextElement(); activeEntry=entry.getName();
                if(!seen.add(activeEntry)) throw new IOException("Duplicate ZIP entry: "+activeEntry);
                String upper=activeEntry.toUpperCase(Locale.ROOT);
                if(upper.startsWith("META-INF/") && (upper.endsWith(".SF") || upper.endsWith(".RSA") ||
                    upper.endsWith(".DSA") || upper.endsWith(".EC"))) signatureMaterial.add(activeEntry);
                MessageDigest digest=MessageDigest.getInstance("SHA-256");
                long size=0;
                // Reading to EOF is required: JarVerifier publishes signers only after digest verification.
                try(InputStream input=jar.getInputStream(entry)) {
                    for(int n;(n=input.read(buffer))!=-1;) { digest.update(buffer,0,n); size+=n; }
                }
                if(entry.getSize()>=0 && size!=entry.getSize()) throw new IOException("Entry size mismatch");
                List<String> ids=new ArrayList<>();
                CodeSigner[] codeSigners=entry.getCodeSigners();
                if(codeSigners!=null) for(CodeSigner s:codeSigners) ids.add(signer(s));
                Collections.sort(ids);
                if(new HashSet<>(ids).size()!=ids.size()) throw new IOException("Duplicate CodeSigner");
                if(!entry.isDirectory()) { if(ids.isEmpty()) unsigned++; else signed++; }
                if(activeEntry.endsWith(".class")) { classes++; if(!ids.isEmpty()) signedClasses++; }
                entries.add(obj("name",activeEntry,"directory",entry.isDirectory(),"size",size,
                    "sha256",hex(digest.digest()),"zip_crc32",entry.getCrc(),"signer_ids",ids));
                totalBytes+=size;
                if(entries.size()%1000==0) System.out.println("verified entries="+entries.size()+" classes="+classes);
            }
            if(!signatureMaterial.isEmpty() && signed==0)
                throw new SecurityException("Signature material exists but no entry has an accepted CodeSigner");
        } catch(SecurityException failure) {
            write("failure.json",obj("verified_crypto_entry_contents",false,
                "failure_kind","SecurityException","entry",activeEntry,"message",failure.getMessage(),
                "completed_entry_count",entries.size(),"trust_validation_performed",false));
            System.err.println("SIGNATURE_VERIFICATION_FAILED entry="+activeEntry+" "+failure);
            System.exit(65); return;
        } catch(Exception failure) {
            write("failure.json",obj("verified_crypto_entry_contents",false,
                "failure_kind",failure.getClass().getName(),"entry",activeEntry,"message",failure.getMessage(),
                "completed_entry_count",entries.size(),"trust_validation_performed",false));
            throw failure;
        }
        entries.sort(Comparator.comparing(x -> (String)((Map<?,?>)x).get("name")));
        write("verified-entries.json",obj("schema","offline-JarFile-verified-signers-v1",
            "archive_path",archive.toString(),"verified_crypto_entry_contents",true,
            "verification_mechanism","JarFile(File,true), every entry read to EOF before getCodeSigners",
            "trust_validation_performed",false,"network_access_requested",false,
            "signed_status_is_per_entry",true,"signature_material",signatureMaterial,
            "entries",entries,"signers",signers,"certificates",certificates,
            "counts",obj("entries",entries.size(),"class_entries",classes,"signed_class_entries",signedClasses,
                "signed_non_directory_entries",signed,"unsigned_non_directory_entries",unsigned,
                "uncompressed_bytes",totalBytes,"signers",signers.size(),"certificates",certificates.size()),
            "runtime",obj("java_version",System.getProperty("java.version"),
                "java_runtime_version",System.getProperty("java.runtime.version"),
                "java_vendor",System.getProperty("java.vendor"),
                "jdk.jar.disabledAlgorithms",Security.getProperty("jdk.jar.disabledAlgorithms"),
                "jdk.certpath.disabledAlgorithms",Security.getProperty("jdk.certpath.disabledAlgorithms")),
            "elapsed_seconds",(System.nanoTime()-started)/1_000_000_000.0));
        System.out.println("PASS entries="+entries.size()+" classes="+classes+" signedClasses="+signedClasses+
            " signers="+signers.size()+" certificates="+certificates.size());
    }
}
