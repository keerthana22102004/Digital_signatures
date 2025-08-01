import javassist.*;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

public class WeakHashTransformer implements ClassFileTransformer {
    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> c, ProtectionDomain pd, byte[] buf) {
        try {
            ClassPool cp = ClassPool.getDefault();

            // === Detect MD5 or SHA-1 usage ===
            if ("java/security/MessageDigest".equals(className)) {
                CtClass cc = cp.get("java.security.MessageDigest");
                CtMethod m = cc.getDeclaredMethod("getInstance", new CtClass[]{cp.get("java.lang.String")});
                m.insertBefore(
                    "{ if ($1.equalsIgnoreCase(\"MD5\") || $1.equalsIgnoreCase(\"SHA-1\")) {" +
                    "    StackTraceElement[] trace = Thread.currentThread().getStackTrace();" +
                    "    StackTraceElement caller = trace[Math.min(3, trace.length - 1)];" +
                    "    String log = \"[WARNING] Weak Hash Used: \" + $1;" +
                    "    new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log).close();" +
                    "} }"
                );
                byte[] code = cc.toBytecode(); cc.detach(); return code;
            }

            // === Detect initVerify(PublicKey) without certificate validation ===
            if ("java/security/Signature".equals(className)) {
                CtClass cc = cp.get("java.security.Signature");
                CtMethod m = cc.getDeclaredMethod("initVerify", new CtClass[]{cp.get("java.security.PublicKey")});
                m.insertBefore(
                    "{ StackTraceElement[] trace = Thread.currentThread().getStackTrace();" +
                    "  boolean verified = false;" +
                    "  for (StackTraceElement frame : trace) {" +
                    "    if (frame.getClassName().contains(\"X509Certificate\") && frame.getMethodName().equals(\"verify\")) {" +
                    "        verified = true; break;" +
                    "    } }" +
                    "  if (!verified) {" +
                    "    StackTraceElement caller = trace[Math.min(3, trace.length - 1)];" +
                    "    String log = \"[WARNING] initVerify without certificate validation\";" +
                    "    new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log).close();" +
                    "  } }"
                );
                byte[] code = cc.toBytecode(); cc.detach(); return code;
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return null;
    }
}
