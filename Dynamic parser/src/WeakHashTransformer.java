import javassist.*;
import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;
import java.io.FileWriter;

public class WeakHashTransformer implements ClassFileTransformer {

    private void logWarning(String message) {
        try (FileWriter fw = new FileWriter("backend/runtime_log.txt", true)) {
            fw.write(message + "\n\n");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer) {

        try {
            ClassPool classPool = ClassPool.getDefault();

            // ====== MessageDigest Weak Hash Detection ======
            if ("java/security/MessageDigest".equals(className)) {
                CtClass ctClass = classPool.get("java.security.MessageDigest");

                CtMethod method = ctClass.getDeclaredMethod("getInstance", new CtClass[]{classPool.get("java.lang.String")});
                method.insertBefore(
                    "{ " +
                        "if ($1.equalsIgnoreCase(\"MD5\") || $1.equalsIgnoreCase(\"SHA-1\")) {" +
                        "   StackTraceElement[] stackTrace = Thread.currentThread().getStackTrace();" +
                        "   StackTraceElement caller = stackTrace[Math.min(3, stackTrace.length-1)];" +
                        "   String log = \"[WARNING] Weak hashing algorithm used: \" + $1 +" +
                        "       \"\\n  At: \" + caller.getClassName() + \".\" + caller.getMethodName() +" +
                        "       \" (Line: \" + caller.getLineNumber() + \")\" +" +
                        "       \"\\n  Vulnerable Code: MessageDigest.getInstance(\\\"\" + $1 + \"\\\")\" +" +
                        "       \"\\n  Corrected Code: MessageDigest.getInstance(\\\"SHA-256\\\")\" +" +
                        "       \"\\n  Mitigation: Use stronger algorithms like SHA-256, SHA-3, or bcrypt\";" +
                        "   new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log + \"\\n\\n\").close();" +
                        "}" +
                    " }"
                );

                byte[] byteCode = ctClass.toBytecode();
                ctClass.detach();
                return byteCode;
            }

            // ====== Signature Class Checks ======
            if ("java/security/Signature".equals(className)) {
                CtClass ctClass = classPool.get("java.security.Signature");

                // Add boolean field if not already present
                try {
                    ctClass.getDeclaredField("updated");
                } catch (NotFoundException e) {
                    CtField field = new CtField(CtClass.booleanType, "updated", ctClass);
                    field.setModifiers(Modifier.PRIVATE);
                    ctClass.addField(field, CtField.Initializer.constant(false));
                }

                // Hook update methods
                for (CtMethod updateMethod : ctClass.getDeclaredMethods("update")) {
                    updateMethod.insertBefore("{ this.updated = true; }");
                }

                // Hook sign()
                CtMethod signMethod = ctClass.getDeclaredMethod("sign", new CtClass[] {});
                signMethod.insertBefore(
                    "{ " +
                        "if (!this.updated) {" +
                        "   StackTraceElement[] stackTrace = Thread.currentThread().getStackTrace();" +
                        "   StackTraceElement caller = stackTrace[Math.min(3, stackTrace.length-1)];" +
                        "   String log = \"[WARNING] Signature.sign() called without prior update(). Potential vulnerability.\" +" +
                        "       \"\\n  At: \" + caller.getClassName() + \".\" + caller.getMethodName() +" +
                        "       \" (Line: \" + caller.getLineNumber() + \")\" +" +
                        "       \"\\n  Vulnerable Code: signature.sign()\" +" +
                        "       \"\\n  Corrected Code: \\n     signature.update(data);\\n     byte[] digitalSignature = signature.sign();\" +" +
                        "       \"\\n  Mitigation: Always call update() with the data to be signed before calling sign()\";" +
                        "   new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log + \"\\n\\n\").close();" +
                        "}" +
                        "this.updated = false;" +
                    " }"
                );

                // Hook verify(byte[])
                for (CtMethod verifyMethod : ctClass.getDeclaredMethods("verify")) {
                    if (verifyMethod.getParameterTypes().length == 1) {
                        verifyMethod.insertBefore(
                            "{ " +
                                "if (!this.updated) {" +
                                "   StackTraceElement[] stackTrace = Thread.currentThread().getStackTrace();" +
                                "   StackTraceElement caller = stackTrace[Math.min(3, stackTrace.length-1)];" +
                                "   String log = \"[WARNING] Signature.verify() called without prior update(). Potential vulnerability.\" +" +
                                "       \"\\n  At: \" + caller.getClassName() + \".\" + caller.getMethodName() +" +
                                "       \" (Line: \" + caller.getLineNumber() + \")\" +" +
                                "       \"\\n  Vulnerable Code: signature.verify(signatureBytes)\" +" +
                                "       \"\\n  Corrected Code: \\n     signature.update(data);\\n     boolean verified = signature.verify(signatureBytes);\" +" +
                                "       \"\\n  Mitigation: Always call update() with the data to be verified before calling verify()\";" +
                                "   new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log + \"\\n\\n\").close();" +
                                "}" +
                                "this.updated = false;" +
                            " }"
                        );
                    }
                }

                // Hook initVerify(PublicKey)
                CtMethod initVerifyKey = ctClass.getDeclaredMethod("initVerify", new CtClass[]{
                    classPool.get("java.security.PublicKey")
                });

                initVerifyKey.insertBefore(
                    "{ " +
                        "StackTraceElement[] trace = Thread.currentThread().getStackTrace();" +
                        "boolean verified = false;" +
                        "StackTraceElement caller = trace[Math.min(3, trace.length-1)];" +
                        "for (int i = 0; i < trace.length; i++) {" +
                            "if (trace[i].getClassName().contains(\"X509Certificate\") && trace[i].getMethodName().equals(\"verify\")) {" +
                                "verified = true; break;" +
                            "}" +
                        "}" +
                        "if (!verified) {" +
                            "String log = \"[WARNING] initVerify(PublicKey) used without certificate validation. Potential vulnerability.\" +" +
                            "   \"\\n  At: \" + caller.getClassName() + \".\" + caller.getMethodName() +" +
                            "   \" (Line: \" + caller.getLineNumber() + \")\" +" +
                            "   \"\\n  Vulnerable Code: signature.initVerify(publicKey)\" +" +
                            "   \"\\n  Corrected Code: \\n     cert.checkValidity();\\n     cert.verify(caPublicKey);\\n     signature.initVerify(cert.getPublicKey());\" +" +
                            "   \"\\n  Mitigation: Always validate certificates using checkValidity() and verify() methods\";" +
                            "new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log + \"\\n\\n\").close();" +
                        "}" +
                    " }"
                );
                // Hook initSign(PrivateKey)
                CtMethod initSignMethod = ctClass.getDeclaredMethod("initSign", new CtClass[] {
                    classPool.get("java.security.PrivateKey")
                });
                initSignMethod.insertBefore(
                    "{ " +
                        "StackTraceElement[] stack = Thread.currentThread().getStackTrace();" +
                        "StackTraceElement caller = stack[Math.min(3, stack.length - 1)];" +
                        "String log = \"[WARNING] initSign(PrivateKey) called without SecureRandom. May result in predictable signatures.\" +" +
                        "   \"\\n  At: \" + caller.getClassName() + \".\" + caller.getMethodName() +" +
                        "   \" (Line: \" + caller.getLineNumber() + \")\" +" +
                        "   \"\\n  Vulnerable Code: signature.initSign(privateKey)\" +" +
                        "   \"\\n  Corrected Code: signature.initSign(privateKey, new SecureRandom())\" +" +
                        "   \"\\n  Mitigation: Always use a strong SecureRandom to avoid predictable signature generation\";" +
                        "new java.io.FileWriter(\"backend/runtime_log.txt\", true).append(log + \"\\n\\n\").close();" +
                    " }"
                );

                byte[] byteCode = ctClass.toBytecode();
                ctClass.detach();
                return byteCode;
            }

        } catch (Exception e) {
            e.printStackTrace();
        }

        return null;
    }
}
