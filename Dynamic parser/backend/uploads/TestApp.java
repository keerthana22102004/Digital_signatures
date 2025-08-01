import java.security.Signature;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;

public class TestApp {
    public static void main(String[] args) throws Exception {
        // 1. Weak hash usage
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        md5.update("hello".getBytes());
        byte[] hash = md5.digest();

        // 2. Signature without update()
        Signature signature = Signature.getInstance("SHA256withRSA");
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        KeyPair keyPair = keyGen.generateKeyPair();

        signature.initSign(keyPair.getPrivate());
        byte[] signed = signature.sign(); // <-- should trigger warning for no update

        // 3. initVerify without cert chain
        signature.initVerify(keyPair.getPublic());
        signature.verify(signed); // <-- should trigger warning for no update 

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(keyPair.getPrivate()); // <-- This should trigger your log
        signature.update("test data".getBytes());
        byte[] signed = signature.sign();
    }
}
