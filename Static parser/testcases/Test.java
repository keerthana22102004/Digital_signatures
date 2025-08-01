import java.security.*;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.Signature;

public class Test {
    public static void main(String[] args) throws Exception {
        MessageDigest md1 = MessageDigest.getInstance("MD5");
        Cipher cipher = Cipher.getInstance("Blowfish");

        String apiKey = "hardcoded_key_123";
        
        Signature sig = Signature.getInstance("NONEwithRSA");
        
        BigInteger nonce = new BigInteger("12345");

        sig.verify();

        X509Certificate cert = null;
        PublicKey pubKey = cert.getPublicKey(); 
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(pubKey); 

        
    }
}