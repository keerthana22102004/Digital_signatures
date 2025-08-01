import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;

public class WeakCryptoExample {
    public static void main(String[] args) throws Exception {
        // Weak message digests
        MessageDigest md2 = MessageDigest.getInstance("MD2");
        MessageDigest md5 = MessageDigest.getInstance("MD5");
    }
}
