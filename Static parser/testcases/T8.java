import java.security.Signature;
import java.security.PublicKey;
import java.security.cert.X509Certificate;

public class DigitalSignatureVerifier {
    public void verifySignature(X509Certificate cert, byte[] data, byte[] signatureBytes) throws Exception {
        PublicKey pubKey = cert.getPublicKey();  // Certificate not verified

        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(pubKey);  // Using public key without validating certificate
        signature.update(data);

        boolean isValid = signature.verify(signatureBytes);
        System.out.println("Signature valid: " + isValid);
    }
}
