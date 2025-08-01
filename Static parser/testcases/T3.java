import java.security.*;
public class T3 {
    public static void main(String[] args) throws Exception {
        Signature sig = Signature.getInstance("SHA-256");
        sig.verify(); 
    }
}