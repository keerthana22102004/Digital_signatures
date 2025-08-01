public class T7 {
    public static void main(String[] args) {
        try {
            Signature.getInstance("SHA256withRSA");
        } catch (InvalidKeyException e) { }  
    }
}