import javax.crypto.Cipher;

public class Main {
    public static void main(String[] args) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    }
}
