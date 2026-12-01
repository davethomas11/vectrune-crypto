import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

class Sign {
    public static void main(String[] args) throws Exception {
        byte[] key = Files.readAllBytes(Path.of(args[0]));
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        System.out.print(HexFormat.of().formatHex(mac.doFinal(System.in.readAllBytes())));
    }
}
