import com.amazonaws.encryptionsdk.AwsCrypto;
import com.amazonaws.encryptionsdk.CommitmentPolicy;
import com.amazonaws.encryptionsdk.jce.JceMasterKey;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;

class Decrypt {
    public static void main(String[] args) throws Exception {
        var privateKey = KeyFactory.getInstance("RSA")
            .generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(args[0]))));
        var key = JceMasterKey.getInstance(
            null, privateKey, args[1], args[2], "RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        var crypto = AwsCrypto.builder()
            .withCommitmentPolicy(CommitmentPolicy.RequireEncryptRequireDecrypt)
            .build();
        var plaintext = crypto.decryptData(key, Base64.getDecoder().decode(System.in.readAllBytes()));
        if (!"synthetic-check".equals(plaintext.getEncryptionContext().get("purpose"))) {
            throw new IllegalStateException("Unexpected encryption context");
        }
        System.out.write(plaintext.getResult());
    }
}
