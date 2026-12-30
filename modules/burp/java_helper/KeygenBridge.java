import com.h3110w0r1d.burploaderkeygen.Keygen;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

public class KeygenBridge {
    private static String readAllStdin() throws Exception {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (sb.length() > 0) sb.append("\n");
                sb.append(line);
            }
        }
        return sb.toString().trim();
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 0) {
            System.err.println("Usage: KeygenBridge --license <name> | --activate [request]");
            System.exit(2);
        }
        if ("--license".equals(args[0])) {
            String name = args.length > 1 ? args[1] : "FIXpraja";
            String lic = Keygen.generateLicense(name);
            System.out.println(lic);
            return;
        }
        if ("--activate".equals(args[0])) {
            String req = args.length > 1 ? args[1].trim() : readAllStdin();
            if (req.isEmpty()) {
                System.err.println("Empty activation request");
                System.exit(3);
            }
            String resp = Keygen.generateActivation(req);
            System.out.println(resp);
            return;
        }
        System.err.println("Unknown option: " + args[0]);
        System.exit(2);
    }
}
