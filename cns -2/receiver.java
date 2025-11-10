//package CNS_02;
import java.io.*;
import java.net.*;

public class receiver {
    // ===== Utility Functions =====
    static boolean isPrime(long n) {
        if (n <= 1) return false;
        for (long i = 2; i * i <= n; i++) {
            if (n % i == 0) return false;
        }
        return true;
    }

    static long gcd(long a, long b) {
        while (b != 0) {
            long temp = b;
            b = a % b;
            a = temp;
        }
        return a;
    }

    static long[] extendedGCD(long a, long b) {
        if (a == 0) return new long[]{b, 0, 1};
        long[] vals = extendedGCD(b % a, a);
        long gcd = vals[0];
        long x1 = vals[1];
        long y1 = vals[2];
        long x = y1 - (b / a) * x1;
        long y = x1;
        return new long[]{gcd, x, y};
    }

    static long modInverse(long e, long phi) {
        long[] vals = extendedGCD(e, phi);
        long gcd = vals[0], x = vals[1];
        if (gcd != 1) throw new RuntimeException("Inverse doesn't exist");
        return (x % phi + phi) % phi;
    }

    static long modExp(long base, long exp, long mod) {
        long result = 1;
        base = base % mod;
        while (exp > 0) {
            if ((exp & 1) == 1) result = (result * base) % mod;
            base = (base * base) % mod;
            exp >>= 1;
        }
        return result;
    }

    static long randomLong(long min, long max) {
        return (long) (Math.random() * (max - min + 1)) + min;
    }

    static long findCoprime(long phi) {
        while (true) {
            long e = randomLong(2, phi - 1);
            if (gcd(e, phi) == 1) return e;
        }
    }

    // ===== RSA receiver class =====
    long d, n;

    receiver(long d, long n) {
        this.d = d;
        this.n = n;
    }

    long[] decrypt(long cipherText) {
        long start = System.nanoTime();
        long decrypted = modExp(cipherText, d, n);
        long end = System.nanoTime();
        long duration = end - start;
        return new long[]{decrypted, duration};
    }

    public static void main(String[] args) {
        try (BufferedReader br = new BufferedReader(new InputStreamReader(System.in))) {

            long p, q;

            // Loop until valid prime for p
            while (true) {
                System.out.print("Enter first Prime Number (p): ");
                p = Long.parseLong(br.readLine());
                if (isPrime(p)) break;
                System.out.println("❌ " + p + " is not a prime number. Please try again!");
            }

            // Loop until valid prime for q
            while (true) {
                System.out.print("Enter second Prime Number (q): ");
                q = Long.parseLong(br.readLine());
                if (isPrime(q)) break;
                System.out.println("❌ " + q + " is not a prime number. Please try again!");
            }

            long n = p * q;
            long phi = (p - 1) * (q - 1);
            long e = findCoprime(phi);
            long d = modInverse(e, phi);

            System.out.println("\n✅ Generated Public Key: (e=" + e + ", n=" + n + ")");
            System.out.println("✅ Generated Private Key: (d=" + d + ", n=" + n + ")\n");

            receiver receiver = new receiver(d, n);
            ServerSocket server = new ServerSocket(65432);
            System.out.println("Receiver waiting for connection from Sender...");

            Socket client = server.accept();
            System.out.println("Connected from " + client.getInetAddress());

            PrintWriter out = new PrintWriter(client.getOutputStream(), true);
            BufferedReader in = new BufferedReader(new InputStreamReader(client.getInputStream()));

            // Send public key
            String pubKey = e + "," + n;
            out.println(pubKey);
            System.out.println("Public key sent to sender.");

            // Receive ciphertext
            String data = in.readLine();
            if (data != null) {
                long cipherText = Long.parseLong(data.trim());
                System.out.println("Ciphertext received: " + cipherText);
                long[] decResult = receiver.decrypt(cipherText);
                System.out.println("🔓 Decrypted Text: " + decResult[0]);
                System.out.println("⏱ Decryption Time: " + (decResult[1] / 1e6) + " ms");
            }

            in.close();
            out.close();
            client.close();
            server.close();

        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }
}
