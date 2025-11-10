//package CNS_02;

import java.io.*;
import java.net.*;

public class sender {
    long e, n;

    sender(long e, long n) {
        this.e = e;
        this.n = n;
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

    long[] encrypt(long plaintext) {
        long start = System.nanoTime();
        long cipherText = modExp(plaintext, e, n);
        long end = System.nanoTime();
        long duration = end - start;
        return new long[]{cipherText, duration};
    }

    public static void main(String[] args) {
        try {
            Socket socket = new Socket("localhost", 65432);
            System.out.println("Sender: Connected to Receiver.");

            BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream()));
            PrintWriter out = new PrintWriter(socket.getOutputStream(), true);

            System.out.println("Sender: Waiting for public key...");
            String[] data = in.readLine().split(",");
            long e = Long.parseLong(data[0]);
            long n = Long.parseLong(data[1]);
            System.out.println("Sender: Received public key (e=" + e + ", n=" + n + ")");

            BufferedReader br = new BufferedReader(new InputStreamReader(System.in));
            long plaintext;
            while (true) {
                System.out.print("Enter an integer plaintext to encrypt: ");
                plaintext = Long.parseLong(br.readLine());
                if (plaintext <= 0 || plaintext >= n)
                    System.out.println("Plaintext must be between 0 and " + n);
                else break;
            }

            sender sender = new sender(e, n);
            long[] result = sender.encrypt(plaintext);
            System.out.println("Sender: Ciphertext is " + result[0]);
            System.out.println("Encryption Time: " + (result[1] / 1e6) + " ms");

            out.println(result[0]);
            System.out.println("Sender: Ciphertext sent to receiver.");

            socket.close();
        } catch (Exception e) {
            System.out.println("Error: " + e.getMessage());
        }
    }
}
