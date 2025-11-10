package CNS_08;

import java.io.*;
import java.nio.file.*;

public class ImageRailFenceEncryption {

    // Encrypt image bytes using Rail Fence Cipher
    public static void encryptImage(String inputPath, String encryptedPath, int key) throws Exception {
        byte[] imageBytes = Files.readAllBytes(Paths.get(inputPath));

        // Apply Rail Fence encryption on bytes
        byte[] encryptedBytes = railFenceEncrypt(imageBytes, key);

        // Save as encrypted image
        Files.write(Paths.get(encryptedPath), encryptedBytes);
        System.out.println("✅ Encrypted image saved as: " + encryptedPath);
    }

    // Decrypt image bytes using Rail Fence Cipher
    public static void decryptImage(String encryptedPath, String outputPath, int key) throws Exception {
        byte[] encryptedBytes = Files.readAllBytes(Paths.get(encryptedPath));

        // Apply Rail Fence decryption on bytes
        byte[] decryptedBytes = railFenceDecrypt(encryptedBytes, key);

        // Save as decrypted image
        Files.write(Paths.get(outputPath), decryptedBytes);
        System.out.println("✅ Decrypted image saved as: " + outputPath);
    }

    // Rail Fence Encryption for byte array
    public static byte[] railFenceEncrypt(byte[] data, int key) {
        byte[][] rails = new byte[key][data.length];
        int[] pos = new int[key];
        int dir = 1, row = 0;

        for (byte b : data) {
            rails[row][pos[row]++] = b;
            row += dir;
            if (row == 0 || row == key - 1) dir *= -1;
        }

        byte[] encrypted = new byte[data.length];
        int index = 0;
        for (int i = 0; i < key; i++) {
            for (int j = 0; j < pos[i]; j++) {
                encrypted[index++] = rails[i][j];
            }
        }
        return encrypted;
    }

    // Rail Fence Decryption for byte array
    public static byte[] railFenceDecrypt(byte[] cipher, int key) {
        boolean[][] mark = new boolean[key][cipher.length];
        int dir = 1, row = 0;

        // Mark zigzag pattern
        for (int i = 0; i < cipher.length; i++) {
            mark[row][i] = true;
            row += dir;
            if (row == 0 || row == key - 1) dir *= -1;
        }

        // Fill rails
        byte[][] rails = new byte[key][cipher.length];
        int index = 0;
        for (int i = 0; i < key; i++) {
            for (int j = 0; j < cipher.length; j++) {
                if (mark[i][j] && index < cipher.length) {
                    rails[i][j] = cipher[index++];
                }
            }
        }

        // Read decrypted bytes
        byte[] decrypted = new byte[cipher.length];
        dir = 1;
        row = 0;
        int di = 0;

        for (int i = 0; i < cipher.length; i++) {
            decrypted[di++] = rails[row][i];
            row += dir;
            if (row == 0 || row == key - 1) dir *= -1;
        }

        return decrypted;
    }

    // --- Test Main ---
    public static void main(String[] args) throws Exception {
        String inputImage = "secret.jpg";      // Original image
        String encryptedImage = "encrypted.jpg"; // Scrambled but viewable
        String decryptedImage = "decrypted.jpg"; // Recovered image
        int key = 3; // Rail fence key

        encryptImage(inputImage, encryptedImage, key);
        decryptImage(encryptedImage, decryptedImage, key);
    }
}
