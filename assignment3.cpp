#include <iostream>
#include <string>
#include <algorithm>
using namespace std;

string encrypt(string text, int key) {
    // shift each character
    for(int i = 0; i < text.length(); i++) {
        text[i] = text[i] + key + i;
    }
    // reverse string
    reverse(text.begin(), text.end());
    return text;
}

string decrypt(string cipher, int key) {
    // reverse first
    reverse(cipher.begin(), cipher.end());

    // shift back
    for(int i = 0; i < cipher.length(); i++) {
        cipher[i] = cipher[i] - key - i;
    }
    return cipher;
}

int main() {
    string message;
    int key;

    cout << "Enter message: ";
    getline(cin, message);

    cout << "Enter key: ";
    cin >> key;

    string encrypted = encrypt(message, key);
    string decrypted = decrypt(encrypted, key);

    cout << "\nEncrypted: " << encrypted;
    cout << "\nDecrypted: " << decrypted;

    return 0;
}
