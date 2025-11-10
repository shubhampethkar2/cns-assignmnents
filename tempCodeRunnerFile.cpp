#include <bits/stdc++.h>
using namespace std;

uint32_t leftRotate(uint32_t value, int bits) {
    return (value << bits) | (value >> (32 - bits));
}

string hex32(uint32_t x) {
    stringstream ss;
    ss << hex << setfill('0') << setw(8) << x;
    return ss.str();
}

string Sha(string input) {
    cout << "\n=== SHA-1 Detailed Trace ===\n\n";
    cout << "Input message: \"" << input << "\"\n";

    vector<uint8_t> message(input.begin(), input.end());
    cout << "Input bytes (UTF-8): [";
    for (size_t i = 0; i < message.size(); i++) {
        cout << (int)message[i];
        if (i + 1 < message.size()) cout << ", ";
    }
    cout << "]\n";

    uint64_t bitLength = (uint64_t)message.size() * 8ULL;
    cout << "Message length: " << message.size() << " bytes = " << bitLength << " bits\n\n";

    // Padding
    int originalLen = message.size();
    int numPaddingBytes = ((56 - (originalLen + 1) % 64) + 64) % 64;

    vector<uint8_t> padded = message;
    padded.push_back(0x80);
    padded.insert(padded.end(), numPaddingBytes, 0);

    for (int i = 7; i >= 0; i--)
        padded.push_back((bitLength >> (8 * i)) & 0xFF);

    cout << "Padded message length: " << padded.size() << " bytes\n";
    cout << "Padded bytes (hex, 16 per line):\n";
    for (size_t i = 0; i < padded.size(); i++) {
        cout << hex << setw(2) << setfill('0') << (int)padded[i] << " ";
        if (i % 16 == 15) cout << "\n";
    }
    cout << "\n\n";

    // Initial hash values
    uint32_t h0 = 0x67452301;
    uint32_t h1 = 0xEFCDAB89;
    uint32_t h2 = 0x98BADCFE;
    uint32_t h3 = 0x10325476;
    uint32_t h4 = 0xC3D2E1F0;

    cout << "Initial hash values:\n";
    cout << "h0 = " << hex32(h0) << "\n";
    cout << "h1 = " << hex32(h1) << "\n";
    cout << "h2 = " << hex32(h2) << "\n";
    cout << "h3 = " << hex32(h3) << "\n";
    cout << "h4 = " << hex32(h4) << "\n\n";

    int numBlocks = padded.size() / 64;
    cout << "Number of 512-bit blocks: " << numBlocks << "\n\n";

    for (int block = 0; block < numBlocks; block++) {
        cout << "---- Block " << block + 1 << " ----\n";

        uint32_t W[80];

        // W[0..15]
        for (int t = 0; t < 16; t++) {
            int i = block * 64 + t * 4;
            W[t] = (padded[i] << 24) | (padded[i+1] << 16) | (padded[i+2] << 8) | padded[i+3];
            cout << "W[" << t << "] = " << hex32(W[t]) << "\n";
        }

        // W[16..79]
        for (int t = 16; t < 80; t++)
            W[t] = leftRotate(W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16], 1);

        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;

        cout << "\nInitial working vars:\n";
        cout << "a=" << hex32(a) << " b=" << hex32(b) << " c=" << hex32(c)
             << " d=" << hex32(d) << " e=" << hex32(e) << "\n\n";

        for (int t = 0; t < 80; t++) {
            uint32_t f, k;
            if (t < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
            else if (t < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (t < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }

            uint32_t temp = leftRotate(a, 5) + f + e + k + W[t];
            e = d;
            d = c;
            c = leftRotate(b, 30);
            b = a;
            a = temp;

            cout << "Round " << setw(2) << setfill('0') << t << ": "
                 << "a=" << hex32(a) << " b=" << hex32(b)
                 << " c=" << hex32(c) << " d=" << hex32(d)
                 << " e=" << hex32(e) << "\n";
        }

        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;

        cout << "\nUpdated H values:\n";
        cout << "h0 = " << hex32(h0) << "\n";
        cout << "h1 = " << hex32(h1) << "\n";
        cout << "h2 = " << hex32(h2) << "\n";
        cout << "h3 = " << hex32(h3) << "\n";
        cout << "h4 = " << hex32(h4) << "\n\n";
    }

    string digest = hex32(h0) + hex32(h1) + hex32(h2) + hex32(h3) + hex32(h4);
    cout << "Final SHA-1 Digest: " << digest << "\n\n=== End ===\n";
    return digest;
}

int main() {
    string msg;
    cout << "Enter message: ";
    getline(cin, msg);
    Sha(msg);
    return 0;
}
