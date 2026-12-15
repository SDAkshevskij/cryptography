package cryptolab1;

import java.io.IOException;

public class DESDemo {
    private static final byte[] KEY = {
            0x13, 0x34, 0x57, 0x79,
            (byte) 0x9B, (byte) 0xBC, (byte) 0xDF, (byte) 0xF1
    };

    public static void main(String[] args) throws IOException {
        DemoUtils.testRandomData("DES", new DemoUtils.CipherFactory() {
            @Override
            public ISymmetricCipher create() {
                return new DES();
            }
        }, KEY);

        DemoUtils.testFiles("DES", new DemoUtils.CipherFactory() {
            @Override
            public ISymmetricCipher create() {
                return new DES();
            }
        }, KEY, "results/des");
    }
}
