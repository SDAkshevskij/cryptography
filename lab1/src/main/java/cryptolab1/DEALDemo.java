package cryptolab1;

import java.io.IOException;

public class DEALDemo {
    private static final byte[] KEY = {
            0x00, 0x01, 0x02, 0x03,
            0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0A, 0x0B,
            0x0C, 0x0D, 0x0E, 0x0F
    };

    public static void main(String[] args) throws IOException {
        DemoUtils.testRandomData("DEAL-128", new DemoUtils.CipherFactory() {
            @Override
            public ISymmetricCipher create() {
                return new DEAL();
            }
        }, KEY);

        DemoUtils.testFiles("DEAL-128", new DemoUtils.CipherFactory() {
            @Override
            public ISymmetricCipher create() {
                return new DEAL();
            }
        }, KEY, "results/deal");
    }
}
