package cryptolab1;

public class DESRoundFunctionAdapter implements IRoundTransformation {
    @Override
    public byte[] transform(byte[] inputBlock, byte[] roundKey) {
        if (inputBlock == null || inputBlock.length != 8) {
            throw new IllegalArgumentException("DEAL round input must contain 8 bytes");
        }
        if (roundKey == null || roundKey.length != 8) {
            throw new IllegalArgumentException("DEAL round key must contain 8 bytes");
        }

        // Adapter: a DEAL round is a complete DES encryption.
        DES des = new DES();
        des.setKey(roundKey);
        return des.encryptBlock(inputBlock);
    }
}
