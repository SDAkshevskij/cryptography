package cryptolab1;

public interface IRoundTransformation {
    byte[] transform(byte[] inputBlock, byte[] roundKey);
}
